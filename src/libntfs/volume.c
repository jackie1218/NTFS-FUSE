#include "ntfs/volume.h"
#include "ntfs/alloc.h"
#include "ntfs/attr.h"
#include "ntfs/boot.h"
#include "ntfs/cache.h"
#include "ntfs/endian.h"
#include "ntfs/extend.h"
#include "ntfs/index.h"
#include "ntfs/io.h"
#include "ntfs/journal.h"
#include "ntfs/mft.h"
#include "ntfs/name.h"
#include "ntfs/usa.h"

#include <stdlib.h>
#include <string.h>

void ntfs_mount_opts_default(ntfs_mount_opts_t *opts) {
    if (opts == NULL) {
        return;
    }
    memset(opts, 0, sizeof(*opts));
    opts->read_only          = false;
    opts->recover            = true;
    opts->windows_names      = true;
    opts->compression        = true;
    opts->sparse             = true;
    opts->allow_dirty_ro     = false;
    opts->skip_journal       = false;
    opts->skip_alloc         = false;
    opts->lastaccess         = NTFS_ATIME_WIN;
    opts->short_names        = NTFS_8DOT3_OFF;
    opts->case_mode          = NTFS_CASE_WINDOWS;
    opts->streams            = NTFS_STREAMS_XATTR;
    opts->permissions        = NTFS_PERM_DEFAULT;
    opts->force_exec         = true;
    opts->mft_zone_tier      = 1u; /* 12.5% Windows default */
    opts->uid                = 0;
    opts->gid                = 0;
    opts->fmask              = 0022;
    opts->dmask              = 0022;
    opts->mft_cache_entries  = 16384u;
    opts->indx_cache_entries = 4096u;
}

/* ==========================================================================
 * Cache Flush Callbacks (write directly to disk, never re-enter cache)
 * ========================================================================== */

static ntfs_err_t write_mft_direct(ntfs_volume_t *vol, ntfs_mft_no_t mft_no,
                                   const uint8_t *data, size_t len) {
    if (vol->opts.read_only) {
        return NTFS_ERR_ROFS;
    }
    uint32_t clus_size = vol->boot.bytes_per_cluster;
    uint64_t byte_off = 0;
    if (!ntfs_mul_u64(mft_no, (uint64_t)len, &byte_off)) {
        return NTFS_ERR_OVERFLOW;
    }

    uint8_t *wcopy = (uint8_t *)malloc(len);
    if (wcopy == NULL) {
        return NTFS_ERR_NOMEM;
    }
    memcpy(wcopy, data, len);
    ntfs_err_t err = ntfs_usa_fixup(wcopy, len, NTFS_MFT_HDR_MIN_SIZE);
    if (err != NTFS_OK) {
        free(wcopy);
        return err;
    }

    pthread_rwlock_rdlock(&vol->mft_runlist_lock);
    size_t written = 0;
    while (written < len) {
        uint64_t cur_off = byte_off + written;
        ntfs_vcn_t vcn   = (ntfs_vcn_t)(cur_off / clus_size);
        uint32_t in_clus = (uint32_t)(cur_off % clus_size);
        ntfs_lcn_t lcn   = NTFS_LCN_HOLE;
        uint64_t contig  = 0;
        err = ntfs_runlist_vcn_to_lcn(&vol->mft_runlist, vcn, &lcn, &contig);
        if (err != NTFS_OK || lcn == NTFS_LCN_HOLE) {
            pthread_rwlock_unlock(&vol->mft_runlist_lock);
            free(wcopy);
            return (err == NTFS_OK) ? NTFS_ERR_CORRUPT : err;
        }
        size_t take = clus_size - in_clus;
        if (take > len - written) {
            take = len - written;
        }
        err = ntfs_io_pwrite(vol->io, wcopy + written, take,
                             (uint64_t)lcn * clus_size + in_clus);
        if (err != NTFS_OK) {
            pthread_rwlock_unlock(&vol->mft_runlist_lock);
            free(wcopy);
            return err;
        }
        written += take;
    }
    pthread_rwlock_unlock(&vol->mft_runlist_lock);

    /* Synchronously mirror records 0..mftmirr_records-1 to $MFTMirr */
    if (mft_no < vol->boot.mftmirr_records && vol->mftmirr_runlist.count > 0) {
        size_t mwritten = 0;
        while (mwritten < len) {
            uint64_t cur_off = byte_off + mwritten;
            ntfs_vcn_t vcn   = (ntfs_vcn_t)(cur_off / clus_size);
            uint32_t in_clus = (uint32_t)(cur_off % clus_size);
            ntfs_lcn_t lcn   = NTFS_LCN_HOLE;
            uint64_t contig  = 0;
            if (ntfs_runlist_vcn_to_lcn(&vol->mftmirr_runlist, vcn, &lcn, &contig) != NTFS_OK ||
                lcn == NTFS_LCN_HOLE) {
                break;
            }
            size_t take = clus_size - in_clus;
            if (take > len - mwritten) {
                take = len - mwritten;
            }
            err = ntfs_io_pwrite(vol->io, wcopy + mwritten, take,
                                 (uint64_t)lcn * clus_size + in_clus);
            if (err != NTFS_OK) {
                free(wcopy);
                return err;
            }
            mwritten += take;
        }
    }

    free(wcopy);
    return NTFS_OK;
}

static ntfs_err_t mft_cache_flush_cb(void *ctx, ntfs_mft_no_t mft_no,
                                     const uint8_t *data, size_t len) {
    return write_mft_direct((ntfs_volume_t *)ctx, mft_no, data, len);
}

static const uint8_t NTFS_I30_UTF16LE[8] = {
    '$', 0, 'I', 0, '3', 0, '0', 0
};

static ntfs_err_t indx_cache_flush_cb(void *ctx, ntfs_mft_no_t dir_mft_no,
                                      ntfs_vcn_t vcn, const uint8_t *data,
                                      size_t len) {
    ntfs_volume_t *vol = (ntfs_volume_t *)ctx;
    if (vol->opts.read_only) {
        return NTFS_ERR_ROFS;
    }

    uint8_t *wcopy = (uint8_t *)malloc(len);
    if (wcopy == NULL) {
        return NTFS_ERR_NOMEM;
    }
    memcpy(wcopy, data, len);
    ntfs_err_t err = ntfs_usa_fixup(wcopy, len, NTFS_INDX_HDR_MIN_SIZE);
    if (err != NTFS_OK) {
        free(wcopy);
        return err;
    }

    ntfs_attr_handle_t ia;
    err = ntfs_attr_open(vol, dir_mft_no, NTFS_AT_INDEX_ALLOCATION,
                         NTFS_I30_UTF16LE, 4, &ia);
    if (err == NTFS_OK) {
        uint64_t off = ntfs_index_vcn_to_offset(vol, vcn);
        size_t wr = 0;
        err = ntfs_attr_pwrite(&ia, wcopy, len, off, &wr);
        ntfs_attr_close(&ia);
    }
    free(wcopy);
    return err;
}

/* ==========================================================================
 * Volume Open / Bootstrap
 * ========================================================================== */

static ntfs_err_t bootstrap_mft(ntfs_volume_t *vol) {
    uint32_t frs_size  = vol->boot.mft_record_size;
    uint32_t clus_size = vol->boot.bytes_per_cluster;

    uint8_t *mft0 = (uint8_t *)malloc(frs_size);
    if (mft0 == NULL) {
        return NTFS_ERR_NOMEM;
    }

    uint64_t mft0_off = 0;
    if (!ntfs_mul_u64(vol->boot.mft_lcn, clus_size, &mft0_off)) {
        free(mft0);
        return NTFS_ERR_OVERFLOW;
    }

    ntfs_err_t err = ntfs_io_pread(vol->io, mft0, frs_size, mft0_off);
    if (err != NTFS_OK) {
        free(mft0);
        return err;
    }

    err = ntfs_usa_unfixup(mft0, frs_size, NTFS_MFT_HDR_MIN_SIZE, NULL);
    if (err != NTFS_OK) {
        free(mft0);
        return err;
    }

    ntfs_attr_hdr_t dhdr;
    size_t doff = 0;
    err = ntfs_frs_find_attr(mft0, frs_size, NTFS_AT_DATA, NULL, 0, &dhdr, &doff);
    if (err != NTFS_OK || dhdr.non_resident == 0) {
        free(mft0);
        return NTFS_ERR_CORRUPT;
    }

    size_t mp_off = doff + dhdr.mapping_pairs_offset;
    size_t mp_len = (size_t)dhdr.length - dhdr.mapping_pairs_offset;
    err = ntfs_runlist_decode(mft0 + mp_off, mp_len, dhdr.lowest_vcn,
                              vol->boot.total_clusters, &vol->mft_runlist);
    if (err != NTFS_OK) {
        free(mft0);
        return err;
    }
    vol->mft_data_size    = dhdr.data_size;
    vol->mft_record_count = vol->mft_data_size / frs_size;

    /* If MFT #0 has an $ATTRIBUTE_LIST, reload complete $MFT:$DATA runlist */
    ntfs_attr_hdr_t al_hdr;
    size_t al_off = 0;
    if (ntfs_frs_find_attr(mft0, frs_size, NTFS_AT_ATTRIBUTE_LIST, NULL, 0,
                           &al_hdr, &al_off) == NTFS_OK) {
        ntfs_attr_handle_t full_mft;
        if (ntfs_attr_open(vol, NTFS_MFT_MFT, NTFS_AT_DATA, NULL, 0, &full_mft) == NTFS_OK) {
            ntfs_runlist_free(&vol->mft_runlist);
            vol->mft_runlist      = full_mft.runlist;
            ntfs_runlist_init(&full_mft.runlist);
            vol->mft_data_size    = full_mft.data_size;
            vol->mft_record_count = vol->mft_data_size / frs_size;
            ntfs_attr_close(&full_mft);
        }
    }

    free(mft0);

    /* Bootstrap $MFTMirr (MFT #1) runlist */
    ntfs_attr_handle_t mirr;
    if (ntfs_attr_open(vol, NTFS_MFT_MFTMIRR, NTFS_AT_DATA, NULL, 0, &mirr) == NTFS_OK) {
        vol->mftmirr_runlist = mirr.runlist;
        ntfs_runlist_init(&mirr.runlist);
        ntfs_attr_close(&mirr);
    } else {
        uint64_t mirr_bytes = (uint64_t)vol->boot.mftmirr_records * frs_size;
        uint64_t mirr_clus  = (mirr_bytes + clus_size - 1u) / clus_size;
        if (mirr_clus == 0) {
            mirr_clus = 1u;
        }
        (void)ntfs_runlist_append(&vol->mftmirr_runlist, 0,
                                  (ntfs_lcn_t)vol->boot.mftmirr_lcn, mirr_clus);
    }

    return NTFS_OK;
}

static void load_upcase(ntfs_volume_t *vol) {
    ntfs_upcase_init_default(&vol->upcase);

    ntfs_attr_handle_t up;
    if (ntfs_attr_open(vol, NTFS_MFT_UPCASE, NTFS_AT_DATA, NULL, 0, &up) != NTFS_OK) {
        return;
    }
    if (up.data_size == NTFS_UPCASE_BYTES) {
        uint8_t *raw = (uint8_t *)malloc(NTFS_UPCASE_BYTES);
        if (raw != NULL) {
            size_t got = 0;
            if (ntfs_attr_pread(&up, raw, NTFS_UPCASE_BYTES, 0, &got) == NTFS_OK &&
                got == NTFS_UPCASE_BYTES) {
                ntfs_upcase_t loaded;
                if (ntfs_upcase_load(raw, NTFS_UPCASE_BYTES, &loaded) == NTFS_OK &&
                    ntfs_upcase_is_sane(&loaded)) {
                    vol->upcase = loaded;
                }
            }
            free(raw);
        }
    }
    ntfs_attr_close(&up);
}

static ntfs_err_t load_volume_meta(ntfs_volume_t *vol) {
    uint32_t frs_size = vol->boot.mft_record_size;
    uint8_t *frs = (uint8_t *)malloc(frs_size);
    if (frs == NULL) {
        return NTFS_ERR_NOMEM;
    }
    ntfs_err_t err = ntfs_mft_read_record(vol, NTFS_MFT_VOLUME, frs);
    if (err != NTFS_OK) {
        free(frs);
        return err;
    }

    ntfs_attr_hdr_t hdr;
    size_t off = 0;
    if (ntfs_frs_find_attr(frs, frs_size, NTFS_AT_VOLUME_INFORMATION, NULL, 0,
                           &hdr, &off) == NTFS_OK &&
        hdr.non_resident == 0) {
        (void)ntfs_vol_info_parse(frs + off + hdr.value_offset, hdr.value_length,
                                  &vol->vol_info);
    }

    if (ntfs_frs_find_attr(frs, frs_size, NTFS_AT_VOLUME_NAME, NULL, 0,
                           &hdr, &off) == NTFS_OK &&
        hdr.non_resident == 0 && hdr.value_length > 0) {
        size_t out_len = 0;
        (void)ntfs_utf16le_to_utf8(frs + off + hdr.value_offset,
                                   hdr.value_length / 2u,
                                   vol->volume_label, sizeof(vol->volume_label),
                                   &out_len);
    }

    vol->is_dirty = ((vol->vol_info.flags & (NTFS_VOL_IS_DIRTY | NTFS_VOL_CHKDSK_UNDERWAY)) != 0);
    free(frs);
    return NTFS_OK;
}

static void volume_cleanup_partial(ntfs_volume_t *vol) {
    if (vol == NULL) {
        return;
    }
    if (vol->journal != NULL) {
        ntfs_journal_close(vol->journal);
    }
    if (vol->alloc != NULL) {
        ntfs_alloc_destroy(vol->alloc);
    }
    if (vol->indx_cache != NULL) {
        ntfs_indx_cache_destroy(vol->indx_cache);
    }
    if (vol->mft_cache != NULL) {
        ntfs_mft_cache_destroy(vol->mft_cache);
    }
    ntfs_runlist_free(&vol->mft_runlist);
    ntfs_runlist_free(&vol->mftmirr_runlist);
    for (uint32_t i = 0; i < 64u; ++i) {
        pthread_mutex_destroy(&vol->dir_op_locks[i]);
    }
    pthread_rwlock_destroy(&vol->mft_runlist_lock);
    pthread_mutex_destroy(&vol->extend_lock);
    pthread_mutex_destroy(&vol->secure_lock);
    pthread_mutex_destroy(&vol->mft_alloc_lock);
    pthread_rwlock_destroy(&vol->vol_rwlock);
    if (vol->owns_io && vol->io != NULL) {
        ntfs_io_close(vol->io);
    }
    free(vol);
}

ntfs_err_t ntfs_volume_open_io(ntfs_io_t *io, bool take_io_ownership,
                               const ntfs_mount_opts_t *opts,
                               ntfs_volume_t **out_vol) {
    if (io == NULL || out_vol == NULL) {
        return NTFS_ERR_INVAL;
    }
    *out_vol = NULL;

    ntfs_volume_t *vol = (ntfs_volume_t *)calloc(1, sizeof(*vol));
    if (vol == NULL) {
        return NTFS_ERR_NOMEM;
    }

    if (opts != NULL) {
        vol->opts = *opts;
    } else {
        ntfs_mount_opts_default(&vol->opts);
    }
    if (io->read_only) {
        vol->opts.read_only = true;
    }
    vol->io      = io;
    vol->owns_io = take_io_ownership;

    ntfs_runlist_init(&vol->mft_runlist);
    ntfs_runlist_init(&vol->mftmirr_runlist);
    ntfs_upcase_init_default(&vol->upcase);

    if (pthread_rwlock_init(&vol->vol_rwlock, NULL) != 0 ||
        pthread_mutex_init(&vol->mft_alloc_lock, NULL) != 0 ||
        pthread_mutex_init(&vol->secure_lock, NULL) != 0 ||
        pthread_mutex_init(&vol->extend_lock, NULL) != 0 ||
        pthread_rwlock_init(&vol->mft_runlist_lock, NULL) != 0) {
        free(vol);
        return NTFS_ERR_NOMEM;
    }
    for (uint32_t i = 0; i < 64u; ++i) {
        if (pthread_mutex_init(&vol->dir_op_locks[i], NULL) != 0) {
            for (uint32_t j = 0; j < i; ++j) {
                pthread_mutex_destroy(&vol->dir_op_locks[j]);
            }
            pthread_rwlock_destroy(&vol->mft_runlist_lock);
            pthread_mutex_destroy(&vol->extend_lock);
            pthread_mutex_destroy(&vol->secure_lock);
            pthread_mutex_destroy(&vol->mft_alloc_lock);
            pthread_rwlock_destroy(&vol->vol_rwlock);
            free(vol);
            return NTFS_ERR_NOMEM;
        }
    }

    ntfs_err_t err = ntfs_boot_read(io, true, &vol->boot, &vol->used_backup_boot);
    if (err != NTFS_OK) {
        vol->owns_io = false; /* Caller retains io on open failure */
        volume_cleanup_partial(vol);
        return err;
    }

    err = bootstrap_mft(vol);
    if (err != NTFS_OK) {
        vol->owns_io = false;
        volume_cleanup_partial(vol);
        return err;
    }

    err = ntfs_mft_cache_create(vol->opts.mft_cache_entries, vol->boot.mft_record_size,
                                mft_cache_flush_cb, vol, &vol->mft_cache);
    if (err == NTFS_OK) {
        err = ntfs_indx_cache_create(vol->opts.indx_cache_entries, vol->boot.index_block_size,
                                     indx_cache_flush_cb, vol, &vol->indx_cache);
    }
    if (err != NTFS_OK) {
        vol->owns_io = false;
        volume_cleanup_partial(vol);
        return err;
    }

    load_upcase(vol);

    err = load_volume_meta(vol);
    if (err != NTFS_OK) {
        vol->owns_io = false;
        volume_cleanup_partial(vol);
        return err;
    }

    /* Open $LogFile and perform automatic ARIES replay if dirty and recover is set */
    if (!vol->opts.skip_journal) {
        err = ntfs_journal_open(vol, &vol->journal);
        if (err != NTFS_OK) {
            if (!vol->opts.read_only || !vol->opts.allow_dirty_ro) {
                vol->owns_io = false;
                volume_cleanup_partial(vol);
                return err;
            }
        } else {
            ntfs_journal_status_t jst;
            (void)ntfs_journal_get_status(vol->journal, &jst);
            bool log_dirty = !jst.is_clean;

            if (log_dirty || vol->is_dirty) {
                if (!vol->opts.read_only) {
                    if ((vol->vol_info.flags & NTFS_VOL_CHKDSK_UNDERWAY) != 0) {
                        vol->owns_io = false;
                        volume_cleanup_partial(vol);
                        return NTFS_ERR_DIRTY_VOLUME;
                    }
                    if (vol->opts.recover && log_dirty) {
                        uint64_t redone = 0, undone = 0;
                        err = ntfs_journal_recover(vol->journal, &redone, &undone);
                        if (err != NTFS_OK) {
                            vol->owns_io = false;
                            volume_cleanup_partial(vol);
                            return NTFS_ERR_DIRTY_VOLUME;
                        }
                        /* Reload $MFT runlist, mirror, and $Volume after log replay */
                        ntfs_runlist_free(&vol->mft_runlist);
                        ntfs_runlist_free(&vol->mftmirr_runlist);
                        err = bootstrap_mft(vol);
                        if (err == NTFS_OK) {
                            err = ntfs_mft_sync_mirror(vol);
                        }
                        if (err == NTFS_OK) {
                            err = load_volume_meta(vol);
                        }
                        if (err != NTFS_OK || vol->is_dirty) {
                            vol->owns_io = false;
                            volume_cleanup_partial(vol);
                            return (err != NTFS_OK) ? err : NTFS_ERR_DIRTY_VOLUME;
                        }
                    } else if (log_dirty || vol->is_dirty) {
                        vol->owns_io = false;
                        volume_cleanup_partial(vol);
                        return NTFS_ERR_DIRTY_VOLUME;
                    }
                } else if (!vol->opts.allow_dirty_ro && (log_dirty || vol->is_dirty)) {
                    vol->owns_io = false;
                    volume_cleanup_partial(vol);
                    return NTFS_ERR_DIRTY_VOLUME;
                }
            }
        }
    }

    if (!vol->opts.skip_alloc) {
        err = ntfs_alloc_init(vol, vol->opts.mft_zone_tier, &vol->alloc);
        if (err != NTFS_OK) {
            vol->owns_io = false;
            volume_cleanup_partial(vol);
            return err;
        }
    }

    /* Non-fatal lookup of $Extend children ($ObjId, $Quota, $Reparse, $UsnJrnl) */
    (void)ntfs_extend_init(vol);

    /* Mark $LogFile dirty on RW mount so unclean shutdown is always detected */
    if (!vol->opts.read_only && vol->journal != NULL) {
        err = ntfs_journal_mark_dirty(vol->journal);
        if (err != NTFS_OK) {
            vol->owns_io = false;
            volume_cleanup_partial(vol);
            return err;
        }
        (void)ntfs_extend_quota_mark_out_of_date(vol);
    }

    *out_vol = vol;
    return NTFS_OK;
}

ntfs_err_t ntfs_volume_open(const char *path, const ntfs_mount_opts_t *opts,
                            ntfs_volume_t **out_vol) {
    if (path == NULL || out_vol == NULL) {
        return NTFS_ERR_INVAL;
    }
    ntfs_mount_opts_t eff;
    if (opts != NULL) {
        eff = *opts;
    } else {
        ntfs_mount_opts_default(&eff);
    }

    uint32_t io_flags = eff.read_only ? NTFS_IO_RDONLY : NTFS_IO_RDWR;
    ntfs_io_t *io = NULL;
    ntfs_err_t err = ntfs_io_open_posix(path, io_flags, &io);
    if (err != NTFS_OK) {
        return err;
    }

    err = ntfs_volume_open_io(io, true, &eff, out_vol);
    if (err != NTFS_OK) {
        ntfs_io_close(io);
    }
    return err;
}

ntfs_err_t ntfs_volume_sync(ntfs_volume_t *vol) {
    if (vol == NULL) {
        return NTFS_ERR_INVAL;
    }
    if (vol->opts.read_only) {
        return NTFS_OK;
    }

    pthread_rwlock_wrlock(&vol->vol_rwlock);
    ntfs_err_t err = NTFS_OK;

    /* Flush $Bitmap FIRST so allocated clusters are marked on disk before MFT/INDX */
    if (vol->alloc != NULL) {
        err = ntfs_alloc_flush(vol->alloc);
    }
    if (err == NTFS_OK && vol->mft_cache != NULL) {
        err = ntfs_mft_cache_flush_all(vol->mft_cache);
    }
    if (err == NTFS_OK && vol->indx_cache != NULL) {
        err = ntfs_indx_cache_flush_all(vol->indx_cache);
    }
    if (err == NTFS_OK) {
        err = ntfs_mft_sync_mirror(vol);
    }
    if (err == NTFS_OK && vol->journal != NULL) {
        err = ntfs_journal_checkpoint(vol->journal);
    }
    if (err == NTFS_OK) {
        err = ntfs_io_sync(vol->io);
    }

    pthread_rwlock_unlock(&vol->vol_rwlock);
    return err;
}

ntfs_err_t ntfs_volume_mark_dirty(ntfs_volume_t *vol, bool dirty) {
    if (vol == NULL) {
        return NTFS_ERR_INVAL;
    }
    if (vol->opts.read_only) {
        return NTFS_ERR_ROFS;
    }

    uint32_t frs_size = vol->boot.mft_record_size;
    uint8_t *frs = (uint8_t *)malloc(frs_size);
    if (frs == NULL) {
        return NTFS_ERR_NOMEM;
    }

    ntfs_err_t err = ntfs_mft_read_record(vol, NTFS_MFT_VOLUME, frs);
    if (err == NTFS_OK) {
        ntfs_attr_hdr_t hdr;
        size_t off = 0;
        err = ntfs_frs_find_attr(frs, frs_size, NTFS_AT_VOLUME_INFORMATION,
                                 NULL, 0, &hdr, &off);
        if (err == NTFS_OK && hdr.non_resident == 0 && hdr.value_length >= 12u) {
            ntfs_vol_info_t vi;
            err = ntfs_vol_info_parse(frs + off + hdr.value_offset, hdr.value_length, &vi);
            if (err == NTFS_OK) {
                if (dirty) {
                    vi.flags |= NTFS_VOL_IS_DIRTY;
                } else {
                    vi.flags &= (uint16_t)~NTFS_VOL_IS_DIRTY;
                }
                err = ntfs_vol_info_serialize(&vi, frs + off + hdr.value_offset,
                                              hdr.value_length);
                if (err == NTFS_OK) {
                    err = ntfs_mft_write_record(vol, NTFS_MFT_VOLUME, frs);
                }
                if (err == NTFS_OK) {
                    vol->vol_info = vi;
                    vol->is_dirty = ((vi.flags & (NTFS_VOL_IS_DIRTY | NTFS_VOL_CHKDSK_UNDERWAY)) != 0);
                }
            }
        }
    }
    free(frs);

    if (err == NTFS_OK) {
        (void)ntfs_mft_sync_mirror(vol);
        err = ntfs_io_sync(vol->io);
    }
    return err;
}

ntfs_err_t ntfs_volume_close(ntfs_volume_t *vol) {
    if (vol == NULL) {
        return NTFS_OK;
    }

    ntfs_err_t err = NTFS_OK;
    if (!vol->opts.read_only) {
        if (vol->alloc != NULL) {
            ntfs_err_t e = ntfs_alloc_flush(vol->alloc);
            if (err == NTFS_OK) {
                err = e;
            }
        }
        if (vol->mft_cache != NULL) {
            ntfs_err_t e = ntfs_mft_cache_flush_all(vol->mft_cache);
            if (err == NTFS_OK) {
                err = e;
            }
        }
        if (vol->indx_cache != NULL) {
            ntfs_err_t e = ntfs_indx_cache_flush_all(vol->indx_cache);
            if (err == NTFS_OK) {
                err = e;
            }
        }
        {
            ntfs_err_t e = ntfs_mft_sync_mirror(vol);
            if (err == NTFS_OK) {
                err = e;
            }
        }
        if (err == NTFS_OK && vol->journal != NULL) {
            err = ntfs_journal_clean_unmount(vol->journal);
        }
        if (vol->io != NULL) {
            ntfs_err_t e = ntfs_io_sync(vol->io);
            if (err == NTFS_OK) {
                err = e;
            }
        }
    }

    volume_cleanup_partial(vol);
    return err;
}

ntfs_err_t ntfs_volume_statfs(ntfs_volume_t *vol, ntfs_statfs_t *out) {
    if (vol == NULL || out == NULL) {
        return NTFS_ERR_INVAL;
    }
    pthread_rwlock_rdlock(&vol->vol_rwlock);
    memset(out, 0, sizeof(*out));
    out->total_clusters    = vol->boot.total_clusters;
    out->free_clusters     = (vol->alloc != NULL) ? ntfs_alloc_free_clusters(vol->alloc) : 0u;
    out->total_mft_records = vol->mft_record_count;
    out->bytes_per_cluster = vol->boot.bytes_per_cluster;
    out->max_name_len      = NTFS_MAX_NAME_CHARS;

    /* Count free MFT records in $MFT:$BITMAP */
    ntfs_attr_handle_t bm;
    if (ntfs_attr_open(vol, NTFS_MFT_MFT, NTFS_AT_BITMAP, NULL, 0, &bm) == NTFS_OK) {
        uint64_t total_recs = vol->mft_record_count;
        uint64_t bm_bytes   = (total_recs + 7u) / 8u;
        if (bm_bytes > bm.data_size) {
            bm_bytes = bm.data_size;
        }
        if (bm_bytes > 0 && bm_bytes <= 64ULL * 1024ULL * 1024ULL) {
            uint8_t *buf = (uint8_t *)malloc((size_t)bm_bytes);
            if (buf != NULL) {
                size_t got = 0;
                if (ntfs_attr_pread(&bm, buf, (size_t)bm_bytes, 0, &got) == NTFS_OK) {
                    uint64_t free_recs = 0;
                    for (uint64_t r = NTFS_FIRST_USER_MFT; r < total_recs && (r >> 3) < got; ++r) {
                        if ((((unsigned int)buf[r >> 3] >> (r & 7u)) & 1u) == 0) {
                            free_recs++;
                        }
                    }
                    out->free_mft_records = free_recs;
                }
                free(buf);
            }
        }
        ntfs_attr_close(&bm);
    }

    pthread_rwlock_unlock(&vol->vol_rwlock);
    return NTFS_OK;
}
