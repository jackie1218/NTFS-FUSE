#include "ntfs/mft.h"

#include "ntfs/alloc.h"
#include "ntfs/attr.h"
#include "ntfs/cache.h"
#include "ntfs/endian.h"
#include "ntfs/io.h"
#include "ntfs/runlist.h"
#include "ntfs/usa.h"
#include "ntfs/volume.h"

#include <stdlib.h>
#include <string.h>

ntfs_err_t ntfs_mft_parse_hdr(const uint8_t *buf, size_t len, ntfs_mft_hdr_t *out) {
    if (buf == NULL || out == NULL || len < NTFS_MFT_HDR_MIN_SIZE) {
        return NTFS_ERR_INVAL;
    }

    memset(out, 0, sizeof(*out));
    out->magic              = ntfs_le32(buf + 0x00);
    out->usa_offset         = ntfs_le16(buf + 0x04);
    out->usa_count          = ntfs_le16(buf + 0x06);
    out->lsn                = ntfs_sle64(buf + 0x08);
    out->sequence_number    = ntfs_le16(buf + 0x10);
    out->link_count         = ntfs_le16(buf + 0x12);
    out->attrs_offset       = ntfs_le16(buf + 0x14);
    out->flags              = ntfs_le16(buf + 0x16);
    out->bytes_in_use       = ntfs_le32(buf + 0x18);
    out->bytes_allocated    = ntfs_le32(buf + 0x1C);
    out->base_mft_record    = ntfs_le64(buf + 0x20);
    out->next_attr_instance = ntfs_le16(buf + 0x28);

    if (len >= NTFS_MFT_HDR_V31_SIZE && out->usa_offset >= NTFS_MFT_HDR_V31_SIZE) {
        out->mft_record_number = ntfs_le32(buf + 0x2C);
    }
    return NTFS_OK;
}

ntfs_err_t ntfs_mft_write_hdr(uint8_t *buf, size_t len, const ntfs_mft_hdr_t *hdr) {
    if (buf == NULL || hdr == NULL || len < NTFS_MFT_HDR_MIN_SIZE) {
        return NTFS_ERR_INVAL;
    }

    ntfs_put_le32(buf + 0x00, hdr->magic);
    ntfs_put_le16(buf + 0x04, hdr->usa_offset);
    ntfs_put_le16(buf + 0x06, hdr->usa_count);
    ntfs_put_sle64(buf + 0x08, hdr->lsn);
    ntfs_put_le16(buf + 0x10, hdr->sequence_number);
    ntfs_put_le16(buf + 0x12, hdr->link_count);
    ntfs_put_le16(buf + 0x14, hdr->attrs_offset);
    ntfs_put_le16(buf + 0x16, hdr->flags);
    ntfs_put_le32(buf + 0x18, hdr->bytes_in_use);
    ntfs_put_le32(buf + 0x1C, hdr->bytes_allocated);
    ntfs_put_le64(buf + 0x20, hdr->base_mft_record);
    ntfs_put_le16(buf + 0x28, hdr->next_attr_instance);

    if (len >= NTFS_MFT_HDR_V31_SIZE && hdr->usa_offset >= NTFS_MFT_HDR_V31_SIZE) {
        ntfs_put_le16(buf + 0x2A, 0u);
        ntfs_put_le32(buf + 0x2C, hdr->mft_record_number);
    }
    return NTFS_OK;
}

ntfs_err_t ntfs_mft_validate_record(const uint8_t *buf, size_t frs_size,
                                    ntfs_mft_no_t expected_no, bool strict) {
    if (buf == NULL || frs_size < NTFS_USA_STRIDE || (frs_size % NTFS_USA_STRIDE) != 0u) {
        return NTFS_ERR_INVAL;
    }

    ntfs_mft_hdr_t hdr;
    ntfs_err_t err = ntfs_mft_parse_hdr(buf, frs_size, &hdr);
    if (err != NTFS_OK) {
        return err;
    }

    if (hdr.magic != NTFS_MFT_MAGIC_FILE) {
        return NTFS_ERR_CORRUPT;
    }

    err = ntfs_usa_validate_header(buf, frs_size, NTFS_MFT_HDR_MIN_SIZE, NULL, NULL);
    if (err != NTFS_OK) {
        return err;
    }

    if (hdr.bytes_allocated != frs_size) {
        return NTFS_ERR_CORRUPT;
    }

    size_t usa_end = (size_t)hdr.usa_offset + (size_t)hdr.usa_count * 2u;
    if ((size_t)hdr.attrs_offset < usa_end || (hdr.attrs_offset & 7u) != 0u) {
        return NTFS_ERR_CORRUPT;
    }
    if (hdr.bytes_in_use < (uint32_t)hdr.attrs_offset + 4u ||
        hdr.bytes_in_use > hdr.bytes_allocated ||
        (hdr.bytes_in_use & 7u) != 0u) {
        return NTFS_ERR_CORRUPT;
    }

    if (strict) {
        if ((hdr.flags & NTFS_MFT_REC_IN_USE) != 0u && hdr.sequence_number == 0u) {
            return NTFS_ERR_CORRUPT;
        }
        if (hdr.usa_offset >= NTFS_MFT_HDR_V31_SIZE && hdr.mft_record_number != 0u &&
            hdr.mft_record_number != (uint32_t)(expected_no & 0xFFFFFFFFULL)) {
            return NTFS_ERR_CORRUPT;
        }
    }

    /* Validate attribute chain framing */
    size_t off = hdr.attrs_offset;
    uint32_t prev_type = 0;
    bool found_end = false;

    while (off + 4u <= (size_t)hdr.bytes_in_use) {
        uint32_t atype = ntfs_le32(buf + off);
        if (atype == NTFS_AT_END) {
            found_end = true;
            break;
        }

        ntfs_attr_hdr_t ahdr;
        err = ntfs_attr_parse_hdr(buf + off, (size_t)hdr.bytes_in_use - off, &ahdr);
        if (err != NTFS_OK) {
            return NTFS_ERR_CORRUPT;
        }
        if (strict && ahdr.type < prev_type) {
            return NTFS_ERR_CORRUPT;
        }
        prev_type = ahdr.type;
        off += ahdr.length;
    }

    if (!found_end) {
        return NTFS_ERR_CORRUPT;
    }
    return NTFS_OK;
}

ntfs_err_t ntfs_mft_init_record(uint8_t *buf, size_t frs_size,
                                ntfs_mft_no_t mft_no, uint16_t seq_no,
                                uint16_t flags, ntfs_mft_ref_t base_ref) {
    if (buf == NULL || frs_size < NTFS_USA_STRIDE || (frs_size % NTFS_USA_STRIDE) != 0u ||
        frs_size > 65536u) {
        return NTFS_ERR_INVAL;
    }

    memset(buf, 0, frs_size);

    uint16_t usa_offset = NTFS_MFT_HDR_V31_SIZE;
    uint16_t usa_count  = (uint16_t)(1u + (frs_size / NTFS_USA_STRIDE));
    uint16_t attrs_off  = (uint16_t)NTFS_ALIGN8((size_t)usa_offset + (size_t)usa_count * 2u);
    uint32_t bytes_used = (uint32_t)attrs_off + 8u; /* 4B AT_END + 4B align8 */

    if ((size_t)bytes_used > frs_size) {
        return NTFS_ERR_INVAL;
    }

    ntfs_mft_hdr_t hdr;
    memset(&hdr, 0, sizeof(hdr));
    hdr.magic              = NTFS_MFT_MAGIC_FILE;
    hdr.usa_offset         = usa_offset;
    hdr.usa_count          = usa_count;
    hdr.lsn                = 0;
    hdr.sequence_number    = (seq_no == 0u) ? 1u : seq_no;
    hdr.link_count         = 0;
    hdr.attrs_offset       = attrs_off;
    hdr.flags              = (uint16_t)(flags | NTFS_MFT_REC_IN_USE);
    hdr.bytes_in_use       = bytes_used;
    hdr.bytes_allocated    = (uint32_t)frs_size;
    hdr.base_mft_record    = base_ref;
    hdr.next_attr_instance = 0;
    hdr.mft_record_number  = (uint32_t)(mft_no & 0xFFFFFFFFULL);

    ntfs_err_t err = ntfs_mft_write_hdr(buf, frs_size, &hdr);
    if (err != NTFS_OK) {
        return err;
    }

    ntfs_put_le32(buf + attrs_off, NTFS_AT_END);
    return NTFS_OK;
}

/*
 * Helper: read or write a raw MFT record at byte offset `mft_no * frs_size`
 * through a runlist (or direct LCN fallback during bootstrap when runlist is empty).
 */
static ntfs_err_t mft_rw_raw(ntfs_volume_t *vol, ntfs_runlist_t *rl,
                             uint64_t fallback_start_lcn,
                             ntfs_mft_no_t mft_no, uint8_t *buf, bool is_write) {
    uint32_t frs_size = vol->boot.mft_record_size;
    uint32_t bpc = vol->boot.bytes_per_cluster;
    if (frs_size == 0u || bpc == 0u) {
        return NTFS_ERR_INVAL;
    }

    uint64_t stream_off = 0;
    if (!ntfs_mul_u64(mft_no, (uint64_t)frs_size, &stream_off)) {
        return NTFS_ERR_OVERFLOW;
    }

    bool lock_mft_rl = (rl == &vol->mft_runlist);
    if (lock_mft_rl) {
        pthread_rwlock_rdlock(&vol->mft_runlist_lock);
    }
    bool use_fallback = (rl == NULL || rl->count == 0u);
    if (lock_mft_rl) {
        pthread_rwlock_unlock(&vol->mft_runlist_lock);
    }

    if (use_fallback) {
        /* Bootstrap fallback: contiguous from fallback_start_lcn */
        uint64_t base_off = 0;
        uint64_t disk_off = 0;
        if (!ntfs_mul_u64(fallback_start_lcn, (uint64_t)bpc, &base_off) ||
            !ntfs_add_u64(base_off, stream_off, &disk_off)) {
            return NTFS_ERR_OVERFLOW;
        }
        return is_write ? ntfs_io_pwrite(vol->io, buf, frs_size, disk_off)
                        : ntfs_io_pread(vol->io, buf, frs_size, disk_off);
    }

    size_t done = 0;
    while (done < frs_size) {
        uint64_t cur_off = stream_off + (uint64_t)done;
        ntfs_vcn_t vcn = (ntfs_vcn_t)(cur_off >> vol->boot.cluster_shift);
        size_t in_cluster = (size_t)(cur_off & ((uint64_t)bpc - 1u));

        ntfs_lcn_t lcn = NTFS_LCN_HOLE;
        uint64_t contig = 0;
        if (lock_mft_rl) {
            pthread_rwlock_rdlock(&vol->mft_runlist_lock);
        }
        ntfs_err_t err = ntfs_runlist_vcn_to_lcn(rl, vcn, &lcn, &contig);
        if (lock_mft_rl) {
            pthread_rwlock_unlock(&vol->mft_runlist_lock);
        }
        if (err != NTFS_OK) {
            return err;
        }
        if (lcn == NTFS_LCN_HOLE) {
            return NTFS_ERR_CORRUPT;
        }

        uint64_t avail_bytes = 0;
        if (!ntfs_mul_u64(contig, (uint64_t)bpc, &avail_bytes)) {
            avail_bytes = UINT64_MAX;
        }
        avail_bytes -= (uint64_t)in_cluster;

        size_t chunk = frs_size - done;
        if ((uint64_t)chunk > avail_bytes) {
            chunk = (size_t)avail_bytes;
        }

        uint64_t disk_off = 0;
        if (!ntfs_mul_u64((uint64_t)lcn, (uint64_t)bpc, &disk_off) ||
            !ntfs_add_u64(disk_off, (uint64_t)in_cluster, &disk_off)) {
            return NTFS_ERR_OVERFLOW;
        }

        err = is_write ? ntfs_io_pwrite(vol->io, buf + done, chunk, disk_off)
                       : ntfs_io_pread(vol->io, buf + done, chunk, disk_off);
        if (err != NTFS_OK) {
            return err;
        }
        done += chunk;
    }

    return NTFS_OK;
}

ntfs_err_t ntfs_mft_read_record(ntfs_volume_t *vol, ntfs_mft_no_t mft_no,
                                uint8_t *out_buf) {
    if (vol == NULL || out_buf == NULL || vol->io == NULL) {
        return NTFS_ERR_INVAL;
    }

    uint32_t frs_size = vol->boot.mft_record_size;
    if (frs_size < NTFS_USA_STRIDE) {
        return NTFS_ERR_INVAL;
    }

    if (vol->mft_cache != NULL && ntfs_mft_cache_get(vol->mft_cache, mft_no, out_buf)) {
        return NTFS_OK;
    }

    ntfs_err_t err = mft_rw_raw(vol, &vol->mft_runlist, vol->boot.mft_lcn,
                                mft_no, out_buf, false);
    if (err == NTFS_OK) {
        err = ntfs_usa_unfixup(out_buf, frs_size, NTFS_MFT_HDR_MIN_SIZE, NULL);
    }

    /* Fallback to $MFTMirr for mirrored system records if primary is damaged */
    if (err != NTFS_OK && mft_no < (ntfs_mft_no_t)vol->boot.mftmirr_records) {
        ntfs_err_t merr = mft_rw_raw(vol, &vol->mftmirr_runlist, vol->boot.mftmirr_lcn,
                                     mft_no, out_buf, false);
        if (merr == NTFS_OK) {
            merr = ntfs_usa_unfixup(out_buf, frs_size, NTFS_MFT_HDR_MIN_SIZE, NULL);
        }
        if (merr == NTFS_OK) {
            err = NTFS_OK;
        }
    }

    if (err != NTFS_OK) {
        return err;
    }

    if (vol->mft_cache != NULL) {
        (void)ntfs_mft_cache_put(vol->mft_cache, mft_no, out_buf, false, 0);
    }
    return NTFS_OK;
}

ntfs_err_t ntfs_mft_write_record(ntfs_volume_t *vol, ntfs_mft_no_t mft_no,
                                 const uint8_t *buf) {
    if (vol == NULL || buf == NULL || vol->io == NULL) {
        return NTFS_ERR_INVAL;
    }
    if (vol->opts.read_only || vol->io->read_only) {
        return NTFS_ERR_ROFS;
    }

    uint32_t frs_size = vol->boot.mft_record_size;
    uint8_t *copy = (uint8_t *)malloc(frs_size);
    if (copy == NULL) {
        return NTFS_ERR_NOMEM;
    }
    memcpy(copy, buf, frs_size);

    ntfs_err_t err = ntfs_usa_fixup(copy, frs_size, NTFS_MFT_HDR_MIN_SIZE);
    if (err != NTFS_OK) {
        free(copy);
        return err;
    }

    err = mft_rw_raw(vol, &vol->mft_runlist, vol->boot.mft_lcn,
                     mft_no, copy, true);
    if (err != NTFS_OK) {
        free(copy);
        return err;
    }

    /* Synchronously mirror records 0..mftmirr_records-1 to $MFTMirr */
    if (mft_no < (ntfs_mft_no_t)vol->boot.mftmirr_records) {
        err = mft_rw_raw(vol, &vol->mftmirr_runlist, vol->boot.mftmirr_lcn,
                         mft_no, copy, true);
        if (err != NTFS_OK) {
            free(copy);
            return err;
        }
    }

    if (vol->mft_cache != NULL) {
        /* Unfixup copy so the cached record retains the newly incremented USN */
        const uint8_t *cache_src = buf;
        if (ntfs_usa_unfixup(copy, frs_size, NTFS_MFT_HDR_MIN_SIZE, NULL) == NTFS_OK) {
            cache_src = copy;
        }
        ntfs_mft_hdr_t hdr;
        ntfs_lsn_t lsn = 0;
        if (ntfs_mft_parse_hdr(cache_src, frs_size, &hdr) == NTFS_OK) {
            lsn = hdr.lsn;
        }
        (void)ntfs_mft_cache_put(vol->mft_cache, mft_no, cache_src, false, lsn);
    }

    free(copy);
    return NTFS_OK;
}

static ntfs_err_t find_free_mft_bit(ntfs_attr_handle_t *bmp_attr,
                                    uint64_t max_records,
                                    ntfs_mft_no_t *out_mft_no,
                                    unsigned *out_free_count_up_to_4) {
    uint64_t total_bits = bmp_attr->data_size * 8ULL;
    if (max_records > 0u && total_bits > max_records) {
        total_bits = max_records;
    }

    uint8_t chunk[4096];
    uint64_t byte_off = NTFS_FIRST_USER_MFT / 8ULL;
    unsigned found_cnt = 0u;
    ntfs_mft_no_t first_free = 0u;

    while (byte_off * 8ULL < total_bits) {
        size_t nread = 0;
        ntfs_err_t err = ntfs_attr_pread(bmp_attr, chunk, sizeof(chunk), byte_off, &nread);
        if (err != NTFS_OK) {
            return err;
        }
        if (nread == 0u) {
            break;
        }
        for (size_t i = 0; i < nread; ++i) {
            if (chunk[i] == 0xFFu) {
                continue;
            }
            for (unsigned bit = 0; bit < 8u; ++bit) {
                uint64_t idx = (byte_off + (uint64_t)i) * 8ULL + (uint64_t)bit;
                if (idx < NTFS_FIRST_USER_MFT) {
                    continue;
                }
                if (idx >= total_bits) {
                    goto done;
                }
                if ((chunk[i] & (uint8_t)(1u << bit)) == 0u) {
                    if (found_cnt == 0u) {
                        first_free = idx;
                    }
                    found_cnt++;
                    if (out_free_count_up_to_4 == NULL || found_cnt >= 4u) {
                        goto done;
                    }
                }
            }
        }
        byte_off += (uint64_t)nread;
    }

done:
    if (out_free_count_up_to_4 != NULL) {
        *out_free_count_up_to_4 = found_cnt;
    }
    if (found_cnt > 0u) {
        *out_mft_no = first_free;
        return NTFS_OK;
    }
    return NTFS_ERR_NOSPC;
}

static ntfs_err_t set_mft_bitmap_bit(ntfs_attr_handle_t *bmp_attr,
                                     ntfs_mft_no_t mft_no, bool allocated) {
    uint64_t byte_off = mft_no / 8ULL;
    uint8_t mask = (uint8_t)(1u << (mft_no & 7ULL));
    uint8_t b = 0;
    size_t nread = 0;

    ntfs_err_t err = ntfs_attr_pread(bmp_attr, &b, 1u, byte_off, &nread);
    if (err != NTFS_OK) {
        return err;
    }
    if (nread != 1u) {
        return NTFS_ERR_NOSPC;
    }

    if (allocated) {
        b |= mask;
    } else {
        b &= (uint8_t)(~mask);
    }

    size_t nwritten = 0;
    return ntfs_attr_pwrite(bmp_attr, &b, 1u, byte_off, &nwritten);
}

/*
 * Per-thread re-entrancy guards for vol->mft_alloc_lock and ntfs_mft_expand:
 * prevents self-deadlock and infinite recursion when $MFT expansion or
 * $MFT:$BITMAP pwrite spills MFT #0 and re-enters ntfs_mft_alloc_record.
 */
static _Thread_local unsigned g_mft_alloc_lock_depth = 0u;
static _Thread_local bool     g_in_mft_expand = false;

static void mft_alloc_lock_enter(ntfs_volume_t *vol) {
    if (g_mft_alloc_lock_depth == 0u) {
        pthread_mutex_lock(&vol->mft_alloc_lock);
    }
    g_mft_alloc_lock_depth++;
}

static void mft_alloc_lock_leave(ntfs_volume_t *vol) {
    if (g_mft_alloc_lock_depth > 0u) {
        g_mft_alloc_lock_depth--;
        if (g_mft_alloc_lock_depth == 0u) {
            pthread_mutex_unlock(&vol->mft_alloc_lock);
        }
    }
}

ntfs_err_t ntfs_mft_alloc_record(ntfs_volume_t *vol, uint16_t flags,
                                 ntfs_mft_ref_t base_ref,
                                 ntfs_mft_no_t *out_no, uint16_t *out_seq,
                                 uint8_t *out_buf) {
    if (vol == NULL || out_no == NULL) {
        return NTFS_ERR_INVAL;
    }
    if (vol->opts.read_only || (vol->io != NULL && vol->io->read_only)) {
        return NTFS_ERR_ROFS;
    }

    mft_alloc_lock_enter(vol);

    ntfs_attr_handle_t bmp;
    ntfs_err_t err = ntfs_attr_open(vol, NTFS_MFT_MFT, NTFS_AT_BITMAP, NULL, 0u, &bmp);
    if (err != NTFS_OK) {
        mft_alloc_lock_leave(vol);
        return err;
    }

    ntfs_mft_no_t mft_no = 0;
    unsigned free_cnt = 0u;
    err = find_free_mft_bit(&bmp, vol->mft_record_count, &mft_no,
                            g_in_mft_expand ? NULL : &free_cnt);

    /*
     * Proactively expand $MFT when < 4 free user slots remain (outside expansion)
     * so MFT #0 always has spare slots if it spills during expansion, and NEVER
     * recurse into ntfs_mft_expand when already expanding.
     */
    if (!g_in_mft_expand && (err == NTFS_ERR_NOSPC || (err == NTFS_OK && free_cnt < 4u))) {
        bool had_slot = (err == NTFS_OK);
        ntfs_attr_close(&bmp);

        g_in_mft_expand = true;
        ntfs_err_t exp_err = ntfs_mft_expand(vol, 16u);
        g_in_mft_expand = false;

        if (exp_err != NTFS_OK && !had_slot) {
            mft_alloc_lock_leave(vol);
            return exp_err;
        }
        err = ntfs_attr_open(vol, NTFS_MFT_MFT, NTFS_AT_BITMAP, NULL, 0u, &bmp);
        if (err != NTFS_OK) {
            mft_alloc_lock_leave(vol);
            return err;
        }
        err = find_free_mft_bit(&bmp, vol->mft_record_count, &mft_no, NULL);
    }

    if (err != NTFS_OK) {
        ntfs_attr_close(&bmp);
        mft_alloc_lock_leave(vol);
        return err;
    }

    err = set_mft_bitmap_bit(&bmp, mft_no, true);
    ntfs_attr_close(&bmp);
    if (err != NTFS_OK) {
        mft_alloc_lock_leave(vol);
        return err;
    }

    uint32_t frs_size = vol->boot.mft_record_size;
    uint8_t *rec = (uint8_t *)malloc(frs_size);
    if (rec == NULL) {
        if (ntfs_attr_open(vol, NTFS_MFT_MFT, NTFS_AT_BITMAP, NULL, 0u, &bmp) == NTFS_OK) {
            (void)set_mft_bitmap_bit(&bmp, mft_no, false);
            ntfs_attr_close(&bmp);
        }
        mft_alloc_lock_leave(vol);
        return NTFS_ERR_NOMEM;
    }

    /* Preserve sequence number from previous use if record header is readable */
    uint16_t seq = 1u;
    if (ntfs_mft_read_record(vol, mft_no, rec) == NTFS_OK) {
        ntfs_mft_hdr_t old_hdr;
        if (ntfs_mft_parse_hdr(rec, frs_size, &old_hdr) == NTFS_OK &&
            old_hdr.magic == NTFS_MFT_MAGIC_FILE && old_hdr.sequence_number != 0u) {
            seq = old_hdr.sequence_number;
        }
    }

    err = ntfs_mft_init_record(rec, frs_size, mft_no, seq, flags, base_ref);
    if (err == NTFS_OK) {
        err = ntfs_mft_write_record(vol, mft_no, rec);
    }

    if (err == NTFS_OK) {
        *out_no = mft_no;
        if (out_seq != NULL) {
            *out_seq = seq;
        }
        if (out_buf != NULL) {
            memcpy(out_buf, rec, frs_size);
        }
    } else {
        /* Roll back $MFT:$BITMAP bit on init/write failure */
        if (ntfs_attr_open(vol, NTFS_MFT_MFT, NTFS_AT_BITMAP, NULL, 0u, &bmp) == NTFS_OK) {
            (void)set_mft_bitmap_bit(&bmp, mft_no, false);
            ntfs_attr_close(&bmp);
        }
    }

    free(rec);
    mft_alloc_lock_leave(vol);
    return err;
}

ntfs_err_t ntfs_mft_free_record(ntfs_volume_t *vol, ntfs_mft_no_t mft_no) {
    if (vol == NULL || mft_no < NTFS_FIRST_USER_MFT) {
        return NTFS_ERR_INVAL;
    }
    if (vol->opts.read_only || (vol->io != NULL && vol->io->read_only)) {
        return NTFS_ERR_ROFS;
    }

    mft_alloc_lock_enter(vol);

    uint32_t frs_size = vol->boot.mft_record_size;
    uint8_t *rec = (uint8_t *)malloc(frs_size);
    if (rec == NULL) {
        mft_alloc_lock_leave(vol);
        return NTFS_ERR_NOMEM;
    }

    ntfs_err_t err = ntfs_mft_read_record(vol, mft_no, rec);
    if (err == NTFS_OK) {
        ntfs_mft_hdr_t hdr;
        err = ntfs_mft_parse_hdr(rec, frs_size, &hdr);
        if (err == NTFS_OK && hdr.magic == NTFS_MFT_MAGIC_FILE) {
            hdr.flags &= (uint16_t)(~NTFS_MFT_REC_IN_USE);
            hdr.link_count = 0u;
            hdr.sequence_number = (hdr.sequence_number == 0xFFFFu)
                                      ? 1u
                                      : (uint16_t)(hdr.sequence_number + 1u);
            if (hdr.sequence_number == 0u) {
                hdr.sequence_number = 1u;
            }
            (void)ntfs_mft_write_hdr(rec, frs_size, &hdr);
            err = ntfs_mft_write_record(vol, mft_no, rec);
        }
    }
    free(rec);

    if (err == NTFS_OK) {
        ntfs_attr_handle_t bmp;
        err = ntfs_attr_open(vol, NTFS_MFT_MFT, NTFS_AT_BITMAP, NULL, 0u, &bmp);
        if (err == NTFS_OK) {
            err = set_mft_bitmap_bit(&bmp, mft_no, false);
            ntfs_attr_close(&bmp);
        }
    }

    mft_alloc_lock_leave(vol);
    return err;
}

ntfs_err_t ntfs_mft_sync_mirror(ntfs_volume_t *vol) {
    if (vol == NULL || vol->io == NULL) {
        return NTFS_ERR_INVAL;
    }
    if (vol->opts.read_only || vol->io->read_only) {
        return NTFS_ERR_ROFS;
    }

    uint32_t frs_size = vol->boot.mft_record_size;
    uint8_t *raw = (uint8_t *)malloc(frs_size);
    if (raw == NULL) {
        return NTFS_ERR_NOMEM;
    }

    ntfs_err_t err = NTFS_OK;
    for (uint32_t i = 0; i < vol->boot.mftmirr_records; ++i) {
        err = mft_rw_raw(vol, &vol->mft_runlist, vol->boot.mft_lcn,
                         (ntfs_mft_no_t)i, raw, false);
        if (err != NTFS_OK) {
            break;
        }
        err = mft_rw_raw(vol, &vol->mftmirr_runlist, vol->boot.mftmirr_lcn,
                         (ntfs_mft_no_t)i, raw, true);
        if (err != NTFS_OK) {
            break;
        }
    }

    free(raw);
    if (err != NTFS_OK) {
        return err;
    }
    return ntfs_io_sync(vol->io);
}
