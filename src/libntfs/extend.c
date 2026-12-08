/*
 * extend.c - $Extend System Metadata Files ($UsnJrnl, $ObjId, $Quota, $Reparse)
 *
 * Implements docs/spec/ntfs-core.md §5.6 & chkdsk-spec.md §3.4.
 */

#define _POSIX_C_SOURCE 200809L

#include "ntfs/extend.h"

#include "ntfs/attr.h"
#include "ntfs/endian.h"
#include "ntfs/index.h"
#include "ntfs/volume.h"

#include <stdlib.h>
#include <string.h>
#include <time.h>

/* UTF-16LE names of $Extend children */
static const uint8_t NTFS_EXT_OBJID[12]   = { '$',0, 'O',0, 'b',0, 'j',0, 'I',0, 'd',0 };
static const uint8_t NTFS_EXT_QUOTA[12]   = { '$',0, 'Q',0, 'u',0, 'o',0, 't',0, 'a',0 };
static const uint8_t NTFS_EXT_REPARSE[16] = { '$',0, 'R',0, 'e',0, 'p',0, 'a',0, 'r',0, 's',0, 'e',0 };
static const uint8_t NTFS_EXT_USNJRNL[16] = { '$',0, 'U',0, 's',0, 'n',0, 'J',0, 'r',0, 'n',0, 'l',0 };

/* UTF-16LE names of view indexes & streams */
static const uint8_t NTFS_IDX_R[4]    = { '$',0, 'R',0 };
static const uint8_t NTFS_IDX_O[4]    = { '$',0, 'O',0 };
static const uint8_t NTFS_IDX_Q[4]    = { '$',0, 'Q',0 };
static const uint8_t NTFS_STR_MAX[8]  = { '$',0, 'M',0, 'a',0, 'x',0 };
static const uint8_t NTFS_STR_J[4]    = { '$',0, 'J',0 };

#define NTFS_USN_PAGE_SIZE 4096u

/* ==========================================================================
 * $Extend Initialization (Mount-Time Discovery)
 * ========================================================================== */

ntfs_err_t ntfs_extend_init(ntfs_volume_t *vol) {
    if (!vol) {
        return NTFS_ERR_INVAL;
    }

    vol->extend_objid_mft   = 0;
    vol->extend_quota_mft   = 0;
    vol->extend_reparse_mft = 0;
    vol->extend_usnjrnl_mft = 0;

    ntfs_mft_ref_t ref = 0;
    if (ntfs_dir_lookup(vol, NTFS_MFT_EXTEND, NTFS_EXT_OBJID, 6u, false, &ref, NULL) == NTFS_OK) {
        vol->extend_objid_mft = NTFS_MFT_NO(ref);
    }
    if (ntfs_dir_lookup(vol, NTFS_MFT_EXTEND, NTFS_EXT_QUOTA, 6u, false, &ref, NULL) == NTFS_OK) {
        vol->extend_quota_mft = NTFS_MFT_NO(ref);
    }
    if (ntfs_dir_lookup(vol, NTFS_MFT_EXTEND, NTFS_EXT_REPARSE, 8u, false, &ref, NULL) == NTFS_OK) {
        vol->extend_reparse_mft = NTFS_MFT_NO(ref);
    }
    if (ntfs_dir_lookup(vol, NTFS_MFT_EXTEND, NTFS_EXT_USNJRNL, 8u, false, &ref, NULL) == NTFS_OK) {
        vol->extend_usnjrnl_mft = NTFS_MFT_NO(ref);
    }

    return NTFS_OK;
}

/* ==========================================================================
 * $Extend\$Reparse ($R Index, COLLATION_NTOFS_ULONGS = 0x13)
 * ========================================================================== */

ntfs_err_t ntfs_extend_reparse_insert(ntfs_volume_t *vol, uint32_t tag,
                                      ntfs_mft_ref_t mft_ref) {
    if (!vol) {
        return NTFS_ERR_INVAL;
    }
    if (vol->opts.read_only) {
        return NTFS_ERR_ROFS;
    }
    if (vol->extend_reparse_mft == 0) {
        return NTFS_OK;
    }

    uint8_t key[12];
    ntfs_put_le32(key + 0x00, tag);
    ntfs_put_le64(key + 0x04, mft_ref);

    pthread_mutex_lock(&vol->extend_lock);
    ntfs_err_t err = ntfs_view_index_insert(vol, vol->extend_reparse_mft,
                                            NTFS_IDX_R, 2u,
                                            NTFS_COLLATION_NTOFS_ULONGS,
                                            key, sizeof(key), NULL, 0u);
    pthread_mutex_unlock(&vol->extend_lock);
    return (err == NTFS_ERR_EXIST) ? NTFS_OK : err;
}

ntfs_err_t ntfs_extend_reparse_delete(ntfs_volume_t *vol, uint32_t tag,
                                      ntfs_mft_ref_t mft_ref) {
    if (!vol) {
        return NTFS_ERR_INVAL;
    }
    if (vol->opts.read_only) {
        return NTFS_ERR_ROFS;
    }
    if (vol->extend_reparse_mft == 0) {
        return NTFS_OK;
    }

    uint8_t key[12];
    ntfs_put_le32(key + 0x00, tag);
    ntfs_put_le64(key + 0x04, mft_ref);

    pthread_mutex_lock(&vol->extend_lock);
    ntfs_err_t err = ntfs_view_index_delete(vol, vol->extend_reparse_mft,
                                            NTFS_IDX_R, 2u,
                                            NTFS_COLLATION_NTOFS_ULONGS,
                                            key, sizeof(key));
    pthread_mutex_unlock(&vol->extend_lock);
    return (err == NTFS_ERR_NOENT) ? NTFS_OK : err;
}

/* ==========================================================================
 * $Extend\$ObjId ($O Index, COLLATION_NTOFS_ULONGS = 0x13)
 * ========================================================================== */

ntfs_err_t ntfs_extend_objid_delete(ntfs_volume_t *vol, const uint8_t object_id[16]) {
    if (!vol || !object_id) {
        return NTFS_ERR_INVAL;
    }
    if (vol->opts.read_only) {
        return NTFS_ERR_ROFS;
    }
    if (vol->extend_objid_mft == 0) {
        return NTFS_OK;
    }

    pthread_mutex_lock(&vol->extend_lock);
    ntfs_err_t err = ntfs_view_index_delete(vol, vol->extend_objid_mft,
                                            NTFS_IDX_O, 2u,
                                            NTFS_COLLATION_NTOFS_ULONGS,
                                            object_id, 16u);
    pthread_mutex_unlock(&vol->extend_lock);
    return (err == NTFS_ERR_NOENT) ? NTFS_OK : err;
}

/* ==========================================================================
 * $Extend\$Quota ($Q Index, COLLATION_NTOFS_ULONG = 0x10)
 * ========================================================================== */

ntfs_err_t ntfs_extend_quota_mark_out_of_date(ntfs_volume_t *vol) {
    if (!vol) {
        return NTFS_ERR_INVAL;
    }
    if (vol->opts.read_only || vol->extend_quota_mft == 0) {
        return NTFS_OK;
    }

    uint8_t key[4];
    ntfs_put_le32(key, 1u); /* Default quota record owner_id == 1 */

    uint8_t orig_qdata[256];
    uint8_t qdata[256];
    size_t  qlen = 0;

    pthread_mutex_lock(&vol->extend_lock);
    ntfs_err_t err = ntfs_view_index_lookup(vol, vol->extend_quota_mft,
                                            NTFS_IDX_Q, 2u,
                                            NTFS_COLLATION_NTOFS_ULONG,
                                            key, sizeof(key),
                                            qdata, sizeof(qdata), &qlen);
    if (err == NTFS_ERR_NOENT) {
        pthread_mutex_unlock(&vol->extend_lock);
        return NTFS_OK;
    }
    if (err != NTFS_OK) {
        pthread_mutex_unlock(&vol->extend_lock);
        return err;
    }
    if (qlen < 8u || qlen > sizeof(orig_qdata)) {
        pthread_mutex_unlock(&vol->extend_lock);
        return NTFS_ERR_CORRUPT;
    }

    uint32_t flags = ntfs_le32(qdata + 0x04);
    if ((flags & NTFS_QUOTA_FLAG_TRACKING_ENABLED) == 0u ||
        (flags & NTFS_QUOTA_FLAG_OUT_OF_DATE) != 0u) {
        pthread_mutex_unlock(&vol->extend_lock);
        return NTFS_OK;
    }

    memcpy(orig_qdata, qdata, qlen);
    flags |= NTFS_QUOTA_FLAG_OUT_OF_DATE;
    ntfs_put_le32(qdata + 0x04, flags);

    err = ntfs_view_index_delete(vol, vol->extend_quota_mft,
                                 NTFS_IDX_Q, 2u,
                                 NTFS_COLLATION_NTOFS_ULONG,
                                 key, sizeof(key));
    if (err != NTFS_OK) {
        pthread_mutex_unlock(&vol->extend_lock);
        return err;
    }

    err = ntfs_view_index_insert(vol, vol->extend_quota_mft,
                                 NTFS_IDX_Q, 2u,
                                 NTFS_COLLATION_NTOFS_ULONG,
                                 key, sizeof(key),
                                 qdata, qlen);
    if (err != NTFS_OK) {
        /* Best-effort restore of original quota record */
        (void)ntfs_view_index_insert(vol, vol->extend_quota_mft,
                                     NTFS_IDX_Q, 2u,
                                     NTFS_COLLATION_NTOFS_ULONG,
                                     key, sizeof(key),
                                     orig_qdata, qlen);
    }
    pthread_mutex_unlock(&vol->extend_lock);
    return err;
}

/* ==========================================================================
 * $Extend\$UsnJrnl ($Max & $J)
 * ========================================================================== */

ntfs_err_t ntfs_usn_read_max(ntfs_volume_t *vol, ntfs_usn_max_t *out) {
    if (!vol || !out) {
        return NTFS_ERR_INVAL;
    }
    if (vol->extend_usnjrnl_mft == 0) {
        return NTFS_ERR_NOENT;
    }

    ntfs_attr_handle_t max_attr;
    ntfs_err_t err = ntfs_attr_open(vol, vol->extend_usnjrnl_mft, NTFS_AT_DATA,
                                    NTFS_STR_MAX, 4u, &max_attr);
    if (err != NTFS_OK) {
        return err;
    }

    uint8_t buf[32];
    size_t nread = 0;
    err = ntfs_attr_pread(&max_attr, buf, sizeof(buf), 0, &nread);
    ntfs_attr_close(&max_attr);
    if (err != NTFS_OK) {
        return err;
    }
    if (nread < sizeof(buf)) {
        return NTFS_ERR_CORRUPT;
    }

    out->maximum_size     = ntfs_le64(buf + 0x00);
    out->allocation_delta = ntfs_le64(buf + 0x08);
    out->usn_id           = ntfs_le64(buf + 0x10);
    out->lowest_valid_usn = ntfs_le64(buf + 0x18);
    return NTFS_OK;
}

ntfs_err_t ntfs_usn_append_v2(ntfs_volume_t *vol, ntfs_mft_ref_t file_ref,
                              ntfs_mft_ref_t parent_ref, uint32_t reason,
                              uint32_t file_attrs,
                              const uint8_t *name_utf16le, uint8_t name_len,
                              uint64_t *out_usn) {
    if (!vol || (name_len > 0 && !name_utf16le)) {
        return NTFS_ERR_INVAL;
    }
    if (vol->extend_usnjrnl_mft == 0) {
        if (out_usn) {
            *out_usn = 0;
        }
        return NTFS_OK;
    }
    if (vol->opts.read_only) {
        return NTFS_ERR_ROFS;
    }
    if ((vol->vol_info.flags & NTFS_VOL_DELETE_USN_UNDERWAY) != 0u) {
        if (out_usn) {
            *out_usn = 0;
        }
        return NTFS_OK;
    }

    pthread_mutex_lock(&vol->extend_lock);

    ntfs_attr_handle_t j_attr;
    ntfs_err_t err = ntfs_attr_open(vol, vol->extend_usnjrnl_mft, NTFS_AT_DATA,
                                    NTFS_STR_J, 2u, &j_attr);
    if (err == NTFS_ERR_NOENT) {
        pthread_mutex_unlock(&vol->extend_lock);
        if (out_usn) {
            *out_usn = 0;
        }
        return NTFS_OK;
    }
    if (err != NTFS_OK) {
        pthread_mutex_unlock(&vol->extend_lock);
        return err;
    }

    size_t name_bytes = (size_t)name_len * 2u;
    size_t rec_len    = NTFS_ALIGN8(60u + name_bytes);
    if (rec_len > NTFS_USN_PAGE_SIZE) {
        ntfs_attr_close(&j_attr);
        pthread_mutex_unlock(&vol->extend_lock);
        return NTFS_ERR_NAMETOOLONG;
    }

    uint64_t usn = NTFS_ALIGN8(j_attr.data_size);
    uint64_t page_rem = NTFS_USN_PAGE_SIZE - (usn & (NTFS_USN_PAGE_SIZE - 1u));
    if (page_rem < rec_len) {
        /* Zero-fill remainder of current 4 KiB page so record does not straddle boundary */
        uint8_t *zeros = (uint8_t *)calloc(1u, (size_t)page_rem);
        if (!zeros) {
            ntfs_attr_close(&j_attr);
            pthread_mutex_unlock(&vol->extend_lock);
            return NTFS_ERR_NOMEM;
        }
        size_t nw = 0;
        err = ntfs_attr_pwrite(&j_attr, zeros, (size_t)page_rem, usn, &nw);
        free(zeros);
        if (err != NTFS_OK) {
            ntfs_attr_close(&j_attr);
            pthread_mutex_unlock(&vol->extend_lock);
            return err;
        }
        usn += page_rem;
    }

    uint8_t *rec = (uint8_t *)calloc(1u, rec_len);
    if (!rec) {
        ntfs_attr_close(&j_attr);
        pthread_mutex_unlock(&vol->extend_lock);
        return NTFS_ERR_NOMEM;
    }

    struct timespec ts;
    memset(&ts, 0, sizeof(ts));
    (void)clock_gettime(CLOCK_REALTIME, &ts);
    ntfs_time_t now = ntfs_timespec_to_time(ts);

    ntfs_put_le32(rec + 0x00, (uint32_t)rec_len);
    ntfs_put_le16(rec + 0x04, 2u); /* major_version = 2 */
    ntfs_put_le16(rec + 0x06, 0u); /* minor_version = 0 */
    ntfs_put_le64(rec + 0x08, file_ref);
    ntfs_put_le64(rec + 0x10, parent_ref);
    ntfs_put_le64(rec + 0x18, usn);
    ntfs_put_le64(rec + 0x20, now);
    ntfs_put_le32(rec + 0x28, reason);
    ntfs_put_le32(rec + 0x2C, 0u); /* source_info */
    ntfs_put_le32(rec + 0x30, 0u); /* security_id */
    ntfs_put_le32(rec + 0x34, file_attrs);
    ntfs_put_le16(rec + 0x38, (uint16_t)name_bytes);
    ntfs_put_le16(rec + 0x3A, 60u); /* file_name_offset */
    if (name_bytes > 0) {
        memcpy(rec + 0x3C, name_utf16le, name_bytes);
    }

    size_t nw = 0;
    err = ntfs_attr_pwrite(&j_attr, rec, rec_len, usn, &nw);
    free(rec);
    ntfs_attr_close(&j_attr);

    /* Enforce $Max (maximum_size + allocation_delta): advance lowest_valid_usn when exceeded */
    if (err == NTFS_OK) {
        ntfs_usn_max_t max_info;
        if (ntfs_usn_read_max(vol, &max_info) == NTFS_OK && max_info.maximum_size > 0u) {
            uint64_t new_end = usn + rec_len;
            uint64_t limit   = 0;
            if (!ntfs_add_u64(max_info.maximum_size, max_info.allocation_delta, &limit)) {
                limit = UINT64_MAX;
            }
            if (new_end > max_info.lowest_valid_usn &&
                (new_end - max_info.lowest_valid_usn) > limit) {
                uint64_t delta = (max_info.allocation_delta > 0u)
                                     ? max_info.allocation_delta
                                     : (max_info.maximum_size / 4u);
                uint32_t bpc = vol->boot.bytes_per_cluster;
                uint64_t min_delta = (bpc > NTFS_USN_PAGE_SIZE) ? (uint64_t)bpc : NTFS_USN_PAGE_SIZE;
                if (delta < min_delta) {
                    delta = min_delta;
                }
                uint64_t new_lowest = 0;
                if (!ntfs_add_u64(max_info.lowest_valid_usn, delta, &new_lowest) ||
                    new_lowest > usn) {
                    new_lowest = usn;
                }
                if (bpc > 0u) {
                    new_lowest = (new_lowest / bpc) * bpc;
                }
                if (new_lowest > max_info.lowest_valid_usn) {
                    ntfs_attr_handle_t max_h;
                    if (ntfs_attr_open(vol, vol->extend_usnjrnl_mft, NTFS_AT_DATA,
                                       NTFS_STR_MAX, 4u, &max_h) == NTFS_OK) {
                        uint8_t low_buf[8];
                        ntfs_put_le64(low_buf, new_lowest);
                        size_t mnw = 0;
                        (void)ntfs_attr_pwrite(&max_h, low_buf, sizeof(low_buf), 0x18u, &mnw);
                        ntfs_attr_close(&max_h);
                    }
                }
            }
        }
    }

    pthread_mutex_unlock(&vol->extend_lock);

    if (err == NTFS_OK && out_usn) {
        *out_usn = usn;
    }
    return err;
}
