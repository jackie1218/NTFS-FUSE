/*
 * reparse.c - NTFS Reparse Point Codecs ($REPARSE_POINT 0xC0) & $R Index Sync
 *
 * Implements Win32 symlinks, junctions/mount points, WSL symlinks & special
 * files, WOF, cloud tags, and $Extend\$Reparse synchronization per
 * docs/spec/ntfs-core.md §5.4.
 */

#include "ntfs/reparse.h"

#include "ntfs/alloc.h"
#include "ntfs/attr.h"
#include "ntfs/endian.h"
#include "ntfs/extend.h"
#include "ntfs/index.h"
#include "ntfs/mft.h"
#include "ntfs/name.h"
#include "ntfs/volume.h"

#include <stdlib.h>
#include <string.h>

#define NTFS_REPARSE_MAX_LEN 16384u

/* ==========================================================================
 * Path Translation Helpers (Windows NT/Win32 <-> POSIX)
 * ========================================================================== */

static void translate_win_to_posix(const char *src, size_t src_len,
                                   bool is_relative,
                                   char *dst, size_t dst_cap, size_t *out_len) {
    char tmp[4096];
    size_t n = src_len < sizeof(tmp) - 1u ? src_len : sizeof(tmp) - 1u;
    for (size_t i = 0; i < n; ++i) {
        tmp[i] = (src[i] == '\\') ? '/' : src[i];
    }
    tmp[n] = '\0';

    const char *p = tmp;
    size_t plen   = n;

    if (!is_relative) {
        /* Strip leading "/??/" or "//?/" NT device prefix */
        if (plen >= 4u &&
            ((p[0] == '/' && p[1] == '?' && p[2] == '?' && p[3] == '/') ||
             (p[0] == '/' && p[1] == '/' && p[2] == '?' && p[3] == '/'))) {
            p += 4u;
            plen -= 4u;
        }
        /* Strip drive letter "X:" if followed by '/' (e.g. "C:/foo" -> "/foo") */
        if (plen >= 3u &&
            ((p[0] >= 'A' && p[0] <= 'Z') || (p[0] >= 'a' && p[0] <= 'z')) &&
            p[1] == ':' && p[2] == '/') {
            p += 2u;
            plen -= 2u;
        }
    }

    size_t copy_len = plen < (dst_cap - 1u) ? plen : (dst_cap - 1u);
    memcpy(dst, p, copy_len);
    dst[copy_len] = '\0';
    if (out_len) {
        *out_len = copy_len;
    }
}

/* ==========================================================================
 * Reparse Point Parser
 * ========================================================================== */

ntfs_err_t ntfs_reparse_parse(const uint8_t *raw, size_t raw_len,
                              ntfs_reparse_info_t *out) {
    if (!raw || !out || raw_len < 8u || raw_len > NTFS_REPARSE_MAX_LEN) {
        return NTFS_ERR_CORRUPT;
    }
    memset(out, 0, sizeof(*out));

    uint32_t tag      = ntfs_le32(raw + 0x00);
    uint16_t data_len = ntfs_le16(raw + 0x04);
    if (tag == 0u) {
        return NTFS_ERR_CORRUPT;
    }

    bool   is_ms    = (tag & NTFS_REPARSE_TAG_MICROSOFT) != 0u;
    size_t hdr_size = is_ms ? 8u : 24u;
    if (!ntfs_range_ok(hdr_size, data_len, raw_len)) {
        return NTFS_ERR_CORRUPT;
    }

    out->tag         = tag;
    out->data_length = data_len;

    const uint8_t *payload = raw + hdr_size;

    switch (tag) {
    case NTFS_REPARSE_TAG_SYMLINK: {
        if (data_len < 12u) {
            return NTFS_ERR_CORRUPT;
        }
        uint16_t sub_off = ntfs_le16(payload + 0x00);
        uint16_t sub_len = ntfs_le16(payload + 0x02);
        uint16_t prt_off = ntfs_le16(payload + 0x04);
        uint16_t prt_len = ntfs_le16(payload + 0x06);
        uint32_t flags   = ntfs_le32(payload + 0x08);

        const uint8_t *pbuf = payload + 0x0C;
        size_t         plen = (size_t)data_len - 12u;

        if ((sub_off & 1u) != 0u || (sub_len & 1u) != 0u ||
            !ntfs_range_ok(sub_off, sub_len, plen)) {
            return NTFS_ERR_CORRUPT;
        }
        if ((prt_off & 1u) != 0u || (prt_len & 1u) != 0u ||
            !ntfs_range_ok(prt_off, prt_len, plen)) {
            return NTFS_ERR_CORRUPT;
        }

        out->symlink_flags = flags;
        const uint8_t *src_u16 = (sub_len > 0) ? (pbuf + sub_off) : (pbuf + prt_off);
        size_t src_chars       = (sub_len > 0) ? (sub_len / 2u) : (prt_len / 2u);

        char utf8_tmp[4096];
        size_t utf8_len = 0;
        ntfs_err_t err = ntfs_utf16le_to_utf8(src_u16, src_chars,
                                              utf8_tmp, sizeof(utf8_tmp), &utf8_len);
        if (err != NTFS_OK) {
            return err;
        }
        bool is_rel = (flags & NTFS_SYMLINK_FLAG_RELATIVE) != 0u;
        translate_win_to_posix(utf8_tmp, utf8_len, is_rel,
                               out->target_utf8, sizeof(out->target_utf8),
                               &out->target_len);
        return NTFS_OK;
    }

    case NTFS_REPARSE_TAG_MOUNT_POINT: {
        if (data_len < 8u) {
            return NTFS_ERR_CORRUPT;
        }
        uint16_t sub_off = ntfs_le16(payload + 0x00);
        uint16_t sub_len = ntfs_le16(payload + 0x02);
        uint16_t prt_off = ntfs_le16(payload + 0x04);
        uint16_t prt_len = ntfs_le16(payload + 0x06);

        const uint8_t *pbuf = payload + 0x08;
        size_t         plen = (size_t)data_len - 8u;

        if ((sub_off & 1u) != 0u || (sub_len & 1u) != 0u ||
            !ntfs_range_ok(sub_off, sub_len, plen)) {
            return NTFS_ERR_CORRUPT;
        }
        if ((prt_off & 1u) != 0u || (prt_len & 1u) != 0u ||
            !ntfs_range_ok(prt_off, prt_len, plen)) {
            return NTFS_ERR_CORRUPT;
        }

        const uint8_t *src_u16 = (sub_len > 0) ? (pbuf + sub_off) : (pbuf + prt_off);
        size_t src_chars       = (sub_len > 0) ? (sub_len / 2u) : (prt_len / 2u);

        char utf8_tmp[4096];
        size_t utf8_len = 0;
        ntfs_err_t err = ntfs_utf16le_to_utf8(src_u16, src_chars,
                                              utf8_tmp, sizeof(utf8_tmp), &utf8_len);
        if (err != NTFS_OK) {
            return err;
        }
        translate_win_to_posix(utf8_tmp, utf8_len, false,
                               out->target_utf8, sizeof(out->target_utf8),
                               &out->target_len);
        return NTFS_OK;
    }

    case NTFS_REPARSE_TAG_LX_SYMLINK: {
        if (data_len < 4u) {
            return NTFS_ERR_CORRUPT;
        }
        uint32_t ver = ntfs_le32(payload + 0x00);
        if (ver != 2u) {
            return NTFS_ERR_CORRUPT;
        }
        size_t tlen = (size_t)data_len - 4u;
        size_t copy = tlen < sizeof(out->target_utf8) - 1u
                          ? tlen
                          : sizeof(out->target_utf8) - 1u;
        if (copy > 0) {
            memcpy(out->target_utf8, payload + 4u, copy);
        }
        out->target_utf8[copy] = '\0';
        out->target_len        = copy;
        return NTFS_OK;
    }

    case NTFS_REPARSE_TAG_AF_UNIX:
    case NTFS_REPARSE_TAG_LX_FIFO:
    case NTFS_REPARSE_TAG_LX_CHR:
    case NTFS_REPARSE_TAG_LX_BLK:
        return NTFS_OK;

    case NTFS_REPARSE_TAG_WOF: {
        if (data_len < 16u) {
            return NTFS_ERR_CORRUPT;
        }
        return NTFS_OK;
    }

    default:
        /* Cloud placeholder tags (0x9000*01A), dedup, AppExecLink, 3rd-party GUID tags */
        return NTFS_OK;
    }
}

/* ==========================================================================
 * Reparse Point Builders
 * ========================================================================== */

ntfs_err_t ntfs_reparse_build_lx_symlink(const char *target_utf8, size_t target_len,
                                         uint8_t *out_buf, size_t cap, size_t *out_len) {
    if (!target_utf8 || target_len == 0 || target_len > NTFS_REPARSE_MAX_LEN - 12u) {
        return NTFS_ERR_INVAL;
    }
    size_t total = 12u + target_len;
    if (out_len) {
        *out_len = total;
    }
    if (!out_buf) {
        return NTFS_OK;
    }
    if (cap < total) {
        return NTFS_ERR_RANGE;
    }

    ntfs_put_le32(out_buf + 0x00, NTFS_REPARSE_TAG_LX_SYMLINK);
    ntfs_put_le16(out_buf + 0x04, (uint16_t)(4u + target_len));
    ntfs_put_le16(out_buf + 0x06, 0u);
    ntfs_put_le32(out_buf + 0x08, 2u); /* WSL symlink version 2 */
    memcpy(out_buf + 0x0C, target_utf8, target_len);
    return NTFS_OK;
}

ntfs_err_t ntfs_reparse_build_win_symlink(const char *target_utf8, size_t target_len,
                                          bool is_relative,
                                          uint8_t *out_buf, size_t cap, size_t *out_len) {
    if (!target_utf8 || target_len == 0 || target_len > 4095u) {
        return NTFS_ERR_INVAL;
    }

    /* Convert '/' -> '\' for print_name */
    char prt_utf8[4096];
    for (size_t i = 0; i < target_len; ++i) {
        prt_utf8[i] = (target_utf8[i] == '/') ? '\\' : target_utf8[i];
    }
    prt_utf8[target_len] = '\0';

    /* Build substitute_name (prepend \??\ for absolute paths if not already present) */
    char sub_utf8[4104];
    size_t sub_utf8_len = 0;
    if (!is_relative && !(target_len >= 4u && memcmp(prt_utf8, "\\??\\", 4u) == 0)) {
        memcpy(sub_utf8, "\\??\\", 4u);
        size_t skip = (prt_utf8[0] == '\\') ? 1u : 0u;
        memcpy(sub_utf8 + 4u, prt_utf8 + skip, target_len - skip);
        sub_utf8_len = 4u + (target_len - skip);
    } else {
        memcpy(sub_utf8, prt_utf8, target_len);
        sub_utf8_len = target_len;
    }

    uint8_t sub_u16[8208];
    uint8_t prt_u16[8192];
    size_t  sub_chars = 0;
    size_t  prt_chars = 0;

    ntfs_err_t err = ntfs_utf8_to_utf16le(sub_utf8, sub_utf8_len,
                                          sub_u16, sizeof(sub_u16) / 2u, &sub_chars);
    if (err != NTFS_OK) {
        return err;
    }
    err = ntfs_utf8_to_utf16le(prt_utf8, target_len,
                               prt_u16, sizeof(prt_u16) / 2u, &prt_chars);
    if (err != NTFS_OK) {
        return err;
    }

    size_t sub_bytes = sub_chars * 2u;
    size_t prt_bytes = prt_chars * 2u;
    size_t data_len  = 12u + sub_bytes + prt_bytes;
    size_t total     = 8u + data_len;
    if (total > NTFS_REPARSE_MAX_LEN) {
        return NTFS_ERR_NAMETOOLONG;
    }

    if (out_len) {
        *out_len = total;
    }
    if (!out_buf) {
        return NTFS_OK;
    }
    if (cap < total) {
        return NTFS_ERR_RANGE;
    }

    ntfs_put_le32(out_buf + 0x00, NTFS_REPARSE_TAG_SYMLINK);
    ntfs_put_le16(out_buf + 0x04, (uint16_t)data_len);
    ntfs_put_le16(out_buf + 0x06, 0u);
    ntfs_put_le16(out_buf + 0x08, 0u);                     /* sub_off */
    ntfs_put_le16(out_buf + 0x0A, (uint16_t)sub_bytes);    /* sub_len */
    ntfs_put_le16(out_buf + 0x0C, (uint16_t)sub_bytes);    /* prt_off */
    ntfs_put_le16(out_buf + 0x0E, (uint16_t)prt_bytes);    /* prt_len */
    ntfs_put_le32(out_buf + 0x10, is_relative ? NTFS_SYMLINK_FLAG_RELATIVE : 0u);
    memcpy(out_buf + 0x14, sub_u16, sub_bytes);
    memcpy(out_buf + 0x14 + sub_bytes, prt_u16, prt_bytes);
    return NTFS_OK;
}

ntfs_err_t ntfs_reparse_build_lx_special(uint32_t tag, uint8_t *out_buf, size_t cap,
                                         size_t *out_len) {
    if (tag != NTFS_REPARSE_TAG_AF_UNIX &&
        tag != NTFS_REPARSE_TAG_LX_FIFO &&
        tag != NTFS_REPARSE_TAG_LX_CHR &&
        tag != NTFS_REPARSE_TAG_LX_BLK) {
        return NTFS_ERR_INVAL;
    }
    if (out_len) {
        *out_len = 8u;
    }
    if (!out_buf) {
        return NTFS_OK;
    }
    if (cap < 8u) {
        return NTFS_ERR_RANGE;
    }

    ntfs_put_le32(out_buf + 0x00, tag);
    ntfs_put_le16(out_buf + 0x04, 0u);
    ntfs_put_le16(out_buf + 0x06, 0u);
    return NTFS_OK;
}

/* ==========================================================================
 * MFT Record Reparse Point Read / Set / Delete + $Extend\$Reparse Sync
 * ========================================================================== */

ntfs_err_t ntfs_reparse_read(ntfs_volume_t *vol, ntfs_mft_no_t mft_no,
                             ntfs_reparse_info_t *out) {
    if (!vol || !out) {
        return NTFS_ERR_INVAL;
    }

    ntfs_attr_handle_t rp;
    ntfs_err_t err = ntfs_attr_open(vol, mft_no, NTFS_AT_REPARSE_POINT, NULL, 0, &rp);
    if (err != NTFS_OK) {
        return err;
    }

    size_t rp_len = (size_t)rp.data_size;
    if (rp_len < 8u || rp_len > NTFS_REPARSE_MAX_LEN) {
        ntfs_attr_close(&rp);
        return NTFS_ERR_CORRUPT;
    }

    uint8_t *buf = (uint8_t *)malloc(rp_len);
    if (!buf) {
        ntfs_attr_close(&rp);
        return NTFS_ERR_NOMEM;
    }

    size_t nread = 0;
    err = ntfs_attr_pread(&rp, buf, rp_len, 0, &nread);
    ntfs_attr_close(&rp);
    if (err != NTFS_OK) {
        free(buf);
        return err;
    }

    err = ntfs_reparse_parse(buf, nread, out);
    free(buf);
    return err;
}

/* Helper to update FILE_ATTRIBUTE_REPARSE_POINT in $STANDARD_INFORMATION and all $FILE_NAMEs */
static void update_frs_reparse_flags(ntfs_volume_t *vol, uint8_t *frs, size_t frs_size,
                                     ntfs_mft_ref_t file_ref, bool set_flag,
                                     uint32_t reparse_tag) {
    NTFS_UNUSED(vol);
    NTFS_UNUSED(file_ref);
    /* Update $STANDARD_INFORMATION */
    ntfs_attr_hdr_t ah;
    size_t aoff = 0;
    if (ntfs_frs_find_attr(frs, frs_size, NTFS_AT_STANDARD_INFORMATION, NULL, 0,
                           &ah, &aoff) == NTFS_OK && ah.non_resident == 0u) {
        size_t voff = aoff + ah.value_offset;
        if (ntfs_range_ok(voff, ah.value_length, frs_size)) {
            ntfs_std_info_t si;
            if (ntfs_std_info_parse(frs + voff, ah.value_length, &si) == NTFS_OK) {
                if (set_flag) {
                    si.file_attributes |= NTFS_FA_REPARSE_POINT;
                } else {
                    si.file_attributes &= ~(uint32_t)NTFS_FA_REPARSE_POINT;
                }
                size_t out_len = 0;
                (void)ntfs_std_info_serialize(&si, frs + voff, ah.value_length, &out_len);
            }
        }
    }

    /* If clearing reparse flag, restore packed_ea_size if $EA_INFORMATION coexists (WSL) */
    uint32_t restored_ea_size = 0u;
    if (!set_flag) {
        ntfs_attr_hdr_t eah;
        size_t eaoff = 0;
        if (ntfs_frs_find_attr(frs, frs_size, NTFS_AT_EA_INFORMATION, NULL, 0,
                               &eah, &eaoff) == NTFS_OK && eah.non_resident == 0u) {
            size_t eavoff = eaoff + eah.value_offset;
            if (ntfs_range_ok(eavoff, eah.value_length, frs_size)) {
                ntfs_ea_info_t eai;
                if (ntfs_ea_info_parse(frs + eavoff, eah.value_length, &eai) == NTFS_OK) {
                    restored_ea_size = eai.packed_ea_size;
                }
            }
        }
    }

    /* Update all $FILE_NAME attributes in FRS and mirror into parent $I30 */
    ntfs_attr_iter_t it;
    if (ntfs_attr_iter_init(frs, frs_size, &it) == NTFS_OK) {
        while (ntfs_attr_iter_next(&it, &ah, &aoff) == NTFS_OK) {
            if (ah.type != NTFS_AT_FILE_NAME || ah.non_resident != 0u) {
                continue;
            }
            size_t voff = aoff + ah.value_offset;
            if (!ntfs_range_ok(voff, ah.value_length, frs_size)) {
                continue;
            }
            ntfs_file_name_t fn;
            if (ntfs_file_name_parse(frs + voff, ah.value_length, &fn) != NTFS_OK) {
                continue;
            }
            if (set_flag) {
                fn.file_attributes  |= NTFS_FA_REPARSE_POINT;
                fn.ea_or_reparse_tag = reparse_tag;
            } else {
                fn.file_attributes  &= ~(uint32_t)NTFS_FA_REPARSE_POINT;
                fn.ea_or_reparse_tag = restored_ea_size;
            }
            size_t out_len = 0;
            (void)ntfs_file_name_serialize(&fn, frs + voff, ah.value_length, &out_len);
        }
    }
}

/* Mirror updated $FILE_NAME attributes into parent $I30 directories (called AFTER FRS commit). */
static void sync_frs_parent_i30_reparse(ntfs_volume_t *vol, const uint8_t *frs, size_t frs_size,
                                        ntfs_mft_ref_t file_ref) {
    ntfs_attr_iter_t it;
    ntfs_attr_hdr_t ah;
    size_t aoff = 0;
    if (ntfs_attr_iter_init(frs, frs_size, &it) == NTFS_OK) {
        while (ntfs_attr_iter_next(&it, &ah, &aoff) == NTFS_OK) {
            if (ah.type != NTFS_AT_FILE_NAME || ah.non_resident != 0u) {
                continue;
            }
            size_t voff = aoff + ah.value_offset;
            if (!ntfs_range_ok(voff, ah.value_length, frs_size)) {
                continue;
            }
            ntfs_file_name_t fn;
            if (ntfs_file_name_parse(frs + voff, ah.value_length, &fn) != NTFS_OK) {
                continue;
            }
            ntfs_mft_no_t parent_no = NTFS_MFT_NO(fn.parent_dir);
            if (parent_no != NTFS_MFT_NO(file_ref)) {
                (void)ntfs_dir_update_fn(vol, parent_no, file_ref, &fn);
            }
        }
    }
}

/* Write updated $ATTRIBUTE_LIST bytes via ntfs_attr_pwrite (auto-promotes resident AL on overflow). */
static ntfs_err_t rp_al_write_bytes(ntfs_volume_t *vol, ntfs_mft_no_t mft_no,
                                    const uint8_t *buf, size_t len) {
    ntfs_attr_handle_t al_h;
    ntfs_err_t err = ntfs_attr_open(vol, mft_no, NTFS_AT_ATTRIBUTE_LIST, NULL, 0, &al_h);
    if (err != NTFS_OK) {
        return err;
    }
    if (len > 0) {
        size_t nw = 0;
        err = ntfs_attr_pwrite(&al_h, buf, len, 0, &nw);
    }
    if (err == NTFS_OK && al_h.data_size > len) {
        err = ntfs_attr_truncate(&al_h, len);
    }
    ntfs_attr_close(&al_h);
    return err;
}

/* Splice live base-FRS $ATTRIBUTE_LIST record into orig_frs before rollback write. */
static bool rp_splice_live_al(uint8_t *orig_frs, const uint8_t *live_frs, size_t frs_size) {
    ntfs_attr_hdr_t lhdr, ohdr;
    size_t loff = 0, ooff = 0;
    if (ntfs_frs_find_attr(live_frs, frs_size, NTFS_AT_ATTRIBUTE_LIST, NULL, 0,
                           &lhdr, &loff) != NTFS_OK ||
        ntfs_frs_find_attr(orig_frs, frs_size, NTFS_AT_ATTRIBUTE_LIST, NULL, 0,
                           &ohdr, &ooff) != NTFS_OK) {
        return false;
    }
    if (!ntfs_range_ok(loff, lhdr.length, frs_size)) {
        return false;
    }
    ntfs_mft_hdr_t mhdr;
    if (ntfs_mft_parse_hdr(orig_frs, frs_size, &mhdr) != NTFS_OK) {
        return false;
    }
    if ((size_t)mhdr.bytes_in_use - (size_t)ohdr.length + (size_t)lhdr.length >
        (size_t)mhdr.bytes_allocated) {
        return false;
    }
    if (ntfs_frs_delete_attr_at(orig_frs, frs_size, ooff) != NTFS_OK ||
        ntfs_mft_parse_hdr(orig_frs, frs_size, &mhdr) != NTFS_OK) {
        return false;
    }
    size_t ins_off = mhdr.attrs_offset;
    ntfs_attr_iter_t it;
    if (ntfs_attr_iter_init(orig_frs, frs_size, &it) == NTFS_OK) {
        ntfs_attr_hdr_t ah;
        size_t aoff = 0;
        while (ntfs_attr_iter_next(&it, &ah, &aoff) == NTFS_OK) {
            if (ah.type > NTFS_AT_ATTRIBUTE_LIST) {
                ins_off = aoff;
                break;
            }
            ins_off = aoff + ah.length;
        }
    }
    memmove(orig_frs + ins_off + lhdr.length, orig_frs + ins_off,
            (size_t)mhdr.bytes_in_use - ins_off);
    memcpy(orig_frs + ins_off, live_frs + loff, lhdr.length);
    ntfs_put_le16(orig_frs + ins_off + 0x0E, ohdr.instance);
    mhdr.bytes_in_use += lhdr.length;
    return ntfs_mft_write_hdr(orig_frs, frs_size, &mhdr) == NTFS_OK;
}

/* Rebuild a non-resident $ATTRIBUTE_LIST for orig_al in fresh clusters and splice into orig_frs. */
static bool rp_rebuild_nr_al_into_orig(ntfs_volume_t *vol, ntfs_mft_no_t mft_no,
                                       uint8_t *orig_frs, size_t frs_size,
                                       const uint8_t *orig_al, size_t orig_al_len) {
    if (!vol->alloc || !orig_al || orig_al_len == 0u) {
        return false;
    }
    ntfs_attr_hdr_t ohdr;
    size_t ooff = 0;
    if (ntfs_frs_find_attr(orig_frs, frs_size, NTFS_AT_ATTRIBUTE_LIST, NULL, 0,
                           &ohdr, &ooff) != NTFS_OK) {
        return false;
    }
    uint16_t orig_inst = ohdr.instance;
    uint32_t bpc = vol->boot.bytes_per_cluster;
    uint64_t clusters = (orig_al_len + (size_t)bpc - 1u) / (size_t)bpc;
    uint64_t alloc_bytes = clusters * (uint64_t)bpc;

    ntfs_runlist_t fresh_rl;
    ntfs_runlist_init(&fresh_rl);
    if (ntfs_alloc_clusters(vol->alloc, clusters, 0, 0, NTFS_ALLOC_DATA, &fresh_rl) != NTFS_OK) {
        ntfs_runlist_free(&fresh_rl);
        return false;
    }

    uint8_t *wbuf = (uint8_t *)calloc(1u, (size_t)alloc_bytes);
    if (!wbuf) {
        (void)ntfs_free_clusters(vol->alloc, &fresh_rl);
        ntfs_runlist_free(&fresh_rl);
        return false;
    }
    memcpy(wbuf, orig_al, orig_al_len);
    ntfs_err_t err = NTFS_OK;
    uint64_t off_in_buf = 0;
    for (size_t r = 0; err == NTFS_OK && r < fresh_rl.count && off_in_buf < alloc_bytes; ++r) {
        uint64_t run_bytes = fresh_rl.runs[r].len * (uint64_t)bpc;
        if (run_bytes > alloc_bytes - off_in_buf) {
            run_bytes = alloc_bytes - off_in_buf;
        }
        if (fresh_rl.runs[r].lcn < 0) {
            err = NTFS_ERR_CORRUPT;
            break;
        }
        err = ntfs_io_pwrite(vol->io, wbuf + off_in_buf, (size_t)run_bytes,
                             (uint64_t)fresh_rl.runs[r].lcn * (uint64_t)bpc);
        off_in_buf += run_bytes;
    }
    free(wbuf);
    if (err != NTFS_OK || off_in_buf < alloc_bytes) {
        (void)ntfs_free_clusters(vol->alloc, &fresh_rl);
        ntfs_runlist_free(&fresh_rl);
        return false;
    }

    size_t mp_len = 0;
    if (ntfs_runlist_encode(&fresh_rl, 0, fresh_rl.count, NULL, 0, &mp_len) != NTFS_OK) {
        (void)ntfs_free_clusters(vol->alloc, &fresh_rl);
        ntfs_runlist_free(&fresh_rl);
        return false;
    }
    uint8_t *mp_buf = (uint8_t *)malloc(mp_len);
    if (!mp_buf || ntfs_runlist_encode(&fresh_rl, 0, fresh_rl.count, mp_buf, mp_len, &mp_len) != NTFS_OK) {
        free(mp_buf);
        (void)ntfs_free_clusters(vol->alloc, &fresh_rl);
        ntfs_runlist_free(&fresh_rl);
        return false;
    }

    size_t al_rec_len = NTFS_ALIGN8(0x40u + mp_len);
    ntfs_mft_hdr_t mhdr;
    if (ntfs_mft_parse_hdr(orig_frs, frs_size, &mhdr) != NTFS_OK ||
        (size_t)mhdr.bytes_in_use - (size_t)ohdr.length + al_rec_len > (size_t)mhdr.bytes_allocated) {
        free(mp_buf);
        (void)ntfs_free_clusters(vol->alloc, &fresh_rl);
        ntfs_runlist_free(&fresh_rl);
        return false;
    }

    uint8_t *al_rec = (uint8_t *)calloc(1u, al_rec_len);
    if (!al_rec) {
        free(mp_buf);
        (void)ntfs_free_clusters(vol->alloc, &fresh_rl);
        ntfs_runlist_free(&fresh_rl);
        return false;
    }
    ntfs_put_le32(al_rec + 0x00, NTFS_AT_ATTRIBUTE_LIST);
    ntfs_put_le32(al_rec + 0x04, (uint32_t)al_rec_len);
    al_rec[0x08] = 1u;
    al_rec[0x09] = 0u;
    ntfs_put_le16(al_rec + 0x0A, 0x40u);
    ntfs_put_le16(al_rec + 0x0C, 0u);
    ntfs_put_le16(al_rec + 0x0E, orig_inst);
    ntfs_put_sle64(al_rec + 0x10, 0);
    ntfs_put_sle64(al_rec + 0x18, (ntfs_vcn_t)(clusters - 1u));
    ntfs_put_le16(al_rec + 0x20, 0x40u);
    ntfs_put_le16(al_rec + 0x22, 0u);
    ntfs_put_le64(al_rec + 0x28, alloc_bytes);
    ntfs_put_le64(al_rec + 0x30, (uint64_t)orig_al_len);
    ntfs_put_le64(al_rec + 0x38, (uint64_t)orig_al_len);
    memcpy(al_rec + 0x40u, mp_buf, mp_len);
    free(mp_buf);

    uint8_t *cand_frs = (uint8_t *)malloc(frs_size);
    if (!cand_frs) {
        free(al_rec);
        (void)ntfs_free_clusters(vol->alloc, &fresh_rl);
        ntfs_runlist_free(&fresh_rl);
        return false;
    }
    memcpy(cand_frs, orig_frs, frs_size);
    bool ok = false;
    if (ntfs_frs_delete_attr_at(cand_frs, frs_size, ooff) == NTFS_OK &&
        ntfs_mft_parse_hdr(cand_frs, frs_size, &mhdr) == NTFS_OK) {
        size_t ins_off = mhdr.attrs_offset;
        ntfs_attr_iter_t it;
        if (ntfs_attr_iter_init(cand_frs, frs_size, &it) == NTFS_OK) {
            ntfs_attr_hdr_t ah;
            size_t aoff = 0;
            while (ntfs_attr_iter_next(&it, &ah, &aoff) == NTFS_OK) {
                if (ah.type > NTFS_AT_ATTRIBUTE_LIST) {
                    ins_off = aoff;
                    break;
                }
                ins_off = aoff + ah.length;
            }
        }
        memmove(cand_frs + ins_off + al_rec_len, cand_frs + ins_off,
                (size_t)mhdr.bytes_in_use - ins_off);
        memcpy(cand_frs + ins_off, al_rec, al_rec_len);
        mhdr.bytes_in_use += (uint32_t)al_rec_len;
        if (ntfs_mft_write_hdr(cand_frs, frs_size, &mhdr) == NTFS_OK &&
            ntfs_mft_write_record(vol, mft_no, cand_frs) == NTFS_OK) {
            memcpy(orig_frs, cand_frs, frs_size);
            ok = true;
        }
    }
    free(cand_frs);
    free(al_rec);
    if (!ok) {
        (void)ntfs_free_clusters(vol->alloc, &fresh_rl);
    }
    ntfs_runlist_free(&fresh_rl);
    return ok;
}

/* Deferred post-commit cleanup of old unnamed $REPARSE_POINT in extension FRSs. */
static void rp_clean_ext_reparse(ntfs_volume_t *vol, size_t frs_size,
                                 const ntfs_mft_no_t *ext_nos, size_t ext_cnt) {
    if (!ext_nos || ext_cnt == 0u) {
        return;
    }
    uint8_t *efrs = (uint8_t *)malloc(frs_size);
    if (!efrs) {
        return;
    }
    for (size_t i = 0; i < ext_cnt; ++i) {
        ntfs_mft_no_t eno = ext_nos[i];
        if (ntfs_mft_read_record(vol, eno, efrs) != NTFS_OK) {
            continue;
        }
        ntfs_attr_hdr_t eah;
        size_t eaoff = 0;
        bool emod = false;
        while (ntfs_frs_find_attr(efrs, frs_size, NTFS_AT_REPARSE_POINT, NULL, 0,
                                  &eah, &eaoff) == NTFS_OK) {
            (void)ntfs_frs_delete_attr_at(efrs, frs_size, eaoff);
            emod = true;
        }
        if (emod) {
            ntfs_attr_iter_t eit;
            bool has_any = (ntfs_attr_iter_init(efrs, frs_size, &eit) == NTFS_OK &&
                            ntfs_attr_iter_next(&eit, &eah, &eaoff) == NTFS_OK);
            if (!has_any && eno >= NTFS_FIRST_USER_MFT) {
                (void)ntfs_mft_free_record(vol, eno);
            } else {
                (void)ntfs_mft_write_record(vol, eno, efrs);
            }
        }
    }
    free(efrs);
}

ntfs_err_t ntfs_reparse_set(ntfs_volume_t *vol, ntfs_mft_no_t mft_no,
                            const uint8_t *raw, size_t raw_len) {
    if (!vol || !raw) {
        return NTFS_ERR_INVAL;
    }
    if (vol->opts.read_only) {
        return NTFS_ERR_ROFS;
    }

    ntfs_reparse_info_t info;
    ntfs_err_t err = ntfs_reparse_parse(raw, raw_len, &info);
    if (err != NTFS_OK) {
        return err;
    }

    /* Check if an old reparse tag exists */
    uint32_t old_tag = 0;
    ntfs_reparse_info_t old_info;
    if (ntfs_reparse_read(vol, mft_no, &old_info) == NTFS_OK) {
        old_tag = old_info.tag;
    }

    size_t frs_size = vol->boot.mft_record_size;
    uint8_t *frs = (uint8_t *)malloc(frs_size);
    uint8_t *orig_frs = (uint8_t *)malloc(frs_size);
    if (!frs || !orig_frs) {
        free(frs);
        free(orig_frs);
        return NTFS_ERR_NOMEM;
    }

    err = ntfs_mft_read_record(vol, mft_no, frs);
    if (err != NTFS_OK) {
        free(orig_frs);
        free(frs);
        return err;
    }

    ntfs_mft_hdr_t mhdr;
    err = ntfs_mft_parse_hdr(frs, frs_size, &mhdr);
    if (err != NTFS_OK) {
        free(orig_frs);
        free(frs);
        return err;
    }
    ntfs_mft_ref_t file_ref = NTFS_MAKE_MFT_REF(mft_no, mhdr.sequence_number);

    /* Collect old non-resident $REPARSE_POINT runlist (across base or ext FRSs); defer free until commit */
    ntfs_runlist_t old_rp_rl;
    ntfs_runlist_init(&old_rp_rl);
    bool has_old_nr_rp = false;
    {
        ntfs_attr_handle_t old_nr;
        if (ntfs_attr_open(vol, mft_no, NTFS_AT_REPARSE_POINT, NULL, 0, &old_nr) == NTFS_OK) {
            if (old_nr.non_resident && ntfs_runlist_merge(&old_rp_rl, &old_nr.runlist) == NTFS_OK) {
                has_old_nr_rp = true;
            }
            ntfs_attr_close(&old_nr);
        }
    }

    /* Pre-spill on unmodified base FRS before deleting anything so rollback snapshot is always valid */
    {
        const size_t min_need = 80u + 32u; /* 80B non-res $REPARSE_POINT hdr + 32B AL growth */
        const size_t res_need = (raw_len <= frs_size) ? (NTFS_ALIGN8(24u + raw_len) + 32u) : 0u;
        for (int sp = 0; sp < 4; ++sp) {
            ntfs_mft_hdr_t chdr;
            if (ntfs_mft_parse_hdr(frs, frs_size, &chdr) != NTFS_OK) {
                err = NTFS_ERR_CORRUPT;
                break;
            }
            size_t base_rp_bytes = 0;
            ntfs_attr_iter_t it;
            if (ntfs_attr_iter_init(frs, frs_size, &it) == NTFS_OK) {
                ntfs_attr_hdr_t ah_s;
                size_t aoff_s = 0;
                while (ntfs_attr_iter_next(&it, &ah_s, &aoff_s) == NTFS_OK) {
                    if (ah_s.type == NTFS_AT_REPARSE_POINT && ah_s.name_length == 0u) {
                        base_rp_bytes += ah_s.length;
                    }
                }
            }
            size_t raw_free = (chdr.bytes_allocated > chdr.bytes_in_use)
                                  ? (size_t)(chdr.bytes_allocated - chdr.bytes_in_use)
                                  : 0u;
            size_t free_after_del = raw_free + base_rp_bytes;
            ntfs_attr_hdr_t al_chk_h;
            size_t al_chk_o = 0;
            bool nr_al_tight = (raw_free < 24u &&
                                ntfs_frs_find_attr(frs, frs_size, NTFS_AT_ATTRIBUTE_LIST, NULL, 0,
                                                   &al_chk_h, &al_chk_o) == NTFS_OK &&
                                al_chk_h.non_resident != 0u);
            bool want_spill = (free_after_del < min_need) || nr_al_tight ||
                              (res_need > 0u && res_need <= frs_size / 2u &&
                               free_after_del < res_need);
            if (!want_spill) {
                break;
            }
            ntfs_err_t serr = ntfs_mft_spill_to_extension(vol, mft_no, frs);
            if (serr != NTFS_OK) {
                if (free_after_del < min_need || nr_al_tight) {
                    err = serr;
                }
                break;
            }
        }
        if (err != NTFS_OK) {
            ntfs_runlist_free(&old_rp_rl);
            free(orig_frs);
            free(frs);
            return err;
        }
    }

    /* Snapshot post-spill base FRS & $ATTRIBUTE_LIST (and record ext FRSs to clean after commit) */
    memcpy(orig_frs, frs, frs_size);

    bool     has_al      = false;
    bool     orig_al_nr  = false;
    uint8_t *orig_al     = NULL;
    size_t   orig_al_len = 0;
    ntfs_mft_no_t *old_ext_nos = NULL;
    size_t         old_ext_cnt = 0;
    size_t         old_ext_cap = 0;

    ntfs_attr_hdr_t ah;
    size_t aoff = 0;
    if (ntfs_frs_find_attr(frs, frs_size, NTFS_AT_ATTRIBUTE_LIST, NULL, 0, &ah, &aoff) == NTFS_OK) {
        has_al     = true;
        orig_al_nr = (ah.non_resident != 0u);
        ntfs_attr_handle_t al_h;
        err = ntfs_attr_open(vol, mft_no, NTFS_AT_ATTRIBUTE_LIST, NULL, 0, &al_h);
        if (err == NTFS_OK) {
            if (al_h.data_size > 262144u) {
                err = NTFS_ERR_CORRUPT;
            } else if (al_h.data_size > 0u) {
                orig_al = (uint8_t *)malloc((size_t)al_h.data_size);
                if (!orig_al) {
                    err = NTFS_ERR_NOMEM;
                } else {
                    size_t got = 0;
                    err = ntfs_attr_pread(&al_h, orig_al, (size_t)al_h.data_size, 0, &got);
                    if (err == NTFS_OK) {
                        orig_al_len = got;
                    }
                }
            }
            ntfs_attr_close(&al_h);
        }
        if (err != NTFS_OK) {
            free(orig_al);
            ntfs_runlist_free(&old_rp_rl);
            free(orig_frs);
            free(frs);
            return err;
        }
        size_t pos = 0;
        while (orig_al && pos + 26u <= orig_al_len) {
            uint32_t etype = ntfs_le32(orig_al + pos + 0x00);
            uint16_t elen  = ntfs_le16(orig_al + pos + 0x04);
            uint8_t  enlen = orig_al[pos + 0x06];
            ntfs_mft_ref_t eref = ntfs_le64(orig_al + pos + 0x10);
            if (elen < 26u || (elen & 7u) != 0u || pos + elen > orig_al_len) {
                break;
            }
            if (etype == NTFS_AT_REPARSE_POINT && enlen == 0u) {
                ntfs_mft_no_t eno = NTFS_MFT_NO(eref);
                if (eno != mft_no) {
                    bool dup = false;
                    for (size_t j = 0; j < old_ext_cnt; ++j) {
                        if (old_ext_nos[j] == eno) {
                            dup = true;
                            break;
                        }
                    }
                    if (!dup) {
                        if (old_ext_cnt == old_ext_cap) {
                            size_t ncap = (old_ext_cap == 0u) ? 4u : (old_ext_cap * 2u);
                            ntfs_mft_no_t *nb = (ntfs_mft_no_t *)realloc(
                                old_ext_nos, ncap * sizeof(ntfs_mft_no_t));
                            if (nb) {
                                old_ext_nos = nb;
                                old_ext_cap = ncap;
                            }
                        }
                        if (old_ext_cnt < old_ext_cap) {
                            old_ext_nos[old_ext_cnt++] = eno;
                        }
                    }
                }
            }
            pos += elen;
        }
    }

    /* Mutate in-memory base FRS: delete old base $REPARSE_POINT, insert new or 0B placeholder */
    while (ntfs_frs_find_attr(frs, frs_size, NTFS_AT_REPARSE_POINT, NULL, 0, &ah, &aoff) == NTFS_OK) {
        (void)ntfs_frs_delete_attr_at(frs, frs_size, aoff);
    }

    bool     need_pwrite = false;
    uint16_t rp_inst     = 0;
    if (raw_len <= frs_size) {
        err = ntfs_frs_insert_resident_attr(frs, frs_size, NTFS_AT_REPARSE_POINT,
                                            NULL, 0, 0u, raw, raw_len);
    } else {
        err = NTFS_ERR_NOSPC;
    }
    if (err == NTFS_ERR_NOSPC) {
        err = ntfs_frs_insert_resident_attr(frs, frs_size, NTFS_AT_REPARSE_POINT,
                                            NULL, 0, 0u, NULL, 0u);
        if (err == NTFS_OK) {
            need_pwrite = true;
        }
    }
    if (err == NTFS_OK) {
        ntfs_attr_hdr_t rp_h;
        size_t rp_off = 0;
        if (ntfs_frs_find_attr(frs, frs_size, NTFS_AT_REPARSE_POINT, NULL, 0,
                               &rp_h, &rp_off) == NTFS_OK) {
            rp_inst = rp_h.instance;
        }
        update_frs_reparse_flags(vol, frs, frs_size, file_ref, true, info.tag);
    }

    /* Build new $ATTRIBUTE_LIST bytes in memory before touching disk */
    uint8_t *new_al     = NULL;
    size_t   new_al_len = 0;
    if (err == NTFS_OK && has_al) {
        new_al = (uint8_t *)malloc(orig_al_len + 32u);
        if (!new_al) {
            err = NTFS_ERR_NOMEM;
        } else {
            uint8_t rp_ent[32];
            memset(rp_ent, 0, sizeof(rp_ent));
            ntfs_put_le32(rp_ent + 0x00, NTFS_AT_REPARSE_POINT);
            ntfs_put_le16(rp_ent + 0x04, 32u);
            rp_ent[0x06] = 0u;
            rp_ent[0x07] = 26u;
            ntfs_put_sle64(rp_ent + 0x08, 0);
            ntfs_put_le64(rp_ent + 0x10, file_ref);
            ntfs_put_le16(rp_ent + 0x18, rp_inst);

            bool inserted = false;
            size_t pos    = 0;
            while (orig_al && pos + 26u <= orig_al_len) {
                uint32_t etype = ntfs_le32(orig_al + pos + 0x00);
                uint16_t elen  = ntfs_le16(orig_al + pos + 0x04);
                uint8_t  enlen = orig_al[pos + 0x06];
                if (elen < 26u || (elen & 7u) != 0u || pos + elen > orig_al_len) {
                    break;
                }
                if (etype == NTFS_AT_REPARSE_POINT && enlen == 0u) {
                    pos += elen;
                    continue;
                }
                if (!inserted && etype > NTFS_AT_REPARSE_POINT) {
                    memcpy(new_al + new_al_len, rp_ent, 32u);
                    new_al_len += 32u;
                    inserted = true;
                }
                memcpy(new_al + new_al_len, orig_al + pos, elen);
                new_al_len += elen;
                pos += elen;
            }
            if (!inserted) {
                memcpy(new_al + new_al_len, rp_ent, 32u);
                new_al_len += 32u;
            }
        }
    }

    /* Replace resident $ATTRIBUTE_LIST in-memory when it fits (atomic single-FRS commit);
     * otherwise defer to rp_al_write_bytes (auto-promotes resident AL on overflow). */
    bool al_pwrite_after = orig_al_nr;
    if (err == NTFS_OK && has_al && !orig_al_nr && new_al) {
        ntfs_attr_hdr_t ral_hdr;
        size_t ral_off = 0;
        ntfs_mft_hdr_t chdr;
        if (ntfs_frs_find_attr(frs, frs_size, NTFS_AT_ATTRIBUTE_LIST, NULL, 0,
                               &ral_hdr, &ral_off) == NTFS_OK &&
            ntfs_mft_parse_hdr(frs, frs_size, &chdr) == NTFS_OK) {
            size_t new_al_attr_len = NTFS_ALIGN8(24u + new_al_len);
            size_t free_bytes      = (chdr.bytes_allocated > chdr.bytes_in_use)
                                         ? (size_t)(chdr.bytes_allocated - chdr.bytes_in_use)
                                         : 0u;
            if (new_al_attr_len <= (size_t)ral_hdr.length + free_bytes) {
                (void)ntfs_frs_delete_attr_at(frs, frs_size, ral_off);
                err = ntfs_frs_insert_resident_attr(frs, frs_size, NTFS_AT_ATTRIBUTE_LIST,
                                                    NULL, 0, 0u, new_al, new_al_len);
            } else {
                al_pwrite_after = true;
            }
        }
    }

    /* Commit base FRS -> $ATTRIBUTE_LIST (if non-res or promoted) -> $REPARSE_POINT payload */
    bool base_written   = false;
    bool pwrite_started = false;
    if (err == NTFS_OK) {
        err = ntfs_mft_write_record(vol, mft_no, frs);
        if (err == NTFS_OK) {
            base_written = true;
        }
    }
    if (err == NTFS_OK && has_al && al_pwrite_after) {
        err = rp_al_write_bytes(vol, mft_no, new_al, new_al_len);
    }
    if (err == NTFS_OK && need_pwrite) {
        pwrite_started = true;
        ntfs_attr_handle_t rph;
        err = ntfs_attr_open(vol, mft_no, NTFS_AT_REPARSE_POINT, NULL, 0, &rph);
        if (err == NTFS_OK) {
            size_t nw = 0;
            err = ntfs_attr_pwrite(&rph, raw, raw_len, 0, &nw);
            ntfs_attr_close(&rph);
        }
    }

    if (err == NTFS_OK) {
        /* Commit succeeded: clean old extension FRSs, free old non-res clusters, sync parent $I30 */
        rp_clean_ext_reparse(vol, frs_size, old_ext_nos, old_ext_cnt);
        if (has_old_nr_rp && vol->alloc) {
            (void)ntfs_free_clusters(vol->alloc, &old_rp_rl);
        }
        sync_frs_parent_i30_reparse(vol, frs, frs_size, file_ref);
    } else if (base_written) {
        /* Roll back cleanly to post-spill snapshot (old ext FRSs & old_rp_rl were never touched).
         * Always capture newly allocated clusters first, restore orig_frs, and ONLY THEN free them. */
        ntfs_runlist_t rb_al_rl, rb_rp_rl;
        ntfs_runlist_init(&rb_al_rl);
        ntfs_runlist_init(&rb_rp_rl);
        bool free_rb_al     = false;
        bool free_rb_rp     = false;
        bool can_write_orig = true;

        if (pwrite_started) {
            ntfs_attr_handle_t cur_rp;
            if (ntfs_attr_open(vol, mft_no, NTFS_AT_REPARSE_POINT, NULL, 0, &cur_rp) == NTFS_OK) {
                if (cur_rp.non_resident && ntfs_runlist_merge(&rb_rp_rl, &cur_rp.runlist) == NTFS_OK) {
                    free_rb_rp = true;
                }
                ntfs_attr_close(&cur_rp);
            }
        }

        ntfs_err_t al_rb_err = NTFS_ERR_INVAL;
        bool wrote_orig      = false;
        uint8_t *live_al     = NULL;
        size_t   live_al_len = 0;
        if (has_al && orig_al_nr && orig_al) {
            /* Inspect live base FRS before mutating AL (in-pwrite spill may have demoted AL to resident) */
            uint8_t *live_frs = (uint8_t *)malloc(frs_size);
            ntfs_attr_hdr_t live_al_hdr;
            size_t live_al_off = 0;
            bool live_ok = (live_frs != NULL &&
                            ntfs_mft_read_record(vol, mft_no, live_frs) == NTFS_OK &&
                            ntfs_frs_find_attr(live_frs, frs_size, NTFS_AT_ATTRIBUTE_LIST, NULL, 0,
                                               &live_al_hdr, &live_al_off) == NTFS_OK);
            if (!live_ok) {
                can_write_orig = false;
            } else if (live_al_hdr.non_resident == 0u) {
                /* AL was demoted to resident by an in-pwrite spill: rebuild orig_al in fresh clusters */
                wrote_orig = rp_rebuild_nr_al_into_orig(vol, mft_no, orig_frs, frs_size,
                                                        orig_al, orig_al_len);
                can_write_orig = false; /* Already written (or left live_frs + live_al intact) */
            } else {
                /* Snapshot actual on-disk live_al ONLY if AL commit succeeded (pwrite_started) */
                if (pwrite_started) {
                    ntfs_attr_handle_t cur_al_h;
                    if (ntfs_attr_open(vol, mft_no, NTFS_AT_ATTRIBUTE_LIST, NULL, 0, &cur_al_h) == NTFS_OK) {
                        if (cur_al_h.data_size > 0u && cur_al_h.data_size <= 262144u) {
                            live_al = (uint8_t *)malloc((size_t)cur_al_h.data_size);
                            if (live_al) {
                                size_t got = 0;
                                if (ntfs_attr_pread(&cur_al_h, live_al, (size_t)cur_al_h.data_size,
                                                    0, &got) == NTFS_OK) {
                                    live_al_len = got;
                                } else {
                                    free(live_al);
                                    live_al = NULL;
                                }
                            }
                        }
                        ntfs_attr_close(&cur_al_h);
                    }
                }
                al_rb_err = rp_al_write_bytes(vol, mft_no, orig_al, orig_al_len);
                if (al_rb_err != NTFS_OK ||
                    ntfs_mft_read_record(vol, mft_no, live_frs) != NTFS_OK ||
                    !rp_splice_live_al(orig_frs, live_frs, frs_size)) {
                    can_write_orig = false;
                }
            }
            free(live_frs);
        } else if (!orig_al_nr) {
            bool cur_al_promoted = false;
            ntfs_attr_handle_t cur_al;
            if (ntfs_attr_open(vol, mft_no, NTFS_AT_ATTRIBUTE_LIST, NULL, 0, &cur_al) == NTFS_OK) {
                if (cur_al.non_resident) {
                    cur_al_promoted = true;
                    if (ntfs_runlist_merge(&rb_al_rl, &cur_al.runlist) == NTFS_OK) {
                        free_rb_al = true;
                    }
                }
                ntfs_attr_close(&cur_al);
            }
            if (!wrote_orig && can_write_orig && ntfs_mft_write_record(vol, mft_no, orig_frs) == NTFS_OK) {
                wrote_orig = true;
            }
            if (!wrote_orig && cur_al_promoted && has_al && !pwrite_started && orig_al) {
                /* Promoted non-res AL has data_size == orig_al_len: restore clean orig_al (0 MFT writes) */
                (void)rp_al_write_bytes(vol, mft_no, orig_al, orig_al_len);
            }
            can_write_orig = false;
        }

        if (!wrote_orig && can_write_orig && ntfs_mft_write_record(vol, mft_no, orig_frs) == NTFS_OK) {
            wrote_orig = true;
        }
        if (wrote_orig && vol->alloc) {
            if (free_rb_al) {
                (void)ntfs_free_clusters(vol->alloc, &rb_al_rl);
            }
            if (free_rb_rp) {
                (void)ntfs_free_clusters(vol->alloc, &rb_rp_rl);
            }
        }
        if (has_al && orig_al_nr && !wrote_orig && live_al) {
            /* Keep on-disk AL coherent with actual post-spill live_frs; restore orig_al on EIO */
            if (rp_al_write_bytes(vol, mft_no, live_al, live_al_len) != NTFS_OK &&
                al_rb_err == NTFS_OK && orig_al) {
                (void)rp_al_write_bytes(vol, mft_no, orig_al, orig_al_len);
            }
        }
        free(live_al);
        ntfs_runlist_free(&rb_al_rl);
        ntfs_runlist_free(&rb_rp_rl);
    }

    free(new_al);
    free(old_ext_nos);
    free(orig_al);
    ntfs_runlist_free(&old_rp_rl);
    free(orig_frs);
    free(frs);
    if (err != NTFS_OK) {
        return err;
    }

    if (old_tag != 0u && old_tag != info.tag) {
        (void)ntfs_extend_reparse_delete(vol, old_tag, file_ref);
    }
    (void)ntfs_extend_reparse_insert(vol, info.tag, file_ref);
    return NTFS_OK;
}

ntfs_err_t ntfs_reparse_delete(ntfs_volume_t *vol, ntfs_mft_no_t mft_no) {
    if (!vol) {
        return NTFS_ERR_INVAL;
    }
    if (vol->opts.read_only) {
        return NTFS_ERR_ROFS;
    }

    uint32_t old_tag = 0;
    ntfs_reparse_info_t old_info;
    if (ntfs_reparse_read(vol, mft_no, &old_info) == NTFS_OK) {
        old_tag = old_info.tag;
    }

    size_t frs_size = vol->boot.mft_record_size;
    uint8_t *frs = (uint8_t *)malloc(frs_size);
    uint8_t *orig_frs = (uint8_t *)malloc(frs_size);
    if (!frs || !orig_frs) {
        free(orig_frs);
        free(frs);
        return NTFS_ERR_NOMEM;
    }

    ntfs_err_t err = ntfs_mft_read_record(vol, mft_no, frs);
    if (err != NTFS_OK) {
        free(orig_frs);
        free(frs);
        return err;
    }
    memcpy(orig_frs, frs, frs_size);

    ntfs_mft_hdr_t mhdr;
    err = ntfs_mft_parse_hdr(frs, frs_size, &mhdr);
    if (err != NTFS_OK) {
        free(orig_frs);
        free(frs);
        return err;
    }
    ntfs_mft_ref_t file_ref = NTFS_MAKE_MFT_REF(mft_no, mhdr.sequence_number);

    ntfs_runlist_t old_rp_rl;
    ntfs_runlist_init(&old_rp_rl);
    bool has_old_nr_rp = false;
    {
        ntfs_attr_handle_t old_nr;
        ntfs_err_t oerr = ntfs_attr_open(vol, mft_no, NTFS_AT_REPARSE_POINT, NULL, 0, &old_nr);
        if (oerr != NTFS_OK && oerr != NTFS_ERR_NOENT) {
            ntfs_runlist_free(&old_rp_rl);
            free(orig_frs);
            free(frs);
            return oerr;
        }
        if (oerr == NTFS_OK) {
            if (old_nr.non_resident && ntfs_runlist_merge(&old_rp_rl, &old_nr.runlist) == NTFS_OK) {
                has_old_nr_rp = true;
            }
            ntfs_attr_close(&old_nr);
        }
    }

    bool     has_al      = false;
    bool     orig_al_nr  = false;
    bool     found_in_al = false;
    uint8_t *orig_al     = NULL;
    size_t   orig_al_len = 0;
    uint8_t *new_al      = NULL;
    size_t   new_al_len  = 0;
    ntfs_mft_no_t *old_ext_nos = NULL;
    size_t         old_ext_cnt = 0;
    size_t         old_ext_cap = 0;

    ntfs_attr_hdr_t ah;
    size_t aoff = 0;
    if (ntfs_frs_find_attr(frs, frs_size, NTFS_AT_ATTRIBUTE_LIST, NULL, 0, &ah, &aoff) == NTFS_OK) {
        has_al     = true;
        orig_al_nr = (ah.non_resident != 0u);
        ntfs_attr_handle_t al_h;
        err = ntfs_attr_open(vol, mft_no, NTFS_AT_ATTRIBUTE_LIST, NULL, 0, &al_h);
        if (err == NTFS_OK) {
            if (al_h.data_size > 262144u) {
                err = NTFS_ERR_CORRUPT;
            } else if (al_h.data_size > 0u) {
                orig_al = (uint8_t *)malloc((size_t)al_h.data_size);
                new_al  = (uint8_t *)malloc((size_t)al_h.data_size);
                if (!orig_al || !new_al) {
                    err = NTFS_ERR_NOMEM;
                } else {
                    size_t got = 0;
                    err = ntfs_attr_pread(&al_h, orig_al, (size_t)al_h.data_size, 0, &got);
                    if (err == NTFS_OK) {
                        orig_al_len = got;
                    }
                }
            }
            ntfs_attr_close(&al_h);
        }
        if (err != NTFS_OK) {
            free(new_al);
            free(orig_al);
            ntfs_runlist_free(&old_rp_rl);
            free(orig_frs);
            free(frs);
            return err;
        }
        size_t pos = 0;
        while (orig_al && pos + 26u <= orig_al_len) {
            uint32_t etype = ntfs_le32(orig_al + pos + 0x00);
            uint16_t elen  = ntfs_le16(orig_al + pos + 0x04);
            uint8_t  enlen = orig_al[pos + 0x06];
            ntfs_mft_ref_t eref = ntfs_le64(orig_al + pos + 0x10);
            if (elen < 26u || (elen & 7u) != 0u || pos + elen > orig_al_len) {
                break;
            }
            if (etype == NTFS_AT_REPARSE_POINT && enlen == 0u) {
                found_in_al = true;
                ntfs_mft_no_t eno = NTFS_MFT_NO(eref);
                if (eno != mft_no) {
                    bool dup = false;
                    for (size_t j = 0; j < old_ext_cnt; ++j) {
                        if (old_ext_nos[j] == eno) {
                            dup = true;
                            break;
                        }
                    }
                    if (!dup) {
                        if (old_ext_cnt == old_ext_cap) {
                            size_t ncap = (old_ext_cap == 0u) ? 4u : (old_ext_cap * 2u);
                            ntfs_mft_no_t *nb = (ntfs_mft_no_t *)realloc(
                                old_ext_nos, ncap * sizeof(ntfs_mft_no_t));
                            if (nb) {
                                old_ext_nos = nb;
                                old_ext_cap = ncap;
                            }
                        }
                        if (old_ext_cnt < old_ext_cap) {
                            old_ext_nos[old_ext_cnt++] = eno;
                        }
                    }
                }
                pos += elen;
                continue;
            }
            memcpy(new_al + new_al_len, orig_al + pos, elen);
            new_al_len += elen;
            pos += elen;
        }
    }

    bool found_in_base = false;
    while (ntfs_frs_find_attr(frs, frs_size, NTFS_AT_REPARSE_POINT, NULL, 0,
                              &ah, &aoff) == NTFS_OK) {
        (void)ntfs_frs_delete_attr_at(frs, frs_size, aoff);
        found_in_base = true;
    }

    if (!found_in_base && !found_in_al) {
        free(old_ext_nos);
        free(new_al);
        free(orig_al);
        ntfs_runlist_free(&old_rp_rl);
        free(orig_frs);
        free(frs);
        return NTFS_ERR_NOENT;
    }

    update_frs_reparse_flags(vol, frs, frs_size, file_ref, false, 0u);

    /* If resident AL had entries stripped, update in-memory FRS atomically (new_al_len <= orig_al_len) */
    if (has_al && !orig_al_nr && found_in_al &&
        ntfs_frs_find_attr(frs, frs_size, NTFS_AT_ATTRIBUTE_LIST, NULL, 0, &ah, &aoff) == NTFS_OK) {
        (void)ntfs_frs_delete_attr_at(frs, frs_size, aoff);
        err = ntfs_frs_insert_resident_attr(frs, frs_size, NTFS_AT_ATTRIBUTE_LIST,
                                            NULL, 0, 0u, new_al, new_al_len);
    }

    bool base_written = false;
    if (err == NTFS_OK) {
        err = ntfs_mft_write_record(vol, mft_no, frs);
        if (err == NTFS_OK) {
            base_written = true;
        }
    }
    if (err == NTFS_OK && has_al && orig_al_nr && found_in_al) {
        err = rp_al_write_bytes(vol, mft_no, new_al, new_al_len);
    }

    if (err == NTFS_OK) {
        rp_clean_ext_reparse(vol, frs_size, old_ext_nos, old_ext_cnt);
        if (has_old_nr_rp && vol->alloc) {
            (void)ntfs_free_clusters(vol->alloc, &old_rp_rl);
        }
        sync_frs_parent_i30_reparse(vol, frs, frs_size, file_ref);
    } else if (base_written) {
        if (has_al && orig_al_nr && orig_al) {
            ntfs_err_t al_rb_err = rp_al_write_bytes(vol, mft_no, orig_al, orig_al_len);
            bool can_write_orig  = (al_rb_err == NTFS_OK);
            if (can_write_orig) {
                uint8_t *live_frs = (uint8_t *)malloc(frs_size);
                if (!live_frs || ntfs_mft_read_record(vol, mft_no, live_frs) != NTFS_OK ||
                    !rp_splice_live_al(orig_frs, live_frs, frs_size)) {
                    can_write_orig = false;
                }
                free(live_frs);
            }
            bool wrote_orig = false;
            if (can_write_orig && ntfs_mft_write_record(vol, mft_no, orig_frs) == NTFS_OK) {
                wrote_orig = true;
            }
            if (!wrote_orig && new_al) {
                if (rp_al_write_bytes(vol, mft_no, new_al, new_al_len) != NTFS_OK && orig_al) {
                    (void)rp_al_write_bytes(vol, mft_no, orig_al, orig_al_len);
                }
            }
        } else {
            (void)ntfs_mft_write_record(vol, mft_no, orig_frs);
        }
    }

    free(old_ext_nos);
    free(new_al);
    free(orig_al);
    ntfs_runlist_free(&old_rp_rl);
    free(orig_frs);
    free(frs);
    if (err != NTFS_OK) {
        return err;
    }

    if (old_tag != 0u) {
        (void)ntfs_extend_reparse_delete(vol, old_tag, file_ref);
    }
    return NTFS_OK;
}
