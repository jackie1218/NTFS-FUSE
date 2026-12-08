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

/* Register unnamed $REPARSE_POINT in $ATTRIBUTE_LIST (if AL exists) in sorted type order. */
static ntfs_err_t rp_al_register_reparse(ntfs_volume_t *vol, ntfs_mft_no_t mft_no,
                                         uint8_t *frs, size_t frs_size,
                                         uint16_t instance, ntfs_mft_ref_t base_ref) {
    ntfs_attr_hdr_t al_hdr;
    size_t al_off = 0;
    if (ntfs_frs_find_attr(frs, frs_size, NTFS_AT_ATTRIBUTE_LIST, NULL, 0,
                           &al_hdr, &al_off) != NTFS_OK) {
        return NTFS_OK;
    }

    uint8_t new_ent[32];
    memset(new_ent, 0, sizeof(new_ent));
    ntfs_put_le32(new_ent + 0x00, NTFS_AT_REPARSE_POINT);
    ntfs_put_le16(new_ent + 0x04, (uint16_t)sizeof(new_ent));
    new_ent[0x06] = 0u;
    new_ent[0x07] = 26u;
    ntfs_put_sle64(new_ent + 0x08, 0);
    ntfs_put_le64(new_ent + 0x10, base_ref);
    ntfs_put_le16(new_ent + 0x18, instance);

    bool al_nr = (al_hdr.non_resident != 0u);
    uint8_t *al_buf = NULL;
    size_t   al_len = 0;
    if (!al_nr) {
        size_t voff = al_off + al_hdr.value_offset;
        if (!ntfs_range_ok(voff, al_hdr.value_length, frs_size)) {
            return NTFS_ERR_CORRUPT;
        }
        al_len = al_hdr.value_length;
        al_buf = (uint8_t *)malloc(al_len + sizeof(new_ent));
        if (!al_buf) {
            return NTFS_ERR_NOMEM;
        }
        memcpy(al_buf, frs + voff, al_len);
    } else {
        ntfs_attr_handle_t al_h;
        ntfs_err_t err = ntfs_attr_open(vol, mft_no, NTFS_AT_ATTRIBUTE_LIST, NULL, 0, &al_h);
        if (err != NTFS_OK) {
            return err;
        }
        al_len = (size_t)al_h.data_size;
        al_buf = (uint8_t *)malloc(al_len + sizeof(new_ent));
        if (!al_buf) {
            ntfs_attr_close(&al_h);
            return NTFS_ERR_NOMEM;
        }
        size_t got = 0;
        err = ntfs_attr_pread(&al_h, al_buf, al_len, 0, &got);
        ntfs_attr_close(&al_h);
        if (err != NTFS_OK) {
            free(al_buf);
            return err;
        }
        al_len = got;
    }

    uint8_t *out_al = (uint8_t *)malloc(al_len + sizeof(new_ent));
    if (!out_al) {
        free(al_buf);
        return NTFS_ERR_NOMEM;
    }
    size_t out_len = 0, pos = 0;
    bool inserted = false;
    while (pos + 26u <= al_len) {
        uint32_t etype = ntfs_le32(al_buf + pos + 0x00);
        uint16_t elen  = ntfs_le16(al_buf + pos + 0x04);
        uint8_t  enlen = al_buf[pos + 0x06];
        if (elen < 26u || (elen & 7u) != 0u || pos + elen > al_len) {
            break;
        }
        if (etype == NTFS_AT_REPARSE_POINT && enlen == 0u) {
            pos += elen;
            continue;
        }
        if (!inserted && etype > NTFS_AT_REPARSE_POINT) {
            memcpy(out_al + out_len, new_ent, sizeof(new_ent));
            out_len += sizeof(new_ent);
            inserted = true;
        }
        memcpy(out_al + out_len, al_buf + pos, elen);
        out_len += elen;
        pos += elen;
    }
    if (!inserted) {
        memcpy(out_al + out_len, new_ent, sizeof(new_ent));
        out_len += sizeof(new_ent);
    }
    free(al_buf);

    ntfs_err_t err = NTFS_OK;
    if (!al_nr) {
        (void)ntfs_frs_delete_attr_at(frs, frs_size, al_off);
        err = ntfs_frs_insert_resident_attr(frs, frs_size, NTFS_AT_ATTRIBUTE_LIST,
                                            NULL, 0, 0u, out_al, out_len);
    } else {
        ntfs_attr_handle_t al_h;
        err = ntfs_attr_open(vol, mft_no, NTFS_AT_ATTRIBUTE_LIST, NULL, 0, &al_h);
        if (err == NTFS_OK) {
            size_t nw = 0;
            err = ntfs_attr_pwrite(&al_h, out_al, out_len, 0, &nw);
            if (err == NTFS_OK && al_h.data_size > out_len) {
                err = ntfs_attr_truncate(&al_h, out_len);
            }
            ntfs_attr_close(&al_h);
            if (err == NTFS_OK) {
                err = ntfs_mft_read_record(vol, mft_no, frs);
            }
        }
    }
    free(out_al);
    return err;
}

/* Remove unnamed $REPARSE_POINT from base FRS and any extension FRSs listed in $ATTRIBUTE_LIST. */
static bool remove_reparse_across_al(ntfs_volume_t *vol, ntfs_mft_no_t mft_no,
                                     uint8_t *frs, size_t frs_size) {
    bool found = false;
    ntfs_attr_hdr_t ah;
    size_t aoff = 0;

    if (ntfs_frs_find_attr(frs, frs_size, NTFS_AT_ATTRIBUTE_LIST, NULL, 0, &ah, &aoff) == NTFS_OK) {
        bool al_nr = (ah.non_resident != 0u);
        ntfs_attr_handle_t al_h;
        if (ntfs_attr_open(vol, mft_no, NTFS_AT_ATTRIBUTE_LIST, NULL, 0, &al_h) == NTFS_OK) {
            if (al_h.data_size > 0 && al_h.data_size <= 262144u) {
                uint8_t *al_buf = (uint8_t *)malloc((size_t)al_h.data_size);
                uint8_t *new_al = (uint8_t *)malloc((size_t)al_h.data_size);
                if (al_buf && new_al) {
                    size_t got = 0;
                    if (ntfs_attr_pread(&al_h, al_buf, (size_t)al_h.data_size, 0, &got) == NTFS_OK) {
                        size_t pos = 0, nlen = 0;
                        bool stripped = false;
                        while (pos + 26u <= got) {
                            uint32_t etype = ntfs_le32(al_buf + pos + 0x00);
                            uint16_t elen  = ntfs_le16(al_buf + pos + 0x04);
                            uint8_t  enlen = al_buf[pos + 0x06];
                            ntfs_mft_ref_t eref = ntfs_le64(al_buf + pos + 0x10);
                            if (elen < 26u || (elen & 7u) != 0u || pos + elen > got) {
                                break;
                            }
                            if (etype == NTFS_AT_REPARSE_POINT && enlen == 0u) {
                                ntfs_mft_no_t eno = NTFS_MFT_NO(eref);
                                if (eno != mft_no) {
                                    uint8_t *efrs = (uint8_t *)malloc(frs_size);
                                    if (efrs && ntfs_mft_read_record(vol, eno, efrs) == NTFS_OK) {
                                        ntfs_attr_hdr_t eah;
                                        size_t eaoff = 0;
                                        bool emod = false;
                                        while (ntfs_frs_find_attr(efrs, frs_size,
                                                                  NTFS_AT_REPARSE_POINT,
                                                                  NULL, 0, &eah, &eaoff) == NTFS_OK) {
                                            (void)ntfs_frs_delete_attr_at(efrs, frs_size, eaoff);
                                            emod = true;
                                            found = true;
                                        }
                                        if (emod) {
                                            (void)ntfs_mft_write_record(vol, eno, efrs);
                                        }
                                    }
                                    free(efrs);
                                }
                                stripped = true;
                                pos += elen;
                                continue;
                            }
                            memcpy(new_al + nlen, al_buf + pos, elen);
                            nlen += elen;
                            pos += elen;
                        }
                        if (stripped) {
                            if (!al_nr) {
                                (void)ntfs_frs_delete_attr_at(frs, frs_size, aoff);
                                (void)ntfs_frs_insert_resident_attr(frs, frs_size,
                                    NTFS_AT_ATTRIBUTE_LIST, NULL, 0, 0u, new_al, nlen);
                            } else {
                                size_t nw_al = 0;
                                if (ntfs_attr_pwrite(&al_h, new_al, nlen, 0, &nw_al) == NTFS_OK &&
                                    al_h.data_size > nlen) {
                                    (void)ntfs_attr_truncate(&al_h, nlen);
                                }
                                /* Re-read base FRS immediately so non-res AL header/runlist stays coherent */
                                (void)ntfs_mft_read_record(vol, mft_no, frs);
                            }
                        }
                    }
                }
                free(al_buf);
                free(new_al);
            }
            ntfs_attr_close(&al_h);
        }
    }

    while (ntfs_frs_find_attr(frs, frs_size, NTFS_AT_REPARSE_POINT, NULL, 0,
                              &ah, &aoff) == NTFS_OK) {
        (void)ntfs_frs_delete_attr_at(frs, frs_size, aoff);
        found = true;
    }
    return found;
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
    memcpy(orig_frs, frs, frs_size);

    ntfs_mft_hdr_t mhdr;
    err = ntfs_mft_parse_hdr(frs, frs_size, &mhdr);
    if (err != NTFS_OK) {
        free(orig_frs);
        free(frs);
        return err;
    }
    ntfs_mft_ref_t file_ref = NTFS_MAKE_MFT_REF(mft_no, mhdr.sequence_number);

    /* Collect old non-resident $REPARSE_POINT runlist (across base or ext FRSs); defer free until write succeeds */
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

    (void)remove_reparse_across_al(vol, mft_no, frs, frs_size);

    /* Insert new $REPARSE_POINT */
    bool spilled = false;
    err = ntfs_frs_insert_resident_attr(frs, frs_size, NTFS_AT_REPARSE_POINT,
                                        NULL, 0, 0u, raw, raw_len);
    if (err == NTFS_ERR_NOSPC) {
        err = ntfs_mft_spill_to_extension(vol, mft_no, frs);
        if (err == NTFS_OK) {
            spilled = true;
            err = ntfs_frs_insert_resident_attr(frs, frs_size, NTFS_AT_REPARSE_POINT,
                                                NULL, 0, 0u, raw, raw_len);
        }
        if (err == NTFS_ERR_NOSPC) {
            /* Insert empty resident $REPARSE_POINT, register in AL, write FRS, promote via pwrite */
            err = ntfs_frs_insert_resident_attr(frs, frs_size, NTFS_AT_REPARSE_POINT,
                                                NULL, 0, 0u, NULL, 0u);
            if (err == NTFS_OK) {
                ntfs_attr_hdr_t rp_h;
                size_t rp_off = 0;
                if (ntfs_frs_find_attr(frs, frs_size, NTFS_AT_REPARSE_POINT, NULL, 0,
                                       &rp_h, &rp_off) == NTFS_OK) {
                    err = rp_al_register_reparse(vol, mft_no, frs, frs_size,
                                                 rp_h.instance, file_ref);
                }
            }
            if (err == NTFS_OK) {
                update_frs_reparse_flags(vol, frs, frs_size, file_ref, true, info.tag);
                err = ntfs_mft_write_record(vol, mft_no, frs);
            }
            if (err == NTFS_OK) {
                ntfs_attr_handle_t rph;
                err = ntfs_attr_open(vol, mft_no, NTFS_AT_REPARSE_POINT, NULL, 0, &rph);
                if (err == NTFS_OK) {
                    size_t nw = 0;
                    err = ntfs_attr_pwrite(&rph, raw, raw_len, 0, &nw);
                    ntfs_attr_close(&rph);
                }
                if (err == NTFS_OK) {
                    if (has_old_nr_rp && vol->alloc) {
                        (void)ntfs_free_clusters(vol->alloc, &old_rp_rl);
                    }
                    sync_frs_parent_i30_reparse(vol, frs, frs_size, file_ref);
                } else if (!spilled) {
                    (void)ntfs_mft_write_record(vol, mft_no, orig_frs);
                }
            }
            ntfs_runlist_free(&old_rp_rl);
            free(orig_frs);
            free(frs);
            if (err == NTFS_OK) {
                if (old_tag != 0u && old_tag != info.tag) {
                    (void)ntfs_extend_reparse_delete(vol, old_tag, file_ref);
                }
                (void)ntfs_extend_reparse_insert(vol, info.tag, file_ref);
            }
            return err;
        }
    }

    if (err == NTFS_OK) {
        ntfs_attr_hdr_t rp_h;
        size_t rp_off = 0;
        if (ntfs_frs_find_attr(frs, frs_size, NTFS_AT_REPARSE_POINT, NULL, 0,
                               &rp_h, &rp_off) == NTFS_OK) {
            err = rp_al_register_reparse(vol, mft_no, frs, frs_size, rp_h.instance, file_ref);
        }
    }

    if (err != NTFS_OK) {
        ntfs_runlist_free(&old_rp_rl);
        free(orig_frs);
        free(frs);
        return err;
    }

    update_frs_reparse_flags(vol, frs, frs_size, file_ref, true, info.tag);
    err = ntfs_mft_write_record(vol, mft_no, frs);
    if (err == NTFS_OK) {
        if (has_old_nr_rp && vol->alloc) {
            (void)ntfs_free_clusters(vol->alloc, &old_rp_rl);
        }
        sync_frs_parent_i30_reparse(vol, frs, frs_size, file_ref);
    }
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
    if (!frs) {
        return NTFS_ERR_NOMEM;
    }

    ntfs_err_t err = ntfs_mft_read_record(vol, mft_no, frs);
    if (err != NTFS_OK) {
        free(frs);
        return err;
    }

    ntfs_mft_hdr_t mhdr;
    err = ntfs_mft_parse_hdr(frs, frs_size, &mhdr);
    if (err != NTFS_OK) {
        free(frs);
        return err;
    }
    ntfs_mft_ref_t file_ref = NTFS_MAKE_MFT_REF(mft_no, mhdr.sequence_number);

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

    if (!remove_reparse_across_al(vol, mft_no, frs, frs_size)) {
        ntfs_runlist_free(&old_rp_rl);
        free(frs);
        return NTFS_ERR_NOENT;
    }

    update_frs_reparse_flags(vol, frs, frs_size, file_ref, false, 0u);
    err = ntfs_mft_write_record(vol, mft_no, frs);
    if (err == NTFS_OK) {
        if (has_old_nr_rp && vol->alloc) {
            (void)ntfs_free_clusters(vol->alloc, &old_rp_rl);
        }
        sync_frs_parent_i30_reparse(vol, frs, frs_size, file_ref);
    }
    ntfs_runlist_free(&old_rp_rl);
    free(frs);
    if (err != NTFS_OK) {
        return err;
    }

    if (old_tag != 0u) {
        (void)ntfs_extend_reparse_delete(vol, old_tag, file_ref);
    }
    return NTFS_OK;
}
