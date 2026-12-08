#include "ntfs/attr.h"

#include "ntfs/alloc.h"
#include "ntfs/compress.h"
#include "ntfs/endian.h"
#include "ntfs/io.h"
#include "ntfs/mft.h"
#include "ntfs/name.h"
#include "ntfs/usa.h"
#include "ntfs/volume.h"

#include <stdlib.h>
#include <string.h>

/* ==========================================================================
 * Attribute Header Parsing & Iteration
 * ========================================================================== */

ntfs_err_t ntfs_attr_parse_hdr(const uint8_t *buf, size_t avail, ntfs_attr_hdr_t *out) {
    if (buf == NULL || out == NULL || avail < 4u) {
        return NTFS_ERR_INVAL;
    }

    memset(out, 0, sizeof(*out));
    uint32_t type = ntfs_le32(buf + 0x00);
    if (type == NTFS_AT_END) {
        out->type = NTFS_AT_END;
        out->length = 4u;
        return NTFS_OK;
    }

    if (avail < 24u) {
        return NTFS_ERR_CORRUPT;
    }

    uint32_t length      = ntfs_le32(buf + 0x04);
    uint8_t  non_res     = buf[0x08];
    uint8_t  name_len    = buf[0x09];
    uint16_t name_off    = ntfs_le16(buf + 0x0A);
    uint16_t flags       = ntfs_le16(buf + 0x0C);
    uint16_t instance    = ntfs_le16(buf + 0x0E);

    if (length < 24u || (length & 7u) != 0u || length > avail || non_res > 1u) {
        return NTFS_ERR_CORRUPT;
    }
    if (name_len > 0u) {
        size_t min_name_off = (non_res != 0u) ? 0x40u : 0x18u;
        if ((size_t)name_off < min_name_off ||
            !ntfs_range_ok((size_t)name_off, (size_t)name_len * 2u, (size_t)length)) {
            return NTFS_ERR_CORRUPT;
        }
    }

    out->type         = type;
    out->length       = length;
    out->non_resident = non_res;
    out->name_length  = name_len;
    out->name_offset  = name_off;
    out->flags        = flags;
    out->instance     = instance;

    if (non_res == 0u) {
        uint32_t val_len = ntfs_le32(buf + 0x10);
        uint16_t val_off = ntfs_le16(buf + 0x14);
        uint8_t  rflags  = buf[0x16];
        if (val_off < 0x18u || !ntfs_range_ok((size_t)val_off, (size_t)val_len, (size_t)length)) {
            return NTFS_ERR_CORRUPT;
        }
        out->value_length   = val_len;
        out->value_offset   = val_off;
        out->resident_flags = rflags;
        out->data_size      = val_len;
        out->allocated_size = val_len;
        out->initialized_size = val_len;
    } else {
        if (length < 0x40u) {
            return NTFS_ERR_CORRUPT;
        }
        ntfs_vcn_t low_vcn  = ntfs_sle64(buf + 0x10);
        ntfs_vcn_t high_vcn = ntfs_sle64(buf + 0x18);
        uint16_t   mp_off   = ntfs_le16(buf + 0x20);
        uint8_t    cu       = buf[0x22];

        if (low_vcn < 0 || high_vcn < low_vcn - 1) {
            return NTFS_ERR_CORRUPT;
        }
        if (mp_off < 0x40u || mp_off > length) {
            return NTFS_ERR_CORRUPT;
        }

        out->lowest_vcn           = low_vcn;
        out->highest_vcn          = high_vcn;
        out->mapping_pairs_offset = mp_off;
        out->compression_unit     = cu;
        out->allocated_size       = ntfs_le64(buf + 0x28);
        out->data_size            = ntfs_le64(buf + 0x30);
        out->initialized_size     = ntfs_le64(buf + 0x38);

        bool wants_comp = (low_vcn == 0) &&
                          (cu > 0u || (flags & (NTFS_ATTR_FLAG_COMPRESSED | NTFS_ATTR_FLAG_SPARSE)) != 0u);
        if (wants_comp && mp_off >= 0x48u && length >= 0x48u &&
            (name_len == 0u || name_off >= 0x48u)) {
            out->compressed_size = ntfs_le64(buf + 0x40);
            out->has_compressed_size = true;
        }
    }

    return NTFS_OK;
}

ntfs_err_t ntfs_attr_iter_init(const uint8_t *frs, size_t frs_size, ntfs_attr_iter_t *it) {
    if (frs == NULL || it == NULL || frs_size < NTFS_MFT_HDR_MIN_SIZE) {
        return NTFS_ERR_INVAL;
    }
    ntfs_mft_hdr_t hdr;
    ntfs_err_t err = ntfs_mft_parse_hdr(frs, frs_size, &hdr);
    if (err != NTFS_OK) {
        return err;
    }
    if (hdr.attrs_offset >= frs_size || hdr.bytes_in_use > frs_size ||
        hdr.attrs_offset > hdr.bytes_in_use) {
        return NTFS_ERR_CORRUPT;
    }
    it->record = frs;
    it->record_size = hdr.bytes_in_use;
    it->offset = hdr.attrs_offset;
    return NTFS_OK;
}

ntfs_err_t ntfs_attr_iter_next(ntfs_attr_iter_t *it, ntfs_attr_hdr_t *out_hdr,
                               size_t *out_offset) {
    if (it == NULL || it->record == NULL || out_hdr == NULL) {
        return NTFS_ERR_INVAL;
    }
    if (it->offset + 4u > it->record_size) {
        return NTFS_ERR_NOENT;
    }
    if (ntfs_le32(it->record + it->offset) == NTFS_AT_END) {
        return NTFS_ERR_NOENT;
    }

    ntfs_err_t err = ntfs_attr_parse_hdr(it->record + it->offset,
                                         it->record_size - it->offset, out_hdr);
    if (err != NTFS_OK) {
        return err;
    }
    if (out_offset != NULL) {
        *out_offset = it->offset;
    }
    it->offset += out_hdr->length;
    return NTFS_OK;
}

/* ==========================================================================
 * Typed Attribute Payload Parsers & Serializers
 * ========================================================================== */

ntfs_err_t ntfs_std_info_parse(const uint8_t *val, size_t len, ntfs_std_info_t *out) {
    if (val == NULL || out == NULL) {
        return NTFS_ERR_INVAL;
    }
    if (len < 48u) {
        return NTFS_ERR_CORRUPT;
    }

    memset(out, 0, sizeof(*out));
    out->creation_time    = ntfs_le64(val + 0x00);
    out->mtime            = ntfs_le64(val + 0x08);
    out->ctime            = ntfs_le64(val + 0x10);
    out->atime            = ntfs_le64(val + 0x18);
    out->file_attributes  = ntfs_le32(val + 0x20);
    out->maximum_versions = ntfs_le32(val + 0x24);
    out->dir_flags        = ntfs_le32(val + 0x28);
    out->class_id         = ntfs_le32(val + 0x2C);

    if (len >= 72u) {
        out->owner_id      = ntfs_le32(val + 0x30);
        out->security_id   = ntfs_le32(val + 0x34);
        out->quota_charged = ntfs_le64(val + 0x38);
        out->usn           = ntfs_le64(val + 0x40);
        out->is_v3         = true;
    }
    return NTFS_OK;
}

ntfs_err_t ntfs_std_info_serialize(const ntfs_std_info_t *si, uint8_t *out, size_t cap,
                                   size_t *out_len) {
    if (si == NULL || out == NULL) {
        return NTFS_ERR_INVAL;
    }
    size_t need = si->is_v3 ? 72u : 48u;
    if (cap < need) {
        return NTFS_ERR_RANGE;
    }

    ntfs_put_le64(out + 0x00, si->creation_time);
    ntfs_put_le64(out + 0x08, si->mtime);
    ntfs_put_le64(out + 0x10, si->ctime);
    ntfs_put_le64(out + 0x18, si->atime);
    ntfs_put_le32(out + 0x20, si->file_attributes);
    ntfs_put_le32(out + 0x24, si->maximum_versions);
    ntfs_put_le32(out + 0x28, si->dir_flags);
    ntfs_put_le32(out + 0x2C, si->class_id);

    if (si->is_v3) {
        ntfs_put_le32(out + 0x30, si->owner_id);
        ntfs_put_le32(out + 0x34, si->security_id);
        ntfs_put_le64(out + 0x38, si->quota_charged);
        ntfs_put_le64(out + 0x40, si->usn);
    }
    if (out_len != NULL) {
        *out_len = need;
    }
    return NTFS_OK;
}

ntfs_err_t ntfs_file_name_parse(const uint8_t *val, size_t len, ntfs_file_name_t *out) {
    if (val == NULL || out == NULL) {
        return NTFS_ERR_INVAL;
    }
    if (len < 0x42u) {
        return NTFS_ERR_CORRUPT;
    }

    uint8_t name_len = val[0x40];
    size_t name_bytes = (size_t)name_len * 2u;
    if (!ntfs_range_ok(0x42u, name_bytes, len)) {
        return NTFS_ERR_CORRUPT;
    }

    memset(out, 0, sizeof(*out));
    out->parent_dir        = ntfs_le64(val + 0x00);
    out->creation_time     = ntfs_le64(val + 0x08);
    out->mtime             = ntfs_le64(val + 0x10);
    out->ctime             = ntfs_le64(val + 0x18);
    out->atime             = ntfs_le64(val + 0x20);
    out->allocated_size    = ntfs_le64(val + 0x28);
    out->data_size         = ntfs_le64(val + 0x30);
    out->file_attributes   = ntfs_le32(val + 0x38);
    out->ea_or_reparse_tag = ntfs_le32(val + 0x3C);
    out->name_len          = name_len;
    out->name_type         = val[0x41];
    if (name_bytes > 0u) {
        memcpy(out->name_utf16le, val + 0x42, name_bytes);
    }
    return NTFS_OK;
}

ntfs_err_t ntfs_file_name_serialize(const ntfs_file_name_t *fn, uint8_t *out, size_t cap,
                                    size_t *out_len) {
    if (fn == NULL || out == NULL) {
        return NTFS_ERR_INVAL;
    }
    size_t name_bytes = (size_t)fn->name_len * 2u;
    size_t need = 0x42u + name_bytes;
    if (cap < need) {
        return NTFS_ERR_RANGE;
    }

    ntfs_put_le64(out + 0x00, fn->parent_dir);
    ntfs_put_le64(out + 0x08, fn->creation_time);
    ntfs_put_le64(out + 0x10, fn->mtime);
    ntfs_put_le64(out + 0x18, fn->ctime);
    ntfs_put_le64(out + 0x20, fn->atime);
    ntfs_put_le64(out + 0x28, fn->allocated_size);
    ntfs_put_le64(out + 0x30, fn->data_size);
    ntfs_put_le32(out + 0x38, fn->file_attributes);
    ntfs_put_le32(out + 0x3C, fn->ea_or_reparse_tag);
    out[0x40] = fn->name_len;
    out[0x41] = fn->name_type;
    if (name_bytes > 0u) {
        memcpy(out + 0x42, fn->name_utf16le, name_bytes);
    }
    if (out_len != NULL) {
        *out_len = need;
    }
    return NTFS_OK;
}

ntfs_err_t ntfs_vol_info_parse(const uint8_t *val, size_t len, ntfs_vol_info_t *out) {
    if (val == NULL || out == NULL) {
        return NTFS_ERR_INVAL;
    }
    if (len < 12u) {
        return NTFS_ERR_CORRUPT;
    }
    out->major_ver = val[0x08];
    out->minor_ver = val[0x09];
    out->flags     = ntfs_le16(val + 0x0A);
    return NTFS_OK;
}

ntfs_err_t ntfs_vol_info_serialize(const ntfs_vol_info_t *vi, uint8_t *out, size_t cap) {
    if (vi == NULL || out == NULL) {
        return NTFS_ERR_INVAL;
    }
    if (cap < 12u) {
        return NTFS_ERR_RANGE;
    }
    ntfs_put_le64(out + 0x00, 0u);
    out[0x08] = vi->major_ver;
    out[0x09] = vi->minor_ver;
    ntfs_put_le16(out + 0x0A, vi->flags);
    return NTFS_OK;
}

ntfs_err_t ntfs_ea_info_parse(const uint8_t *val, size_t len, ntfs_ea_info_t *out) {
    if (val == NULL || out == NULL) {
        return NTFS_ERR_INVAL;
    }
    if (len < 8u) {
        return NTFS_ERR_CORRUPT;
    }
    out->packed_ea_size = ntfs_le16(val + 0x00);
    out->need_ea_count  = ntfs_le16(val + 0x02);
    out->query_ea_size  = ntfs_le32(val + 0x04);
    return NTFS_OK;
}

static bool ascii_ieq(const char *a, const char *b, size_t n) {
    for (size_t i = 0; i < n; ++i) {
        unsigned char ca = (unsigned char)a[i];
        unsigned char cb = (unsigned char)b[i];
        if (ca >= 'a' && ca <= 'z') {
            ca = (unsigned char)(ca - 0x20u);
        }
        if (cb >= 'a' && cb <= 'z') {
            cb = (unsigned char)(cb - 0x20u);
        }
        if (ca != cb) {
            return false;
        }
    }
    return true;
}

ntfs_err_t ntfs_ea_find(const uint8_t *ea_buf, size_t ea_len, const char *name,
                        ntfs_ea_entry_t *out) {
    if (ea_buf == NULL || name == NULL || out == NULL) {
        return NTFS_ERR_INVAL;
    }
    size_t target_len = strlen(name);
    size_t pos = 0;

    while (pos + 8u <= ea_len) {
        uint32_t next_off  = ntfs_le32(ea_buf + pos + 0x00);
        uint8_t  flags     = ea_buf[pos + 0x04];
        uint8_t  name_len  = ea_buf[pos + 0x05];
        uint16_t val_len   = ntfs_le16(ea_buf + pos + 0x06);

        size_t payload_len = (size_t)name_len + 1u + (size_t)val_len;
        if (!ntfs_range_ok(pos + 8u, payload_len, ea_len)) {
            return NTFS_ERR_CORRUPT;
        }

        const char *entry_name = (const char *)(ea_buf + pos + 8u);
        if ((size_t)name_len == target_len && ascii_ieq(entry_name, name, target_len)) {
            out->flags     = flags;
            out->name_len  = name_len;
            out->value_len = val_len;
            out->name      = entry_name;
            out->value     = ea_buf + pos + 8u + (size_t)name_len + 1u;
            return NTFS_OK;
        }

        if (next_off == 0u) {
            break;
        }
        size_t min_step = NTFS_ALIGN4(8u + payload_len);
        if ((size_t)next_off < min_step) {
            return NTFS_ERR_CORRUPT;
        }
        size_t next_pos = 0;
        if (!ntfs_add_size(pos, (size_t)next_off, &next_pos) || next_pos > ea_len) {
            break;
        }
        pos = next_pos;
    }

    return NTFS_ERR_NOENT;
}

/* ==========================================================================
 * In-Record Attribute Helpers
 * ========================================================================== */

static bool attr_name_matches(const ntfs_upcase_t *upcase,
                              const uint8_t *a, uint8_t a_len,
                              const uint8_t *b, uint8_t b_len) {
    if (a_len != b_len) {
        return false;
    }
    if (a_len == 0u) {
        return true;
    }
    return ntfs_upcase_cmp_utf16le(upcase, a, a_len, b, b_len) == 0;
}

static int compare_attr_order(const ntfs_upcase_t *upcase,
                              uint32_t type_a, const uint8_t *name_a, uint8_t len_a,
                              ntfs_vcn_t vcn_a,
                              uint32_t type_b, const uint8_t *name_b, uint8_t len_b,
                              ntfs_vcn_t vcn_b) {
    if (type_a != type_b) {
        return (type_a < type_b) ? -1 : 1;
    }
    if (len_a == 0u && len_b > 0u) {
        return -1;
    }
    if (len_a > 0u && len_b == 0u) {
        return 1;
    }
    if (len_a > 0u && len_b > 0u) {
        int c = ntfs_upcase_cmp_utf16le(upcase, name_a, len_a, name_b, len_b);
        if (c != 0) {
            return c;
        }
    }
    if (vcn_a != vcn_b) {
        return (vcn_a < vcn_b) ? -1 : 1;
    }
    return 0;
}

static ntfs_err_t frs_find_attr_ex(const uint8_t *frs, size_t frs_size,
                                   const ntfs_upcase_t *upcase,
                                   uint32_t type, const uint8_t *name_utf16le, uint8_t name_len,
                                   ntfs_attr_hdr_t *out_hdr, size_t *out_offset) {
    ntfs_attr_iter_t it;
    ntfs_err_t err = ntfs_attr_iter_init(frs, frs_size, &it);
    if (err != NTFS_OK) {
        return err;
    }

    ntfs_attr_hdr_t hdr;
    size_t off = 0;
    while ((err = ntfs_attr_iter_next(&it, &hdr, &off)) == NTFS_OK) {
        if (hdr.type == type) {
            const uint8_t *aname = (hdr.name_length > 0u) ? (frs + off + hdr.name_offset) : NULL;
            if (attr_name_matches(upcase, aname, hdr.name_length, name_utf16le, name_len)) {
                if (out_hdr != NULL) {
                    *out_hdr = hdr;
                }
                if (out_offset != NULL) {
                    *out_offset = off;
                }
                return NTFS_OK;
            }
        }
    }
    return (err == NTFS_ERR_NOENT) ? NTFS_ERR_NOENT : err;
}

ntfs_err_t ntfs_frs_find_attr(const uint8_t *frs, size_t frs_size,
                              uint32_t type, const uint8_t *name_utf16le, uint8_t name_len,
                              ntfs_attr_hdr_t *out_hdr, size_t *out_offset) {
    return frs_find_attr_ex(frs, frs_size, NULL, type, name_utf16le, name_len,
                            out_hdr, out_offset);
}

static bool attr_instance_in_use(const uint8_t *frs, size_t frs_size, uint16_t inst) {
    ntfs_attr_iter_t it;
    if (ntfs_attr_iter_init(frs, frs_size, &it) != NTFS_OK) {
        return false;
    }
    ntfs_attr_hdr_t ahdr;
    while (ntfs_attr_iter_next(&it, &ahdr, NULL) == NTFS_OK) {
        if (ahdr.instance == inst) {
            return true;
        }
    }
    return false;
}

static bool alloc_attr_instance(const uint8_t *frs, size_t frs_size,
                                uint16_t *next_inst, uint16_t *out_inst) {
    uint16_t cand = *next_inst;
    for (uint32_t tries = 0; tries < 65536u; ++tries) {
        if (!attr_instance_in_use(frs, frs_size, cand)) {
            *out_inst = cand;
            *next_inst = (uint16_t)(cand + 1u);
            return true;
        }
        cand = (uint16_t)(cand + 1u);
    }
    return false;
}

static bool bytes_to_clusters_checked(uint64_t bytes, uint32_t bpc, uint64_t *out_clusters) {
    uint64_t rounded = 0;
    if (bpc == 0u || !ntfs_add_u64(bytes, (uint64_t)bpc - 1u, &rounded)) {
        return false;
    }
    *out_clusters = rounded / (uint64_t)bpc;
    return true;
}

ntfs_err_t ntfs_frs_insert_resident_attr(uint8_t *frs, size_t frs_size,
                                         uint32_t type, const uint8_t *name_utf16le,
                                         uint8_t name_len, uint8_t res_flags,
                                         const void *val, size_t val_len) {
    if (frs == NULL || frs_size < NTFS_MFT_HDR_MIN_SIZE ||
        (name_len > 0u && name_utf16le == NULL) ||
        (val_len > 0u && val == NULL)) {
        return NTFS_ERR_INVAL;
    }
    if (val_len > frs_size) {
        return NTFS_ERR_NOSPC;
    }

    ntfs_mft_hdr_t mhdr;
    ntfs_err_t err = ntfs_mft_parse_hdr(frs, frs_size, &mhdr);
    if (err != NTFS_OK) {
        return err;
    }
    if (mhdr.bytes_allocated > frs_size || mhdr.bytes_in_use > mhdr.bytes_allocated) {
        return NTFS_ERR_CORRUPT;
    }

    size_t name_off = 0x18u;
    size_t name_bytes = (size_t)name_len * 2u;
    size_t val_off = NTFS_ALIGN8(name_off + name_bytes);
    size_t attr_len = 0;
    if (!ntfs_add_size(val_off, val_len, &attr_len) || attr_len > frs_size) {
        return NTFS_ERR_NOSPC;
    }
    attr_len = NTFS_ALIGN8(attr_len);

    size_t new_used = 0;
    if (!ntfs_add_size((size_t)mhdr.bytes_in_use, attr_len, &new_used) ||
        new_used > (size_t)mhdr.bytes_allocated) {
        return NTFS_ERR_NOSPC;
    }

    uint16_t inst = 0;
    if (!alloc_attr_instance(frs, frs_size, &mhdr.next_attr_instance, &inst)) {
        return NTFS_ERR_NOSPC;
    }

    /* Find sorted insertion offset */
    size_t insert_off = mhdr.attrs_offset;
    ntfs_attr_iter_t it;
    err = ntfs_attr_iter_init(frs, frs_size, &it);
    if (err != NTFS_OK) {
        return err;
    }
    ntfs_attr_hdr_t ahdr;
    size_t off = 0;
    while (ntfs_attr_iter_next(&it, &ahdr, &off) == NTFS_OK) {
        const uint8_t *aname = (ahdr.name_length > 0u) ? (frs + off + ahdr.name_offset) : NULL;
        ntfs_vcn_t avcn = ahdr.non_resident ? ahdr.lowest_vcn : 0;
        if (compare_attr_order(NULL, type, name_utf16le, name_len, 0,
                               ahdr.type, aname, ahdr.name_length, avcn) < 0) {
            insert_off = off;
            break;
        }
        insert_off = off + ahdr.length;
    }

    size_t tail_len = (size_t)mhdr.bytes_in_use - insert_off;
    memmove(frs + insert_off + attr_len, frs + insert_off, tail_len);
    memset(frs + insert_off, 0, attr_len);

    uint8_t *dst = frs + insert_off;
    ntfs_put_le32(dst + 0x00, type);
    ntfs_put_le32(dst + 0x04, (uint32_t)attr_len);
    dst[0x08] = 0u; /* resident */
    dst[0x09] = name_len;
    ntfs_put_le16(dst + 0x0A, (uint16_t)name_off);
    ntfs_put_le16(dst + 0x0C, 0u);
    ntfs_put_le16(dst + 0x0E, inst);
    ntfs_put_le32(dst + 0x10, (uint32_t)val_len);
    ntfs_put_le16(dst + 0x14, (uint16_t)val_off);
    dst[0x16] = res_flags;
    dst[0x17] = 0u;

    if (name_bytes > 0u) {
        memcpy(dst + name_off, name_utf16le, name_bytes);
    }
    if (val_len > 0u) {
        memcpy(dst + val_off, val, val_len);
    }

    mhdr.bytes_in_use = (uint32_t)new_used;
    return ntfs_mft_write_hdr(frs, frs_size, &mhdr);
}

ntfs_err_t ntfs_frs_delete_attr_at(uint8_t *frs, size_t frs_size, size_t attr_offset) {
    if (frs == NULL || frs_size < NTFS_MFT_HDR_MIN_SIZE) {
        return NTFS_ERR_INVAL;
    }

    ntfs_mft_hdr_t mhdr;
    ntfs_err_t err = ntfs_mft_parse_hdr(frs, frs_size, &mhdr);
    if (err != NTFS_OK) {
        return err;
    }
    if (attr_offset < mhdr.attrs_offset || attr_offset >= mhdr.bytes_in_use ||
        mhdr.bytes_in_use > frs_size) {
        return NTFS_ERR_INVAL;
    }

    ntfs_attr_hdr_t ahdr;
    err = ntfs_attr_parse_hdr(frs + attr_offset, (size_t)mhdr.bytes_in_use - attr_offset, &ahdr);
    if (err != NTFS_OK || ahdr.type == NTFS_AT_END) {
        return NTFS_ERR_CORRUPT;
    }

    size_t after = attr_offset + ahdr.length;
    size_t tail_len = (size_t)mhdr.bytes_in_use - after;
    memmove(frs + attr_offset, frs + after, tail_len);
    memset(frs + (size_t)mhdr.bytes_in_use - ahdr.length, 0, ahdr.length);

    mhdr.bytes_in_use -= ahdr.length;
    return ntfs_mft_write_hdr(frs, frs_size, &mhdr);
}

/* ==========================================================================
 * Low-level Runlist Data I/O Helper
 * ========================================================================== */

static ntfs_err_t read_from_runlist(ntfs_volume_t *vol, ntfs_runlist_t *rl,
                                    uint64_t initialized_size,
                                    uint64_t offset, uint8_t *dst, size_t len) {
    uint32_t bpc = vol->boot.bytes_per_cluster;
    size_t done = 0;

    while (done < len) {
        uint64_t cur = offset + (uint64_t)done;
        if (cur >= initialized_size) {
            /* VDL zeroing invariant: [initialized_size, data_size) MUST read as 0 */
            memset(dst + done, 0, len - done);
            return NTFS_OK;
        }

        size_t max_init = len - done;
        if (initialized_size - cur < (uint64_t)max_init) {
            max_init = (size_t)(initialized_size - cur);
        }

        ntfs_vcn_t vcn = (ntfs_vcn_t)(cur >> vol->boot.cluster_shift);
        size_t in_cluster = (size_t)(cur & ((uint64_t)bpc - 1u));

        ntfs_lcn_t lcn = NTFS_LCN_HOLE;
        uint64_t contig = 0;
        ntfs_err_t err = ntfs_runlist_vcn_to_lcn(rl, vcn, &lcn, &contig);
        if (err == NTFS_ERR_NOENT) {
            memset(dst + done, 0, max_init);
            done += max_init;
            continue;
        }
        if (err != NTFS_OK) {
            return err;
        }

        uint64_t avail = 0;
        if (!ntfs_mul_u64(contig, (uint64_t)bpc, &avail)) {
            avail = UINT64_MAX;
        }
        avail -= (uint64_t)in_cluster;

        size_t chunk = max_init;
        if ((uint64_t)chunk > avail) {
            chunk = (size_t)avail;
        }

        if (lcn == NTFS_LCN_HOLE) {
            memset(dst + done, 0, chunk);
        } else {
            uint64_t disk_off = 0;
            if (!ntfs_mul_u64((uint64_t)lcn, (uint64_t)bpc, &disk_off) ||
                !ntfs_add_u64(disk_off, (uint64_t)in_cluster, &disk_off)) {
                return NTFS_ERR_OVERFLOW;
            }
            err = ntfs_io_pread(vol->io, dst + done, chunk, disk_off);
            if (err != NTFS_OK) {
                return err;
            }
        }
        done += chunk;
    }
    return NTFS_OK;
}

static ntfs_err_t read_attr_list_bytes(ntfs_volume_t *vol, const uint8_t *base_frs,
                                       const ntfs_attr_hdr_t *al_hdr, size_t al_off,
                                       uint8_t **out_buf, size_t *out_len) {
    if (al_hdr->data_size == 0u || al_hdr->data_size > (256u * 1024u)) {
        return NTFS_ERR_CORRUPT;
    }
    size_t sz = (size_t)al_hdr->data_size;
    uint8_t *buf = (uint8_t *)malloc(sz);
    if (buf == NULL) {
        return NTFS_ERR_NOMEM;
    }

    if (al_hdr->non_resident == 0u) {
        memcpy(buf, base_frs + al_off + al_hdr->value_offset, sz);
        *out_buf = buf;
        *out_len = sz;
        return NTFS_OK;
    }

    ntfs_runlist_t rl;
    ntfs_runlist_init(&rl);
    const uint8_t *mp = base_frs + al_off + al_hdr->mapping_pairs_offset;
    size_t mp_len = al_hdr->length - al_hdr->mapping_pairs_offset;
    ntfs_err_t err = ntfs_runlist_decode(mp, mp_len, al_hdr->lowest_vcn,
                                         vol->boot.total_clusters, &rl);
    if (err == NTFS_OK) {
        err = read_from_runlist(vol, &rl, al_hdr->initialized_size, 0u, buf, sz);
    }
    ntfs_runlist_free(&rl);
    if (err != NTFS_OK) {
        free(buf);
        return err;
    }
    *out_buf = buf;
    *out_len = sz;
    return NTFS_OK;
}

/* ==========================================================================
 * High-Level Attribute Open / Close
 * ========================================================================== */

ntfs_err_t ntfs_attr_open(ntfs_volume_t *vol, ntfs_mft_no_t base_mft_no,
                          uint32_t type, const uint8_t *name_utf16le, uint8_t name_len,
                          ntfs_attr_handle_t *out) {
    if (vol == NULL || out == NULL || (name_len > 0u && name_utf16le == NULL)) {
        return NTFS_ERR_INVAL;
    }

    memset(out, 0, sizeof(*out));
    ntfs_runlist_init(&out->runlist);
    out->vol = vol;
    out->base_mft_no = base_mft_no;
    out->type = type;
    out->name_len = name_len;
    if (name_len > 0u) {
        memcpy(out->name_utf16le, name_utf16le, (size_t)name_len * 2u);
    }

    uint32_t frs_size = vol->boot.mft_record_size;
    uint8_t *base_frs = (uint8_t *)malloc(frs_size);
    if (base_frs == NULL) {
        return NTFS_ERR_NOMEM;
    }

    ntfs_err_t err = ntfs_mft_read_record(vol, base_mft_no, base_frs);
    if (err != NTFS_OK) {
        free(base_frs);
        return err;
    }

    /* Check for $ATTRIBUTE_LIST (skip if caller is opening $ATTRIBUTE_LIST itself) */
    ntfs_attr_hdr_t al_hdr;
    size_t al_off = 0;
    bool has_al = (type != NTFS_AT_ATTRIBUTE_LIST) &&
                  (frs_find_attr_ex(base_frs, frs_size, &vol->upcase,
                                    NTFS_AT_ATTRIBUTE_LIST, NULL, 0u,
                                    &al_hdr, &al_off) == NTFS_OK);

    if (!has_al) {
        ntfs_attr_hdr_t ahdr;
        size_t aoff = 0;
        err = frs_find_attr_ex(base_frs, frs_size, &vol->upcase,
                               type, name_utf16le, name_len, &ahdr, &aoff);
        if (err != NTFS_OK) {
            free(base_frs);
            return err;
        }

        out->non_resident     = (ahdr.non_resident != 0u);
        out->flags            = ahdr.flags;
        out->compression_unit = ahdr.compression_unit;
        out->allocated_size   = ahdr.allocated_size;
        out->data_size        = ahdr.data_size;
        out->initialized_size = ahdr.initialized_size;
        out->compressed_size  = ahdr.compressed_size;

        if (out->non_resident) {
            const uint8_t *mp = base_frs + aoff + ahdr.mapping_pairs_offset;
            size_t mp_len = ahdr.length - ahdr.mapping_pairs_offset;
            err = ntfs_runlist_decode(mp, mp_len, ahdr.lowest_vcn,
                                      vol->boot.total_clusters, &out->runlist);
            if (err != NTFS_OK) {
                ntfs_runlist_free(&out->runlist);
                free(base_frs);
                return err;
            }
        }
        free(base_frs);
        return NTFS_OK;
    }

    /* Multi-record attribute resolution via $ATTRIBUTE_LIST */
    uint8_t *al_buf = NULL;
    size_t al_len = 0;
    err = read_attr_list_bytes(vol, base_frs, &al_hdr, al_off, &al_buf, &al_len);
    if (err != NTFS_OK) {
        free(base_frs);
        return err;
    }

    uint8_t *ext_frs = (uint8_t *)malloc(frs_size);
    if (ext_frs == NULL) {
        free(al_buf);
        free(base_frs);
        return NTFS_ERR_NOMEM;
    }

    bool found_any = false;
    size_t pos = 0;
    size_t ext_count = 0;

    while (pos + 0x1Au <= al_len) {
        uint32_t etype     = ntfs_le32(al_buf + pos + 0x00);
        uint16_t elen      = ntfs_le16(al_buf + pos + 0x04);
        uint8_t  ename_len = al_buf[pos + 0x06];
        uint8_t  ename_off = al_buf[pos + 0x07];
        ntfs_vcn_t elow    = ntfs_sle64(al_buf + pos + 0x08);
        ntfs_mft_ref_t eref = ntfs_le64(al_buf + pos + 0x10);
        uint16_t einstance = ntfs_le16(al_buf + pos + 0x18);

        if (elen < 0x1Au || (elen & 7u) != 0u || !ntfs_range_ok(pos, (size_t)elen, al_len)) {
            err = NTFS_ERR_CORRUPT;
            break;
        }
        if (ename_len > 0u &&
            !ntfs_range_ok((size_t)ename_off, (size_t)ename_len * 2u, (size_t)elen)) {
            err = NTFS_ERR_CORRUPT;
            break;
        }

        const uint8_t *ename = (ename_len > 0u) ? (al_buf + pos + ename_off) : NULL;
        if (etype == type && attr_name_matches(&vol->upcase, ename, ename_len,
                                               name_utf16le, name_len)) {
            if (++ext_count > 1024u) {
                err = NTFS_ERR_CYCLE;
                break;
            }

            ntfs_mft_no_t target_no = NTFS_MFT_NO(eref);
            uint16_t target_seq = NTFS_MFT_SEQ(eref);
            const uint8_t *rec_ptr = base_frs;

            if (target_no != base_mft_no) {
                err = ntfs_mft_read_record(vol, target_no, ext_frs);
                if (err != NTFS_OK) {
                    break;
                }
                ntfs_mft_hdr_t ehdr;
                err = ntfs_mft_parse_hdr(ext_frs, frs_size, &ehdr);
                if (err != NTFS_OK) {
                    break;
                }
                if (target_seq != 0u && ehdr.sequence_number != target_seq) {
                    err = NTFS_ERR_STALE;
                    break;
                }
                rec_ptr = ext_frs;
            }

            /* Find matching attribute by type + name + instance/lowest_vcn */
            ntfs_attr_iter_t it;
            err = ntfs_attr_iter_init(rec_ptr, frs_size, &it);
            if (err != NTFS_OK) {
                break;
            }
            ntfs_attr_hdr_t ahdr;
            size_t aoff = 0;
            bool matched = false;
            while (ntfs_attr_iter_next(&it, &ahdr, &aoff) == NTFS_OK) {
                if (ahdr.type != type) {
                    continue;
                }
                const uint8_t *aname = (ahdr.name_length > 0u)
                                           ? (rec_ptr + aoff + ahdr.name_offset)
                                           : NULL;
                if (!attr_name_matches(&vol->upcase, aname, ahdr.name_length,
                                       name_utf16le, name_len)) {
                    continue;
                }
                if (ahdr.instance == einstance ||
                    (ahdr.non_resident != 0u && ahdr.lowest_vcn == elow)) {
                    matched = true;
                    break;
                }
            }
            if (!matched) {
                err = NTFS_ERR_CORRUPT;
                break;
            }

            if (!found_any || (ahdr.non_resident != 0u && ahdr.lowest_vcn == 0)) {
                out->non_resident     = (ahdr.non_resident != 0u);
                out->flags            = ahdr.flags;
                out->compression_unit = ahdr.compression_unit;
                out->allocated_size   = ahdr.allocated_size;
                out->data_size        = ahdr.data_size;
                out->initialized_size = ahdr.initialized_size;
                out->compressed_size  = ahdr.compressed_size;
            }
            found_any = true;

            if (ahdr.non_resident != 0u) {
                ntfs_runlist_t extent_rl;
                ntfs_runlist_init(&extent_rl);
                const uint8_t *mp = rec_ptr + aoff + ahdr.mapping_pairs_offset;
                size_t mp_len = ahdr.length - ahdr.mapping_pairs_offset;
                err = ntfs_runlist_decode(mp, mp_len, ahdr.lowest_vcn,
                                          vol->boot.total_clusters, &extent_rl);
                if (err == NTFS_OK) {
                    err = ntfs_runlist_merge(&out->runlist, &extent_rl);
                }
                ntfs_runlist_free(&extent_rl);
                if (err != NTFS_OK) {
                    break;
                }
            } else {
                break; /* Resident attribute has only one instance */
            }
        }

        pos += elen;
    }

    free(ext_frs);
    free(al_buf);
    free(base_frs);

    if (err != NTFS_OK) {
        ntfs_runlist_free(&out->runlist);
        return err;
    }
    if (!found_any) {
        ntfs_runlist_free(&out->runlist);
        return NTFS_ERR_NOENT;
    }
    return NTFS_OK;
}

void ntfs_attr_close(ntfs_attr_handle_t *attr) {
    if (attr == NULL) {
        return;
    }
    ntfs_runlist_free(&attr->runlist);
    memset(attr, 0, sizeof(*attr));
}

/* ==========================================================================
 * Attribute Read (with VDL Zeroing & Sparse Hole Support)
 * ========================================================================== */

static ntfs_err_t locate_resident_attr_record(ntfs_attr_handle_t *attr,
                                              uint8_t *frs_buf,
                                              ntfs_mft_no_t *out_rec_no,
                                              ntfs_attr_hdr_t *out_hdr,
                                              size_t *out_off) {
    ntfs_volume_t *vol = attr->vol;
    uint32_t frs_size = vol->boot.mft_record_size;

    ntfs_err_t err = ntfs_mft_read_record(vol, attr->base_mft_no, frs_buf);
    if (err != NTFS_OK) {
        return err;
    }
    if (frs_find_attr_ex(frs_buf, frs_size, &vol->upcase, attr->type,
                         attr->name_utf16le, attr->name_len, out_hdr, out_off) == NTFS_OK) {
        *out_rec_no = attr->base_mft_no;
        return NTFS_OK;
    }

    /* Check $ATTRIBUTE_LIST for moved resident attribute */
    ntfs_attr_hdr_t al_hdr;
    size_t al_off = 0;
    err = frs_find_attr_ex(frs_buf, frs_size, &vol->upcase,
                           NTFS_AT_ATTRIBUTE_LIST, NULL, 0u, &al_hdr, &al_off);
    if (err != NTFS_OK) {
        return NTFS_ERR_NOENT;
    }

    uint8_t *al_buf = NULL;
    size_t al_len = 0;
    err = read_attr_list_bytes(vol, frs_buf, &al_hdr, al_off, &al_buf, &al_len);
    if (err != NTFS_OK) {
        return err;
    }

    size_t pos = 0;
    while (pos + 0x1Au <= al_len) {
        uint32_t etype = ntfs_le32(al_buf + pos + 0x00);
        uint16_t elen  = ntfs_le16(al_buf + pos + 0x04);
        uint8_t  ename_len = al_buf[pos + 0x06];
        uint8_t  ename_off = al_buf[pos + 0x07];
        ntfs_mft_ref_t eref = ntfs_le64(al_buf + pos + 0x10);
        if (elen < 0x1Au || (elen & 7u) != 0u || !ntfs_range_ok(pos, (size_t)elen, al_len)) {
            free(al_buf);
            return NTFS_ERR_CORRUPT;
        }
        if (ename_len > 0u &&
            !ntfs_range_ok((size_t)ename_off, (size_t)ename_len * 2u, (size_t)elen)) {
            free(al_buf);
            return NTFS_ERR_CORRUPT;
        }
        const uint8_t *ename = (ename_len > 0u) ? (al_buf + pos + ename_off) : NULL;
        if (etype == attr->type &&
            attr_name_matches(&vol->upcase, ename, ename_len,
                              attr->name_utf16le, attr->name_len)) {
            ntfs_mft_no_t rec_no = NTFS_MFT_NO(eref);
            free(al_buf);
            err = ntfs_mft_read_record(vol, rec_no, frs_buf);
            if (err != NTFS_OK) {
                return err;
            }
            err = frs_find_attr_ex(frs_buf, frs_size, &vol->upcase, attr->type,
                                   attr->name_utf16le, attr->name_len, out_hdr, out_off);
            if (err == NTFS_OK) {
                *out_rec_no = rec_no;
            }
            return err;
        }
        pos += elen;
    }

    free(al_buf);
    return NTFS_ERR_NOENT;
}

ntfs_err_t ntfs_attr_pread(ntfs_attr_handle_t *attr, void *buf, size_t len,
                           uint64_t offset, size_t *out_read) {
    if (attr == NULL || attr->vol == NULL || (len > 0u && buf == NULL)) {
        return NTFS_ERR_INVAL;
    }
    if (out_read != NULL) {
        *out_read = 0;
    }
    if (len == 0u || offset >= attr->data_size) {
        return NTFS_OK;
    }

    if (attr->non_resident &&
        (attr->flags & NTFS_ATTR_FLAG_COMPRESSED) != 0u &&
        attr->compression_unit > 0u) {
        return ntfs_lznt1_pread(attr, buf, len, offset, out_read);
    }

    uint64_t avail = attr->data_size - offset;
    size_t to_read = (avail < (uint64_t)len) ? (size_t)avail : len;

    if (!attr->non_resident) {
        uint32_t frs_size = attr->vol->boot.mft_record_size;
        uint8_t *frs = (uint8_t *)malloc(frs_size);
        if (frs == NULL) {
            return NTFS_ERR_NOMEM;
        }
        ntfs_mft_no_t rec_no = 0;
        ntfs_attr_hdr_t ahdr;
        size_t aoff = 0;
        ntfs_err_t err = locate_resident_attr_record(attr, frs, &rec_no, &ahdr, &aoff);
        if (err == NTFS_OK) {
            if (offset + (uint64_t)to_read > ahdr.value_length) {
                to_read = (offset < ahdr.value_length) ? (size_t)(ahdr.value_length - offset) : 0u;
            }
            if (to_read > 0u) {
                memcpy(buf, frs + aoff + ahdr.value_offset + (size_t)offset, to_read);
            }
        }
        free(frs);
        if (err != NTFS_OK) {
            return err;
        }
        if (out_read != NULL) {
            *out_read = to_read;
        }
        return NTFS_OK;
    }

    ntfs_err_t err = read_from_runlist(attr->vol, &attr->runlist,
                                       attr->initialized_size,
                                       offset, (uint8_t *)buf, to_read);
    if (err != NTFS_OK) {
        return err;
    }
    if (out_read != NULL) {
        *out_read = to_read;
    }
    return NTFS_OK;
}

/* ==========================================================================
 * Non-Resident Header Persistence (Single & Multi-Extent $ATTRIBUTE_LIST)
 * ========================================================================== */

static ntfs_err_t runlist_clone(const ntfs_runlist_t *src, ntfs_runlist_t *dst) {
    ntfs_runlist_init(dst);
    if (src->count == 0u) {
        return NTFS_OK;
    }
    ntfs_err_t err = ntfs_runlist_reserve(dst, src->count);
    if (err != NTFS_OK) {
        return err;
    }
    memcpy(dst->runs, src->runs, src->count * sizeof(ntfs_run_t));
    dst->count = src->count;
    dst->last_hint = 0;
    return NTFS_OK;
}

static ntfs_err_t append_al_entry_dyn(uint8_t **buf, size_t *len, size_t *cap,
                                      uint32_t type, const uint8_t *name, uint8_t name_len,
                                      ntfs_vcn_t low_vcn, ntfs_mft_ref_t mft_ref,
                                      uint16_t instance) {
    size_t name_bytes = (size_t)name_len * 2u;
    size_t elen = NTFS_ALIGN8(0x1Au + name_bytes);
    size_t need = 0;
    if (!ntfs_add_size(*len, elen, &need)) {
        return NTFS_ERR_OVERFLOW;
    }
    if (need > *cap) {
        size_t new_cap = (*cap == 0u) ? 512u : *cap;
        while (new_cap < need) {
            if (new_cap > SIZE_MAX / 2u) {
                new_cap = need;
                break;
            }
            new_cap *= 2u;
        }
        uint8_t *nb = (uint8_t *)realloc(*buf, new_cap);
        if (nb == NULL) {
            return NTFS_ERR_NOMEM;
        }
        *buf = nb;
        *cap = new_cap;
    }

    uint8_t *dst = *buf + *len;
    memset(dst, 0, elen);
    ntfs_put_le32(dst + 0x00, type);
    ntfs_put_le16(dst + 0x04, (uint16_t)elen);
    dst[0x06] = name_len;
    dst[0x07] = 0x1Au;
    ntfs_put_sle64(dst + 0x08, low_vcn);
    ntfs_put_le64(dst + 0x10, mft_ref);
    ntfs_put_le16(dst + 0x18, instance);
    if (name_bytes > 0u && name != NULL) {
        memcpy(dst + 0x1A, name, name_bytes);
    }
    *len = need;
    return NTFS_OK;
}

static ntfs_err_t write_nonresident_extent_in_frs(const ntfs_attr_handle_t *attr,
                                                  uint8_t *frs, size_t frs_size,
                                                  size_t old_off, uint16_t instance,
                                                  size_t start_idx, size_t run_count,
                                                  ntfs_vcn_t low_vcn, ntfs_vcn_t high_vcn,
                                                  uint64_t *out_comp_size) {
    bool is_first = (low_vcn == 0);
    bool has_comp = is_first &&
                    ((attr->compression_unit > 0u) ||
                     ((attr->flags & (NTFS_ATTR_FLAG_COMPRESSED | NTFS_ATTR_FLAG_SPARSE)) != 0u));
    size_t hdr_base = has_comp ? 0x48u : 0x40u;
    size_t name_bytes = (size_t)attr->name_len * 2u;
    size_t mp_off = hdr_base + name_bytes;

    size_t mp_len = 0;
    ntfs_err_t err = ntfs_runlist_encode(&attr->runlist, start_idx, run_count,
                                         NULL, 0u, &mp_len);
    if (err != NTFS_OK) {
        return err;
    }
    size_t new_attr_len = NTFS_ALIGN8(mp_off + mp_len);

    ntfs_mft_hdr_t mhdr;
    err = ntfs_mft_parse_hdr(frs, frs_size, &mhdr);
    if (err != NTFS_OK) {
        return err;
    }

    size_t insert_off = old_off;
    size_t old_len = 0u;
    if (old_off != SIZE_MAX) {
        ntfs_attr_hdr_t old_hdr;
        err = ntfs_attr_parse_hdr(frs + old_off, (size_t)mhdr.bytes_in_use - old_off, &old_hdr);
        if (err != NTFS_OK) {
            return err;
        }
        old_len = old_hdr.length;
    } else {
        /* Find sorted insertion offset */
        insert_off = mhdr.attrs_offset;
        ntfs_attr_iter_t it;
        err = ntfs_attr_iter_init(frs, frs_size, &it);
        if (err != NTFS_OK) {
            return err;
        }
        ntfs_attr_hdr_t ahdr;
        size_t off = 0;
        while (ntfs_attr_iter_next(&it, &ahdr, &off) == NTFS_OK) {
            const uint8_t *aname = (ahdr.name_length > 0u) ? (frs + off + ahdr.name_offset) : NULL;
            ntfs_vcn_t avcn = ahdr.non_resident ? ahdr.lowest_vcn : 0;
            if (compare_attr_order(&attr->vol->upcase, attr->type, attr->name_utf16le,
                                   attr->name_len, low_vcn,
                                   ahdr.type, aname, ahdr.name_length, avcn) < 0) {
                insert_off = off;
                break;
            }
            insert_off = off + ahdr.length;
        }
    }

    size_t new_used = (size_t)mhdr.bytes_in_use - old_len + new_attr_len;
    if (new_used > (size_t)mhdr.bytes_allocated) {
        return NTFS_ERR_NOSPC;
    }

    size_t tail_src = insert_off + old_len;
    size_t tail_len = (size_t)mhdr.bytes_in_use - tail_src;
    memmove(frs + insert_off + new_attr_len, frs + tail_src, tail_len);
    if (new_used < (size_t)mhdr.bytes_in_use) {
        memset(frs + new_used, 0, (size_t)mhdr.bytes_in_use - new_used);
    }

    uint8_t *dst = frs + insert_off;
    memset(dst, 0, new_attr_len);

    ntfs_put_le32(dst + 0x00, attr->type);
    ntfs_put_le32(dst + 0x04, (uint32_t)new_attr_len);
    dst[0x08] = 1u; /* non-resident */
    dst[0x09] = attr->name_len;
    ntfs_put_le16(dst + 0x0A, (uint16_t)hdr_base);
    ntfs_put_le16(dst + 0x0C, attr->flags);
    ntfs_put_le16(dst + 0x0E, instance);
    ntfs_put_sle64(dst + 0x10, low_vcn);
    ntfs_put_sle64(dst + 0x18, high_vcn);
    ntfs_put_le16(dst + 0x20, (uint16_t)mp_off);
    dst[0x22] = attr->compression_unit;
    if (is_first) {
        ntfs_put_le64(dst + 0x28, attr->allocated_size);
        ntfs_put_le64(dst + 0x30, attr->data_size);
        ntfs_put_le64(dst + 0x38, attr->initialized_size);
        if (has_comp) {
            uint64_t phys = ntfs_runlist_physical_clusters(&attr->runlist);
            uint64_t csz = phys * (uint64_t)attr->vol->boot.bytes_per_cluster;
            ntfs_put_le64(dst + 0x40, csz);
            if (out_comp_size != NULL) {
                *out_comp_size = csz;
            }
        }
    }

    if (name_bytes > 0u) {
        memcpy(dst + hdr_base, attr->name_utf16le, name_bytes);
    }

    size_t enc_len = 0;
    err = ntfs_runlist_encode(&attr->runlist, start_idx, run_count,
                              dst + mp_off, new_attr_len - mp_off, &enc_len);
    if (err != NTFS_OK) {
        return err;
    }

    mhdr.bytes_in_use = (uint32_t)new_used;
    if (old_off == SIZE_MAX && mhdr.next_attr_instance <= instance) {
        mhdr.next_attr_instance = (uint16_t)(instance + 1u);
    }
    return ntfs_mft_write_hdr(frs, frs_size, &mhdr);
}

static size_t pack_max_runs_for_budget(const ntfs_runlist_t *rl, size_t start_idx,
                                       size_t mp_off, size_t max_attr_bytes) {
    if (start_idx >= rl->count || mp_off + 1u > max_attr_bytes) {
        return 0u;
    }
    size_t max_rem = rl->count - start_idx;
    size_t lo = 1u;
    size_t hi = max_rem;
    size_t best = 0u;

    while (lo <= hi) {
        size_t mid = lo + (hi - lo) / 2u;
        size_t mp_len = 0;
        if (ntfs_runlist_encode(rl, start_idx, mid, NULL, 0u, &mp_len) == NTFS_OK &&
            NTFS_ALIGN8(mp_off + mp_len) <= max_attr_bytes) {
            best = mid;
            lo = mid + 1u;
        } else {
            if (mid == 0u) {
                break;
            }
            hi = mid - 1u;
        }
    }
    return best;
}

typedef struct attr_ext_rec {
    ntfs_mft_no_t mft_no;
    uint16_t      mft_seq;
    uint16_t      instance;
    ntfs_vcn_t    low_vcn;
    size_t        start_idx;
    size_t        run_count;
    ntfs_vcn_t    high_vcn;
    bool          is_new_frs;
} attr_ext_rec_t;

static ntfs_err_t write_attr_list_to_base_frs(ntfs_volume_t *vol,
                                              uint8_t *base_frs, size_t frs_size,
                                              const uint8_t *al_buf, size_t al_len,
                                              ntfs_runlist_t *out_old_al_rl,
                                              ntfs_runlist_t *out_new_al_rl) {
    ntfs_runlist_init(out_old_al_rl);
    ntfs_runlist_init(out_new_al_rl);

    /* Remove existing $ATTRIBUTE_LIST (saving old non-resident clusters for deferred free) */
    ntfs_attr_hdr_t old_al;
    size_t old_al_off = 0;
    if (frs_find_attr_ex(base_frs, frs_size, &vol->upcase,
                         NTFS_AT_ATTRIBUTE_LIST, NULL, 0u,
                         &old_al, &old_al_off) == NTFS_OK) {
        if (old_al.non_resident != 0u) {
            const uint8_t *mp = base_frs + old_al_off + old_al.mapping_pairs_offset;
            size_t mp_len = old_al.length - old_al.mapping_pairs_offset;
            (void)ntfs_runlist_decode(mp, mp_len, old_al.lowest_vcn,
                                      vol->boot.total_clusters, out_old_al_rl);
        }
        ntfs_err_t derr = ntfs_frs_delete_attr_at(base_frs, frs_size, old_al_off);
        if (derr != NTFS_OK) {
            ntfs_runlist_free(out_old_al_rl);
            return derr;
        }
    }

    /* Try resident $ATTRIBUTE_LIST first */
    ntfs_err_t err = ntfs_frs_insert_resident_attr(base_frs, frs_size,
                                                   NTFS_AT_ATTRIBUTE_LIST,
                                                   NULL, 0u, 0u, al_buf, al_len);
    if (err == NTFS_OK) {
        return NTFS_OK;
    }
    if (err != NTFS_ERR_NOSPC || vol->alloc == NULL) {
        ntfs_runlist_free(out_old_al_rl);
        return err;
    }

    /* Promote $ATTRIBUTE_LIST to non-resident */
    uint32_t bpc = vol->boot.bytes_per_cluster;
    uint64_t clusters = 0;
    if (!bytes_to_clusters_checked((uint64_t)al_len, bpc, &clusters)) {
        ntfs_runlist_free(out_old_al_rl);
        return NTFS_ERR_OVERFLOW;
    }
    if (clusters == 0u) {
        clusters = 1u;
    }

    err = ntfs_alloc_clusters(vol->alloc, clusters, 0, 0, NTFS_ALLOC_DATA, out_new_al_rl);
    if (err != NTFS_OK) {
        ntfs_runlist_free(out_old_al_rl);
        return err;
    }

    uint8_t *cl_buf = (uint8_t *)malloc(bpc);
    if (cl_buf == NULL) {
        (void)ntfs_free_clusters(vol->alloc, out_new_al_rl);
        ntfs_runlist_free(out_new_al_rl);
        ntfs_runlist_free(out_old_al_rl);
        return NTFS_ERR_NOMEM;
    }

    size_t copied = 0;
    for (uint64_t v = 0; v < clusters; ++v) {
        memset(cl_buf, 0, bpc);
        if (copied < al_len) {
            size_t chunk = (al_len - copied < bpc) ? (al_len - copied) : bpc;
            memcpy(cl_buf, al_buf + copied, chunk);
            copied += chunk;
        }
        ntfs_lcn_t lcn = NTFS_LCN_HOLE;
        uint64_t contig = 0;
        err = ntfs_runlist_vcn_to_lcn(out_new_al_rl, (ntfs_vcn_t)v, &lcn, &contig);
        if (err != NTFS_OK || lcn == NTFS_LCN_HOLE) {
            err = (err == NTFS_OK) ? NTFS_ERR_IO : err;
            break;
        }
        err = ntfs_io_pwrite(vol->io, cl_buf, bpc, (uint64_t)lcn * (uint64_t)bpc);
        if (err != NTFS_OK) {
            break;
        }
    }
    free(cl_buf);

    if (err != NTFS_OK) {
        (void)ntfs_free_clusters(vol->alloc, out_new_al_rl);
        ntfs_runlist_free(out_new_al_rl);
        ntfs_runlist_free(out_old_al_rl);
        return err;
    }

    ntfs_mft_hdr_t mhdr;
    err = ntfs_mft_parse_hdr(base_frs, frs_size, &mhdr);
    uint16_t al_inst = 0u;
    if (err == NTFS_OK && !alloc_attr_instance(base_frs, frs_size, &mhdr.next_attr_instance, &al_inst)) {
        err = NTFS_ERR_NOSPC;
    }
    if (err == NTFS_OK) {
        (void)ntfs_mft_write_hdr(base_frs, frs_size, &mhdr);
        ntfs_attr_handle_t al_h;
        memset(&al_h, 0, sizeof(al_h));
        al_h.vol = vol;
        al_h.type = NTFS_AT_ATTRIBUTE_LIST;
        al_h.non_resident = true;
        al_h.allocated_size = clusters * (uint64_t)bpc;
        al_h.data_size = al_len;
        al_h.initialized_size = al_len;
        al_h.runlist = *out_new_al_rl;
        err = write_nonresident_extent_in_frs(&al_h, base_frs, frs_size, SIZE_MAX, al_inst,
                                              0u, out_new_al_rl->count,
                                              0, (ntfs_vcn_t)(clusters - 1u), NULL);
    }

    if (err != NTFS_OK) {
        (void)ntfs_free_clusters(vol->alloc, out_new_al_rl);
        ntfs_runlist_free(out_new_al_rl);
        ntfs_runlist_free(out_old_al_rl);
        return err;
    }
    return NTFS_OK;
}

static bool frs_has_no_attrs(const uint8_t *frs, size_t frs_size) {
    ntfs_attr_iter_t it;
    if (ntfs_attr_iter_init(frs, frs_size, &it) != NTFS_OK) {
        return false;
    }
    ntfs_attr_hdr_t ahdr;
    return ntfs_attr_iter_next(&it, &ahdr, NULL) == NTFS_ERR_NOENT;
}

static ntfs_err_t find_attr_in_frs_by_instance_or_vcn(const uint8_t *frs, size_t frs_size,
                                                      const ntfs_upcase_t *upcase,
                                                      uint32_t type,
                                                      const uint8_t *name, uint8_t name_len,
                                                      uint16_t instance, ntfs_vcn_t low_vcn,
                                                      ntfs_attr_hdr_t *out_hdr,
                                                      size_t *out_off) {
    ntfs_attr_iter_t it;
    ntfs_err_t err = ntfs_attr_iter_init(frs, frs_size, &it);
    if (err != NTFS_OK) {
        return err;
    }
    ntfs_attr_hdr_t ahdr;
    size_t off = 0;
    while (ntfs_attr_iter_next(&it, &ahdr, &off) == NTFS_OK) {
        if (ahdr.type != type) {
            continue;
        }
        const uint8_t *aname = (ahdr.name_length > 0u) ? (frs + off + ahdr.name_offset) : NULL;
        if (!attr_name_matches(upcase, aname, ahdr.name_length, name, name_len)) {
            continue;
        }
        if (ahdr.instance == instance || (ahdr.non_resident != 0u && ahdr.lowest_vcn == low_vcn)) {
            if (out_hdr != NULL) {
                *out_hdr = ahdr;
            }
            if (out_off != NULL) {
                *out_off = off;
            }
            return NTFS_OK;
        }
    }
    return NTFS_ERR_NOENT;
}

ntfs_err_t ntfs_attr_persist_nonresident(ntfs_attr_handle_t *attr) {
    if (attr == NULL || attr->vol == NULL) {
        return NTFS_ERR_INVAL;
    }
    ntfs_volume_t *vol = attr->vol;
    if (vol->opts.read_only || (vol->io != NULL && vol->io->read_only)) {
        return NTFS_ERR_ROFS;
    }

    uint32_t frs_size = vol->boot.mft_record_size;
    uint8_t *base_frs = (uint8_t *)malloc(frs_size);
    if (base_frs == NULL) {
        return NTFS_ERR_NOMEM;
    }

    ntfs_err_t err = ntfs_mft_read_record(vol, attr->base_mft_no, base_frs);
    if (err != NTFS_OK) {
        free(base_frs);
        return err;
    }

    uint64_t total_cl = ntfs_runlist_total_clusters(&attr->runlist);
    ntfs_vcn_t full_high_vcn = (total_cl == 0u) ? -1 : (ntfs_vcn_t)(total_cl - 1u);

    /* Fast path: no $ATTRIBUTE_LIST and entire runlist fits in base_frs */
    ntfs_attr_hdr_t al_hdr;
    size_t al_off = 0;
    bool has_al = (attr->type != NTFS_AT_ATTRIBUTE_LIST) &&
                  (frs_find_attr_ex(base_frs, frs_size, &vol->upcase,
                                    NTFS_AT_ATTRIBUTE_LIST, NULL, 0u,
                                    &al_hdr, &al_off) == NTFS_OK);

    if (!has_al) {
        ntfs_attr_hdr_t ahdr;
        size_t aoff = 0;
        err = frs_find_attr_ex(base_frs, frs_size, &vol->upcase,
                               attr->type, attr->name_utf16le, attr->name_len,
                               &ahdr, &aoff);
        if (err != NTFS_OK) {
            free(base_frs);
            return err;
        }
        uint64_t csz = attr->compressed_size;
        err = write_nonresident_extent_in_frs(attr, base_frs, frs_size, aoff, ahdr.instance,
                                              0u, attr->runlist.count, 0, full_high_vcn, &csz);
        if (err == NTFS_OK) {
            err = ntfs_mft_write_record(vol, attr->base_mft_no, base_frs);
            if (err == NTFS_OK) {
                attr->compressed_size = csz;
            }
            free(base_frs);
            return err;
        }
        if (err != NTFS_ERR_NOSPC || attr->type == NTFS_AT_ATTRIBUTE_LIST) {
            free(base_frs);
            return err;
        }
        /* Try spilling another attribute first, then re-read base_frs */
        if (ntfs_mft_spill_to_extension(vol, attr->base_mft_no, base_frs) == NTFS_OK) {
            has_al = (frs_find_attr_ex(base_frs, frs_size, &vol->upcase,
                                       NTFS_AT_ATTRIBUTE_LIST, NULL, 0u,
                                       &al_hdr, &al_off) == NTFS_OK);
        }
    }

    /* Multi-extent / $ATTRIBUTE_LIST path */
    ntfs_mft_hdr_t bhdr;
    err = ntfs_mft_parse_hdr(base_frs, frs_size, &bhdr);
    if (err != NTFS_OK) {
        free(base_frs);
        return err;
    }
    ntfs_mft_ref_t base_ref = NTFS_MAKE_MFT_REF(attr->base_mft_no, bhdr.sequence_number);

    /* Read existing $ATTRIBUTE_LIST (if present) and collect existing extents of this attr */
    uint8_t *old_al_buf = NULL;
    size_t old_al_len = 0;
    if (has_al) {
        err = read_attr_list_bytes(vol, base_frs, &al_hdr, al_off, &old_al_buf, &old_al_len);
        if (err != NTFS_OK) {
            free(base_frs);
            return err;
        }
    }

    attr_ext_rec_t *old_exts = NULL;
    size_t old_ext_cnt = 0;
    size_t old_ext_cap = 0;

    if (has_al) {
        size_t pos = 0;
        while (pos + 0x1Au <= old_al_len) {
            uint32_t etype = ntfs_le32(old_al_buf + pos + 0x00);
            uint16_t elen  = ntfs_le16(old_al_buf + pos + 0x04);
            uint8_t  enlen = old_al_buf[pos + 0x06];
            uint8_t  enoff = old_al_buf[pos + 0x07];
            ntfs_vcn_t elow = ntfs_sle64(old_al_buf + pos + 0x08);
            ntfs_mft_ref_t eref = ntfs_le64(old_al_buf + pos + 0x10);
            uint16_t einst = ntfs_le16(old_al_buf + pos + 0x18);
            if (elen < 0x1Au || (elen & 7u) != 0u || !ntfs_range_ok(pos, (size_t)elen, old_al_len)) {
                err = NTFS_ERR_CORRUPT;
                break;
            }
            if (enlen > 0u && !ntfs_range_ok((size_t)enoff, (size_t)enlen * 2u, (size_t)elen)) {
                err = NTFS_ERR_CORRUPT;
                break;
            }
            const uint8_t *ename = (enlen > 0u) ? (old_al_buf + pos + enoff) : NULL;
            if (etype == attr->type &&
                attr_name_matches(&vol->upcase, ename, enlen, attr->name_utf16le, attr->name_len)) {
                if (old_ext_cnt == old_ext_cap) {
                    size_t ncap = (old_ext_cap == 0u) ? 8u : old_ext_cap * 2u;
                    attr_ext_rec_t *ne = (attr_ext_rec_t *)realloc(old_exts, ncap * sizeof(*ne));
                    if (ne == NULL) {
                        err = NTFS_ERR_NOMEM;
                        break;
                    }
                    old_exts = ne;
                    old_ext_cap = ncap;
                }
                memset(&old_exts[old_ext_cnt], 0, sizeof(old_exts[old_ext_cnt]));
                old_exts[old_ext_cnt].mft_no   = NTFS_MFT_NO(eref);
                old_exts[old_ext_cnt].mft_seq  = NTFS_MFT_SEQ(eref);
                old_exts[old_ext_cnt].instance = einst;
                old_exts[old_ext_cnt].low_vcn  = elow;
                old_ext_cnt++;
            }
            pos += elen;
        }
    } else {
        ntfs_attr_hdr_t ahdr;
        size_t aoff = 0;
        err = frs_find_attr_ex(base_frs, frs_size, &vol->upcase,
                               attr->type, attr->name_utf16le, attr->name_len,
                               &ahdr, &aoff);
        if (err == NTFS_OK) {
            old_exts = (attr_ext_rec_t *)calloc(1, sizeof(*old_exts));
            if (old_exts == NULL) {
                err = NTFS_ERR_NOMEM;
            } else {
                old_exts[0].mft_no   = attr->base_mft_no;
                old_exts[0].mft_seq  = bhdr.sequence_number;
                old_exts[0].instance = ahdr.instance;
                old_exts[0].low_vcn  = 0;
                old_ext_cnt = 1u;
            }
        }
    }

    if (err != NTFS_OK || old_ext_cnt == 0u) {
        free(old_exts);
        free(old_al_buf);
        free(base_frs);
        return (err != NTFS_OK) ? err : NTFS_ERR_NOENT;
    }

    /* Compute extent 0's FRS capacity and continuation extent capacity */
    bool has_comp = (attr->compression_unit > 0u) ||
                    ((attr->flags & (NTFS_ATTR_FLAG_COMPRESSED | NTFS_ATTR_FLAG_SPARSE)) != 0u);
    size_t hdr0_base = has_comp ? 0x48u : 0x40u;
    size_t name_bytes = (size_t)attr->name_len * 2u;
    size_t mp0_off = hdr0_base + name_bytes;
    size_t mpN_off = 0x40u + name_bytes;

    size_t ext_usa_cnt = 1u + (frs_size / NTFS_USA_STRIDE);
    size_t ext_attrs_off = NTFS_ALIGN8((size_t)NTFS_MFT_HDR_V31_SIZE + ext_usa_cnt * 2u);
    size_t max_ext_attr_bytes = (frs_size > ext_attrs_off + 8u) ? (frs_size - ext_attrs_off - 8u) : 0u;

    /* Determine available budget in extent 0's home FRS */
    uint8_t *ext0_frs = (uint8_t *)malloc(frs_size);
    uint8_t *orig_ext0_frs = (uint8_t *)malloc(frs_size);
    if (ext0_frs == NULL || orig_ext0_frs == NULL) {
        free(ext0_frs);
        free(orig_ext0_frs);
        free(old_exts);
        free(old_al_buf);
        free(base_frs);
        return NTFS_ERR_NOMEM;
    }

    ntfs_mft_no_t ext0_mft = old_exts[0].mft_no;
    if (ext0_mft == attr->base_mft_no) {
        memcpy(ext0_frs, base_frs, frs_size);
    } else {
        err = ntfs_mft_read_record(vol, ext0_mft, ext0_frs);
        if (err != NTFS_OK) {
            free(ext0_frs);
            free(orig_ext0_frs);
            free(old_exts);
            free(old_al_buf);
            free(base_frs);
            return err;
        }
    }
    memcpy(orig_ext0_frs, ext0_frs, frs_size);

    /* Remove any old continuation extents (k >= 1) that co-reside in ext0_mft before planning */
    for (size_t k = 1u; k < old_ext_cnt; ++k) {
        if (old_exts[k].mft_no == ext0_mft) {
            ntfs_attr_hdr_t dup_h;
            size_t dup_o = 0;
            if (find_attr_in_frs_by_instance_or_vcn(ext0_frs, frs_size, &vol->upcase,
                                                    attr->type, attr->name_utf16le, attr->name_len,
                                                    old_exts[k].instance, old_exts[k].low_vcn,
                                                    &dup_h, &dup_o) == NTFS_OK) {
                (void)ntfs_frs_delete_attr_at(ext0_frs, frs_size, dup_o);
            }
        }
    }

    ntfs_mft_hdr_t e0_mhdr;
    ntfs_attr_hdr_t e0_ahdr;
    size_t e0_aoff = 0;
    err = ntfs_mft_parse_hdr(ext0_frs, frs_size, &e0_mhdr);
    if (err == NTFS_OK) {
        err = find_attr_in_frs_by_instance_or_vcn(ext0_frs, frs_size, &vol->upcase,
                                                  attr->type, attr->name_utf16le, attr->name_len,
                                                  old_exts[0].instance, old_exts[0].low_vcn,
                                                  &e0_ahdr, &e0_aoff);
    }
    if (err != NTFS_OK) {
        free(ext0_frs);
        free(orig_ext0_frs);
        free(old_exts);
        free(old_al_buf);
        free(base_frs);
        return err;
    }

    size_t ext0_budget = (size_t)e0_mhdr.bytes_allocated - ((size_t)e0_mhdr.bytes_in_use - e0_ahdr.length);
    /* If extent 0 lives in base_frs, reserve space for $ATTRIBUTE_LIST growth/header */
    if (ext0_mft == attr->base_mft_no) {
        size_t al_reserve = has_al ? 96u : 200u;
        if (ext0_budget > al_reserve + mp0_off + 16u) {
            ext0_budget -= al_reserve;
        }
    }

    /* Plan extents covering attr->runlist[0 .. count) */
    attr_ext_rec_t *plan = NULL;
    size_t plan_cnt = 0;
    size_t plan_cap = 0;

    if (attr->runlist.count == 0u) {
        plan = (attr_ext_rec_t *)calloc(1, sizeof(*plan));
        if (plan == NULL) {
            err = NTFS_ERR_NOMEM;
        } else {
            plan[0] = old_exts[0];
            plan[0].low_vcn = 0;
            plan[0].high_vcn = -1;
            plan[0].start_idx = 0u;
            plan[0].run_count = 0u;
            plan_cnt = 1u;
        }
    } else {
        size_t cur_idx = 0u;
        while (cur_idx < attr->runlist.count) {
            size_t budget = (plan_cnt == 0u) ? ext0_budget : max_ext_attr_bytes;
            size_t mpo = (plan_cnt == 0u) ? mp0_off : mpN_off;
            size_t n = pack_max_runs_for_budget(&attr->runlist, cur_idx, mpo, budget);
            if (n == 0u) {
                err = NTFS_ERR_NOSPC;
                break;
            }
            if (plan_cnt == plan_cap) {
                size_t ncap = (plan_cap == 0u) ? 4u : plan_cap * 2u;
                attr_ext_rec_t *np = (attr_ext_rec_t *)realloc(plan, ncap * sizeof(*np));
                if (np == NULL) {
                    err = NTFS_ERR_NOMEM;
                    break;
                }
                plan = np;
                plan_cap = ncap;
            }
            attr_ext_rec_t *pe = &plan[plan_cnt];
            memset(pe, 0, sizeof(*pe));
            pe->start_idx = cur_idx;
            pe->run_count = n;
            pe->low_vcn   = (plan_cnt == 0u) ? 0 : attr->runlist.runs[cur_idx].vcn;
            const ntfs_run_t *last_r = &attr->runlist.runs[cur_idx + n - 1u];
            pe->high_vcn  = last_r->vcn + (ntfs_vcn_t)last_r->len - 1;
            if (plan_cnt == 0u) {
                pe->mft_no   = old_exts[0].mft_no;
                pe->mft_seq  = old_exts[0].mft_seq;
                pe->instance = e0_ahdr.instance;
            }
            plan_cnt++;
            cur_idx += n;
        }
    }

    if (err != NTFS_OK) {
        free(plan);
        free(ext0_frs);
        free(orig_ext0_frs);
        free(old_exts);
        free(old_al_buf);
        free(base_frs);
        return err;
    }

    /* Allocate fresh extension FRSs for continuation extents k >= 1 and write them */
    uint8_t *tmp_frs = (uint8_t *)malloc(frs_size);
    if (tmp_frs == NULL) {
        free(plan);
        free(ext0_frs);
        free(orig_ext0_frs);
        free(old_exts);
        free(old_al_buf);
        free(base_frs);
        return NTFS_ERR_NOMEM;
    }

    for (size_t k = 1u; k < plan_cnt; ++k) {
        ntfs_mft_no_t new_no = 0;
        uint16_t new_seq = 0;
        err = ntfs_mft_alloc_record(vol, bhdr.flags & NTFS_MFT_REC_IS_DIRECTORY,
                                    base_ref, &new_no, &new_seq, tmp_frs);
        if (err != NTFS_OK) {
            break;
        }
        plan[k].mft_no = new_no;
        plan[k].mft_seq = new_seq;
        plan[k].instance = 0u;
        plan[k].is_new_frs = true;

        err = write_nonresident_extent_in_frs(attr, tmp_frs, frs_size, SIZE_MAX, 0u,
                                              plan[k].start_idx, plan[k].run_count,
                                              plan[k].low_vcn, plan[k].high_vcn, NULL);
        if (err == NTFS_OK) {
            err = ntfs_mft_write_record(vol, new_no, tmp_frs);
        }
        if (err != NTFS_OK) {
            break;
        }
    }

    /* Write extent 0 into ext0_frs (if ext0 != base_mft_no, persist it now) */
    uint64_t new_comp_size = attr->compressed_size;
    bool ext0_written = false;
    if (err == NTFS_OK) {
        err = write_nonresident_extent_in_frs(attr, ext0_frs, frs_size, e0_aoff, plan[0].instance,
                                              plan[0].start_idx, plan[0].run_count,
                                              plan[0].low_vcn, plan[0].high_vcn, &new_comp_size);
        if (err == NTFS_OK && ext0_mft != attr->base_mft_no) {
            err = ntfs_mft_write_record(vol, ext0_mft, ext0_frs);
            if (err == NTFS_OK) {
                ext0_written = true;
            }
        }
    }

    /* Update base_frs (with ext0 if ext0 == base_mft_no) and rebuild $ATTRIBUTE_LIST */
    uint8_t *work_base = (uint8_t *)malloc(frs_size);
    ntfs_runlist_t old_al_rl;
    ntfs_runlist_t new_al_rl;
    ntfs_runlist_init(&old_al_rl);
    ntfs_runlist_init(&new_al_rl);

    if (err == NTFS_OK && work_base == NULL) {
        err = NTFS_ERR_NOMEM;
    }

    if (err == NTFS_OK) {
        if (ext0_mft == attr->base_mft_no) {
            memcpy(work_base, ext0_frs, frs_size);
        } else {
            memcpy(work_base, base_frs, frs_size);
            /* Remove any old continuation extents (k >= 1) living in base_mft_no */
            for (size_t k = 1u; k < old_ext_cnt; ++k) {
                if (old_exts[k].mft_no == attr->base_mft_no) {
                    ntfs_attr_hdr_t dup_h;
                    size_t dup_o = 0;
                    if (find_attr_in_frs_by_instance_or_vcn(work_base, frs_size, &vol->upcase,
                                                            attr->type, attr->name_utf16le, attr->name_len,
                                                            old_exts[k].instance, old_exts[k].low_vcn,
                                                            &dup_h, &dup_o) == NTFS_OK) {
                        (void)ntfs_frs_delete_attr_at(work_base, frs_size, dup_o);
                    }
                }
            }
        }

        bool need_al = has_al || (plan_cnt > 1u);
        if (need_al) {
            uint8_t *new_al = NULL;
            size_t new_al_len = 0;
            size_t new_al_cap = 0;
            bool inserted_ours = false;

            if (has_al) {
                size_t pos = 0;
                while (pos + 0x1Au <= old_al_len && err == NTFS_OK) {
                    uint32_t etype = ntfs_le32(old_al_buf + pos + 0x00);
                    uint16_t elen  = ntfs_le16(old_al_buf + pos + 0x04);
                    uint8_t  enlen = old_al_buf[pos + 0x06];
                    uint8_t  enoff = old_al_buf[pos + 0x07];
                    ntfs_vcn_t elow = ntfs_sle64(old_al_buf + pos + 0x08);
                    ntfs_mft_ref_t eref = ntfs_le64(old_al_buf + pos + 0x10);
                    uint16_t einst = ntfs_le16(old_al_buf + pos + 0x18);
                    const uint8_t *ename = (enlen > 0u) ? (old_al_buf + pos + enoff) : NULL;

                    if (etype == attr->type &&
                        attr_name_matches(&vol->upcase, ename, enlen,
                                          attr->name_utf16le, attr->name_len)) {
                        pos += elen;
                        continue; /* Replaced by plan[0..plan_cnt-1] */
                    }

                    if (!inserted_ours &&
                        compare_attr_order(&vol->upcase,
                                           attr->type, attr->name_utf16le, attr->name_len, 0,
                                           etype, ename, enlen, elow) < 0) {
                        for (size_t k = 0; k < plan_cnt && err == NTFS_OK; ++k) {
                            err = append_al_entry_dyn(&new_al, &new_al_len, &new_al_cap,
                                                      attr->type, attr->name_utf16le, attr->name_len,
                                                      plan[k].low_vcn,
                                                      NTFS_MAKE_MFT_REF(plan[k].mft_no, plan[k].mft_seq),
                                                      plan[k].instance);
                        }
                        inserted_ours = true;
                    }

                    if (err == NTFS_OK) {
                        err = append_al_entry_dyn(&new_al, &new_al_len, &new_al_cap,
                                                  etype, ename, enlen, elow, eref, einst);
                    }
                    pos += elen;
                }
            } else {
                ntfs_attr_iter_t it;
                err = ntfs_attr_iter_init(work_base, frs_size, &it);
                ntfs_attr_hdr_t ahdr;
                size_t aoff = 0;
                while (err == NTFS_OK && ntfs_attr_iter_next(&it, &ahdr, &aoff) == NTFS_OK) {
                    if (ahdr.type == NTFS_AT_ATTRIBUTE_LIST) {
                        continue;
                    }
                    const uint8_t *aname = (ahdr.name_length > 0u)
                                               ? (work_base + aoff + ahdr.name_offset)
                                               : NULL;
                    ntfs_vcn_t avcn = ahdr.non_resident ? ahdr.lowest_vcn : 0;
                    if (ahdr.type == attr->type &&
                        attr_name_matches(&vol->upcase, aname, ahdr.name_length,
                                          attr->name_utf16le, attr->name_len)) {
                        continue;
                    }
                    if (!inserted_ours &&
                        compare_attr_order(&vol->upcase,
                                           attr->type, attr->name_utf16le, attr->name_len, 0,
                                           ahdr.type, aname, ahdr.name_length, avcn) < 0) {
                        for (size_t k = 0; k < plan_cnt && err == NTFS_OK; ++k) {
                            err = append_al_entry_dyn(&new_al, &new_al_len, &new_al_cap,
                                                      attr->type, attr->name_utf16le, attr->name_len,
                                                      plan[k].low_vcn,
                                                      NTFS_MAKE_MFT_REF(plan[k].mft_no, plan[k].mft_seq),
                                                      plan[k].instance);
                        }
                        inserted_ours = true;
                    }
                    if (err == NTFS_OK) {
                        err = append_al_entry_dyn(&new_al, &new_al_len, &new_al_cap,
                                                  ahdr.type, aname, ahdr.name_length,
                                                  avcn, base_ref, ahdr.instance);
                    }
                }
            }

            if (err == NTFS_OK && !inserted_ours) {
                for (size_t k = 0; k < plan_cnt && err == NTFS_OK; ++k) {
                    err = append_al_entry_dyn(&new_al, &new_al_len, &new_al_cap,
                                              attr->type, attr->name_utf16le, attr->name_len,
                                              plan[k].low_vcn,
                                              NTFS_MAKE_MFT_REF(plan[k].mft_no, plan[k].mft_seq),
                                              plan[k].instance);
                }
            }

            if (err == NTFS_OK) {
                err = write_attr_list_to_base_frs(vol, work_base, frs_size,
                                                  new_al, new_al_len,
                                                  &old_al_rl, &new_al_rl);
            }
            free(new_al);
        }

        if (err == NTFS_OK) {
            err = ntfs_mft_write_record(vol, attr->base_mft_no, work_base);
        }
    }

    if (err != NTFS_OK) {
        /* Roll back ext0_mft on disk if it was already written before base_frs failed */
        if (ext0_written && ext0_mft != attr->base_mft_no) {
            (void)ntfs_mft_write_record(vol, ext0_mft, orig_ext0_frs);
        }
        /* Roll back any newly allocated extension FRSs & non-resident AL clusters */
        for (size_t k = 1u; k < plan_cnt; ++k) {
            if (plan[k].is_new_frs && plan[k].mft_no >= NTFS_FIRST_USER_MFT) {
                (void)ntfs_mft_free_record(vol, plan[k].mft_no);
            }
        }
        if (vol->alloc != NULL && new_al_rl.count > 0u) {
            (void)ntfs_free_clusters(vol->alloc, &new_al_rl);
        }
    } else {
        attr->compressed_size = new_comp_size;
        /* Free old non-resident AL clusters now that base_frs is safely persisted */
        if (vol->alloc != NULL && old_al_rl.count > 0u) {
            (void)ntfs_free_clusters(vol->alloc, &old_al_rl);
        }
        /* Clean up all old continuation extents (k >= 1) after base_frs commit */
        for (size_t k = 1u; k < old_ext_cnt; ++k) {
            ntfs_mft_no_t ono = old_exts[k].mft_no;
            if (ono == attr->base_mft_no || ono == ext0_mft) {
                continue;
            }
            if (ntfs_mft_read_record(vol, ono, tmp_frs) == NTFS_OK) {
                ntfs_attr_hdr_t oh;
                size_t oo = 0;
                if (find_attr_in_frs_by_instance_or_vcn(tmp_frs, frs_size, &vol->upcase,
                                                        attr->type, attr->name_utf16le, attr->name_len,
                                                        old_exts[k].instance, old_exts[k].low_vcn,
                                                        &oh, &oo) == NTFS_OK) {
                    (void)ntfs_frs_delete_attr_at(tmp_frs, frs_size, oo);
                    if (frs_has_no_attrs(tmp_frs, frs_size) && ono >= NTFS_FIRST_USER_MFT) {
                        (void)ntfs_mft_free_record(vol, ono);
                    } else {
                        (void)ntfs_mft_write_record(vol, ono, tmp_frs);
                    }
                }
            }
        }
    }

    ntfs_runlist_free(&old_al_rl);
    ntfs_runlist_free(&new_al_rl);
    free(work_base);
    free(tmp_frs);
    free(plan);
    free(ext0_frs);
    free(orig_ext0_frs);
    free(old_exts);
    free(old_al_buf);
    free(base_frs);
    return err;
}

static ntfs_err_t zero_runlist_range(ntfs_attr_handle_t *attr, uint64_t start, uint64_t len) {
    if (len == 0u) {
        return NTFS_OK;
    }
    ntfs_volume_t *vol = attr->vol;
    uint32_t bpc = vol->boot.bytes_per_cluster;
    uint8_t *zeros = (uint8_t *)calloc(1, bpc);
    if (zeros == NULL) {
        return NTFS_ERR_NOMEM;
    }

    uint64_t done = 0;
    ntfs_err_t err = NTFS_OK;
    while (done < len) {
        uint64_t cur = start + done;
        ntfs_vcn_t vcn = (ntfs_vcn_t)(cur >> vol->boot.cluster_shift);
        size_t in_cl = (size_t)(cur & ((uint64_t)bpc - 1u));
        size_t chunk = bpc - in_cl;
        if ((uint64_t)chunk > len - done) {
            chunk = (size_t)(len - done);
        }

        ntfs_lcn_t lcn = NTFS_LCN_HOLE;
        uint64_t contig = 0;
        err = ntfs_runlist_vcn_to_lcn(&attr->runlist, vcn, &lcn, &contig);
        if (err == NTFS_ERR_NOENT || lcn == NTFS_LCN_HOLE) {
            err = NTFS_OK;
            done += chunk;
            continue;
        }
        if (err != NTFS_OK) {
            break;
        }

        uint64_t disk_off = 0;
        if (!ntfs_mul_u64((uint64_t)lcn, (uint64_t)bpc, &disk_off) ||
            !ntfs_add_u64(disk_off, (uint64_t)in_cl, &disk_off)) {
            err = NTFS_ERR_OVERFLOW;
            break;
        }
        err = ntfs_io_pwrite(vol->io, zeros, chunk, disk_off);
        if (err != NTFS_OK) {
            break;
        }
        done += chunk;
    }

    free(zeros);
    return err;
}

static ntfs_err_t promote_resident_to_nonresident(ntfs_attr_handle_t *attr,
                                                  uint64_t min_bytes) {
    ntfs_volume_t *vol = attr->vol;
    if (vol->alloc == NULL) {
        return NTFS_ERR_NOTSUP;
    }

    uint32_t frs_size = vol->boot.mft_record_size;
    uint32_t bpc = vol->boot.bytes_per_cluster;
    uint8_t *frs = (uint8_t *)malloc(frs_size);
    if (frs == NULL) {
        return NTFS_ERR_NOMEM;
    }

    ntfs_mft_no_t rec_no = 0;
    ntfs_attr_hdr_t ahdr;
    size_t aoff = 0;
    ntfs_err_t err = locate_resident_attr_record(attr, frs, &rec_no, &ahdr, &aoff);
    if (err != NTFS_OK) {
        free(frs);
        return err;
    }

    uint64_t alloc_bytes = (min_bytes > ahdr.value_length) ? min_bytes : (uint64_t)ahdr.value_length;
    uint64_t needed_clusters = 0;
    if (!bytes_to_clusters_checked(alloc_bytes, bpc, &needed_clusters)) {
        free(frs);
        return NTFS_ERR_OVERFLOW;
    }
    if (needed_clusters == 0u) {
        needed_clusters = 1u;
    }

    ntfs_runlist_t new_rl;
    ntfs_runlist_init(&new_rl);
    err = ntfs_alloc_clusters(vol->alloc, needed_clusters, 0, 0, NTFS_ALLOC_DATA, &new_rl);
    if (err != NTFS_OK) {
        free(frs);
        return err;
    }

    /* Copy all existing resident data across all clusters covering value_length (zero-padded) */
    uint8_t *cl_buf = (uint8_t *)malloc(bpc);
    if (cl_buf == NULL) {
        (void)ntfs_free_clusters(vol->alloc, &new_rl);
        ntfs_runlist_free(&new_rl);
        free(frs);
        return NTFS_ERR_NOMEM;
    }

    uint64_t val_clusters = 0;
    (void)bytes_to_clusters_checked(ahdr.value_length, bpc, &val_clusters);
    if (val_clusters == 0u) {
        val_clusters = 1u;
    }

    uint64_t copied = 0;
    for (uint64_t v = 0; v < val_clusters; ++v) {
        memset(cl_buf, 0, bpc);
        if (copied < ahdr.value_length) {
            uint64_t rem = (uint64_t)ahdr.value_length - copied;
            size_t chunk = (rem < (uint64_t)bpc) ? (size_t)rem : (size_t)bpc;
            memcpy(cl_buf, frs + aoff + ahdr.value_offset + (size_t)copied, chunk);
            copied += chunk;
        }
        ntfs_lcn_t target_lcn = NTFS_LCN_HOLE;
        uint64_t contig = 0;
        err = ntfs_runlist_vcn_to_lcn(&new_rl, (ntfs_vcn_t)v, &target_lcn, &contig);
        if (err != NTFS_OK || target_lcn == NTFS_LCN_HOLE) {
            err = (err == NTFS_OK) ? NTFS_ERR_IO : err;
            break;
        }
        uint64_t disk_off = 0;
        if (!ntfs_mul_u64((uint64_t)target_lcn, (uint64_t)bpc, &disk_off)) {
            err = NTFS_ERR_OVERFLOW;
            break;
        }
        err = ntfs_io_pwrite(vol->io, cl_buf, bpc, disk_off);
        if (err != NTFS_OK) {
            break;
        }
    }
    free(cl_buf);

    if (err != NTFS_OK) {
        (void)ntfs_free_clusters(vol->alloc, &new_rl);
        ntfs_runlist_free(&new_rl);
        free(frs);
        return err;
    }

    /* Build temporary promoted handle; only commit to *attr after disk write succeeds */
    ntfs_attr_handle_t tmp = *attr;
    tmp.runlist = new_rl;
    tmp.non_resident = true;
    tmp.allocated_size = needed_clusters * (uint64_t)bpc;
    tmp.data_size = ahdr.value_length;
    tmp.initialized_size = ahdr.value_length;

    uint64_t total_cl = ntfs_runlist_total_clusters(&tmp.runlist);
    ntfs_vcn_t high_vcn = (total_cl == 0u) ? -1 : (ntfs_vcn_t)(total_cl - 1u);
    uint64_t csz = tmp.compressed_size;

    err = write_nonresident_extent_in_frs(&tmp, frs, frs_size, aoff, ahdr.instance,
                                          0u, tmp.runlist.count, 0, high_vcn, &csz);
    if (err == NTFS_ERR_NOSPC && rec_no == attr->base_mft_no &&
        attr->type != NTFS_AT_ATTRIBUTE_LIST) {
        err = ntfs_mft_spill_to_extension(vol, attr->base_mft_no, frs);
        if (err == NTFS_OK) {
            err = locate_resident_attr_record(attr, frs, &rec_no, &ahdr, &aoff);
            if (err == NTFS_OK) {
                err = write_nonresident_extent_in_frs(&tmp, frs, frs_size, aoff, ahdr.instance,
                                                      0u, tmp.runlist.count, 0, high_vcn, &csz);
            }
        }
    }
    if (err == NTFS_OK) {
        err = ntfs_mft_write_record(vol, rec_no, frs);
    }
    free(frs);

    if (err != NTFS_OK) {
        (void)ntfs_free_clusters(vol->alloc, &tmp.runlist);
        ntfs_runlist_free(&tmp.runlist);
        return err;
    }

    tmp.compressed_size = csz;
    ntfs_runlist_free(&attr->runlist);
    *attr = tmp;
    return NTFS_OK;
}

static ntfs_err_t check_al_runlist_fits_base_frs(const ntfs_attr_handle_t *attr) {
    ntfs_volume_t *vol = attr->vol;
    uint32_t frs_size = vol->boot.mft_record_size;
    uint8_t *frs = (uint8_t *)malloc(frs_size);
    if (frs == NULL) {
        return NTFS_ERR_NOMEM;
    }
    ntfs_err_t err = ntfs_mft_read_record(vol, attr->base_mft_no, frs);
    if (err == NTFS_OK) {
        ntfs_attr_hdr_t ahdr;
        size_t aoff = 0;
        err = frs_find_attr_ex(frs, frs_size, &vol->upcase,
                               NTFS_AT_ATTRIBUTE_LIST, NULL, 0u, &ahdr, &aoff);
        if (err == NTFS_OK) {
            uint64_t total_cl = ntfs_runlist_total_clusters(&attr->runlist);
            ntfs_vcn_t high_vcn = (total_cl == 0u) ? -1 : (ntfs_vcn_t)(total_cl - 1u);
            err = write_nonresident_extent_in_frs(attr, frs, frs_size, aoff, ahdr.instance,
                                                  0u, attr->runlist.count, 0, high_vcn, NULL);
        }
    }
    free(frs);
    return err;
}

static ntfs_err_t update_nonres_sizes_in_place(ntfs_attr_handle_t *attr) {
    ntfs_volume_t *vol = attr->vol;
    uint32_t frs_size = vol->boot.mft_record_size;
    uint8_t *frs = (uint8_t *)malloc(frs_size);
    if (frs == NULL) {
        return NTFS_ERR_NOMEM;
    }

    ntfs_mft_no_t rec_no = 0;
    ntfs_attr_hdr_t ahdr;
    size_t aoff = 0;
    ntfs_err_t err = locate_resident_attr_record(attr, frs, &rec_no, &ahdr, &aoff);
    if (err == NTFS_OK) {
        if (ahdr.non_resident == 0u || ahdr.lowest_vcn != 0 || ahdr.length < 0x40u) {
            err = NTFS_ERR_CORRUPT;
        } else {
            ntfs_put_le64(frs + aoff + 0x30, attr->data_size);
            ntfs_put_le64(frs + aoff + 0x38, attr->initialized_size);
            err = ntfs_mft_write_record(vol, rec_no, frs);
        }
    }
    free(frs);
    return err;
}

/* ==========================================================================
 * Attribute Write (Resident Resize, Promotion, VDL Zeroing, Sparse Allocation)
 * ========================================================================== */

ntfs_err_t ntfs_attr_pwrite(ntfs_attr_handle_t *attr, const void *buf, size_t len,
                            uint64_t offset, size_t *out_written) {
    if (attr == NULL || attr->vol == NULL || (len > 0u && buf == NULL)) {
        return NTFS_ERR_INVAL;
    }
    if (out_written != NULL) {
        *out_written = 0;
    }
    if (attr->vol->opts.read_only ||
        (attr->vol->io != NULL && attr->vol->io->read_only)) {
        return NTFS_ERR_ROFS;
    }
    if (len == 0u) {
        return NTFS_OK;
    }

    uint64_t end_off = 0;
    if (!ntfs_add_u64(offset, (uint64_t)len, &end_off)) {
        return NTFS_ERR_OVERFLOW;
    }

    if (attr->non_resident &&
        (attr->flags & NTFS_ATTR_FLAG_COMPRESSED) != 0u &&
        attr->compression_unit > 0u) {
        return ntfs_lznt1_pwrite(attr, buf, len, offset, out_written);
    }

    ntfs_volume_t *vol = attr->vol;
    uint32_t frs_size = vol->boot.mft_record_size;
    uint32_t bpc = vol->boot.bytes_per_cluster;

    /* Resident write path */
    if (!attr->non_resident) {
        uint64_t new_size = (end_off > attr->data_size) ? end_off : attr->data_size;
        uint8_t *frs = (uint8_t *)malloc(frs_size);
        if (frs == NULL) {
            return NTFS_ERR_NOMEM;
        }

        ntfs_mft_no_t rec_no = 0;
        ntfs_attr_hdr_t ahdr;
        size_t aoff = 0;
        ntfs_err_t err = locate_resident_attr_record(attr, frs, &rec_no, &ahdr, &aoff);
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

        size_t new_attr_len = 0;
        bool fits_res = (new_size <= (uint64_t)frs_size) &&
                        ntfs_add_size((size_t)ahdr.value_offset, (size_t)new_size, &new_attr_len);
        if (fits_res) {
            new_attr_len = NTFS_ALIGN8(new_attr_len);
            size_t new_used = (size_t)mhdr.bytes_in_use - ahdr.length + new_attr_len;
            fits_res = (new_used <= (size_t)mhdr.bytes_allocated);
        }

        if (fits_res) {
            size_t new_used = (size_t)mhdr.bytes_in_use - ahdr.length + new_attr_len;
            size_t tail_src = aoff + ahdr.length;
            size_t tail_len = (size_t)mhdr.bytes_in_use - tail_src;
            memmove(frs + aoff + new_attr_len, frs + tail_src, tail_len);

            if (new_attr_len > ahdr.length) {
                memset(frs + aoff + ahdr.length, 0, new_attr_len - ahdr.length);
            }
            if (offset > ahdr.value_length) {
                memset(frs + aoff + ahdr.value_offset + ahdr.value_length, 0,
                       (size_t)(offset - ahdr.value_length));
            }
            memcpy(frs + aoff + ahdr.value_offset + (size_t)offset, buf, len);

            ntfs_put_le32(frs + aoff + 0x04, (uint32_t)new_attr_len);
            ntfs_put_le32(frs + aoff + 0x10, (uint32_t)new_size);
            mhdr.bytes_in_use = (uint32_t)new_used;
            (void)ntfs_mft_write_hdr(frs, frs_size, &mhdr);

            err = ntfs_mft_write_record(vol, rec_no, frs);
            free(frs);
            if (err != NTFS_OK) {
                return err;
            }
            attr->data_size = new_size;
            attr->allocated_size = new_size;
            attr->initialized_size = new_size;
            if (out_written != NULL) {
                *out_written = len;
            }
            return NTFS_OK;
        }

        free(frs);
        /* Promote to non-resident */
        err = promote_resident_to_nonresident(attr, new_size);
        if (err != NTFS_OK) {
            return err;
        }
    }

    /* Non-resident write path with full rollback on error */
    uint64_t needed_clusters = 0;
    if (!bytes_to_clusters_checked(end_off, bpc, &needed_clusters)) {
        return NTFS_ERR_OVERFLOW;
    }

    ntfs_runlist_t saved_rl;
    ntfs_err_t err = runlist_clone(&attr->runlist, &saved_rl);
    if (err != NTFS_OK) {
        return err;
    }
    uint64_t saved_alloc = attr->allocated_size;
    uint64_t saved_data  = attr->data_size;
    uint64_t saved_init  = attr->initialized_size;

    ntfs_runlist_t newly_alloc;
    ntfs_runlist_init(&newly_alloc);

    uint64_t cur_clusters = attr->allocated_size / (uint64_t)bpc;
    if (needed_clusters > cur_clusters) {
        if (vol->alloc == NULL) {
            err = NTFS_ERR_NOSPC;
            goto pwrite_rollback;
        }
        uint64_t add_cl = needed_clusters - cur_clusters;
        ntfs_lcn_t hint = 0;
        if (attr->runlist.count > 0u) {
            const ntfs_run_t *last = &attr->runlist.runs[attr->runlist.count - 1u];
            if (last->lcn != NTFS_LCN_HOLE) {
                hint = last->lcn + (ntfs_lcn_t)last->len;
            }
        }
        ntfs_runlist_t added;
        ntfs_runlist_init(&added);
        err = ntfs_alloc_clusters(vol->alloc, add_cl, hint,
                                  (ntfs_vcn_t)cur_clusters,
                                  NTFS_ALLOC_DATA, &added);
        if (err != NTFS_OK) {
            ntfs_runlist_free(&added);
            goto pwrite_rollback;
        }
        err = ntfs_runlist_merge(&newly_alloc, &added);
        if (err == NTFS_OK) {
            err = ntfs_runlist_merge(&attr->runlist, &added);
        }
        if (err != NTFS_OK) {
            if (newly_alloc.count == 0u) {
                (void)ntfs_free_clusters(vol->alloc, &added);
            }
            ntfs_runlist_free(&added);
            goto pwrite_rollback;
        }
        ntfs_runlist_free(&added);
        attr->allocated_size = needed_clusters * (uint64_t)bpc;

        /*
         * For non-resident $ATTRIBUTE_LIST, verify the expanded mapping pairs fit
         * in base_frs BEFORE overwriting cluster 0 so an ENOSPC never leaves
         * existing $ATTRIBUTE_LIST clusters partially overwritten.
         */
        if (attr->type == NTFS_AT_ATTRIBUTE_LIST) {
            err = check_al_runlist_fits_base_frs(attr);
            if (err != NTFS_OK) {
                goto pwrite_rollback;
            }
        }
    }

    /* Zero-fill VDL gap [initialized_size, offset) on disk before advancing VDL */
    if (offset > attr->initialized_size) {
        err = zero_runlist_range(attr, attr->initialized_size,
                                 offset - attr->initialized_size);
        if (err != NTFS_OK) {
            goto pwrite_rollback;
        }
    }

    /* Write payload across clusters (materializing any sparse holes touched) */
    const uint8_t *src = (const uint8_t *)buf;
    size_t done = 0;
    while (done < len) {
        uint64_t cur = offset + (uint64_t)done;
        ntfs_vcn_t vcn = (ntfs_vcn_t)(cur >> vol->boot.cluster_shift);
        size_t in_cl = (size_t)(cur & ((uint64_t)bpc - 1u));

        ntfs_lcn_t lcn = NTFS_LCN_HOLE;
        uint64_t contig = 0;
        err = ntfs_runlist_vcn_to_lcn(&attr->runlist, vcn, &lcn, &contig);
        if (err != NTFS_OK && err != NTFS_ERR_NOENT) {
            goto pwrite_rollback;
        }

        if (err == NTFS_ERR_NOENT || lcn == NTFS_LCN_HOLE) {
            if (vol->alloc == NULL) {
                err = NTFS_ERR_NOSPC;
                goto pwrite_rollback;
            }
            ntfs_runlist_t hole_fill;
            ntfs_runlist_init(&hole_fill);
            err = ntfs_alloc_clusters(vol->alloc, 1u, 0, vcn, NTFS_ALLOC_DATA, &hole_fill);
            if (err != NTFS_OK) {
                ntfs_runlist_free(&hole_fill);
                goto pwrite_rollback;
            }
            err = ntfs_runlist_vcn_to_lcn(&hole_fill, vcn, &lcn, &contig);
            if (err != NTFS_OK || lcn == NTFS_LCN_HOLE) {
                (void)ntfs_free_clusters(vol->alloc, &hole_fill);
                ntfs_runlist_free(&hole_fill);
                err = NTFS_ERR_IO;
                goto pwrite_rollback;
            }
            /* Zero the newly allocated cluster before merging into runlist */
            uint8_t *zcl = (uint8_t *)calloc(1, bpc);
            if (zcl == NULL) {
                (void)ntfs_free_clusters(vol->alloc, &hole_fill);
                ntfs_runlist_free(&hole_fill);
                err = NTFS_ERR_NOMEM;
                goto pwrite_rollback;
            }
            err = ntfs_io_pwrite(vol->io, zcl, bpc, (uint64_t)lcn * (uint64_t)bpc);
            free(zcl);
            if (err != NTFS_OK) {
                (void)ntfs_free_clusters(vol->alloc, &hole_fill);
                ntfs_runlist_free(&hole_fill);
                goto pwrite_rollback;
            }
            err = ntfs_runlist_merge(&newly_alloc, &hole_fill);
            if (err == NTFS_OK) {
                err = ntfs_runlist_merge(&attr->runlist, &hole_fill);
            } else {
                (void)ntfs_free_clusters(vol->alloc, &hole_fill);
            }
            ntfs_runlist_free(&hole_fill);
            if (err != NTFS_OK) {
                goto pwrite_rollback;
            }
            contig = 1u;
        }

        uint64_t avail = 0;
        if (!ntfs_mul_u64(contig, (uint64_t)bpc, &avail)) {
            avail = UINT64_MAX;
        }
        avail -= (uint64_t)in_cl;

        size_t chunk = len - done;
        if ((uint64_t)chunk > avail) {
            chunk = (size_t)avail;
        }

        uint64_t disk_off = 0;
        if (!ntfs_mul_u64((uint64_t)lcn, (uint64_t)bpc, &disk_off) ||
            !ntfs_add_u64(disk_off, (uint64_t)in_cl, &disk_off)) {
            err = NTFS_ERR_OVERFLOW;
            goto pwrite_rollback;
        }

        err = ntfs_io_pwrite(vol->io, src + done, chunk, disk_off);
        if (err != NTFS_OK) {
            goto pwrite_rollback;
        }
        done += chunk;
    }

    if (end_off > attr->initialized_size) {
        attr->initialized_size = end_off;
    }
    if (end_off > attr->data_size) {
        attr->data_size = end_off;
    }

    if (newly_alloc.count == 0u && attr->allocated_size == saved_alloc) {
        if (attr->data_size != saved_data || attr->initialized_size != saved_init) {
            err = update_nonres_sizes_in_place(attr);
            if (err != NTFS_OK) {
                goto pwrite_rollback;
            }
        }
    } else {
        err = ntfs_attr_persist_nonresident(attr);
        if (err != NTFS_OK) {
            goto pwrite_rollback;
        }
    }

    ntfs_runlist_free(&newly_alloc);
    ntfs_runlist_free(&saved_rl);
    if (out_written != NULL) {
        *out_written = len;
    }
    return NTFS_OK;

pwrite_rollback:
    if (vol->alloc != NULL && newly_alloc.count > 0u) {
        (void)ntfs_free_clusters(vol->alloc, &newly_alloc);
    }
    ntfs_runlist_free(&newly_alloc);
    ntfs_runlist_free(&attr->runlist);
    attr->runlist = saved_rl;
    attr->allocated_size = saved_alloc;
    attr->data_size = saved_data;
    attr->initialized_size = saved_init;
    return err;
}

/* ==========================================================================
 * Attribute Truncate / Resize
 * ========================================================================== */

ntfs_err_t ntfs_attr_truncate(ntfs_attr_handle_t *attr, uint64_t new_size) {
    if (attr == NULL || attr->vol == NULL) {
        return NTFS_ERR_INVAL;
    }
    if (attr->vol->opts.read_only ||
        (attr->vol->io != NULL && attr->vol->io->read_only)) {
        return NTFS_ERR_ROFS;
    }
    if (new_size == attr->data_size) {
        return NTFS_OK;
    }

    if (attr->non_resident &&
        (attr->flags & NTFS_ATTR_FLAG_COMPRESSED) != 0u &&
        attr->compression_unit > 0u) {
        return ntfs_lznt1_truncate(attr, new_size);
    }

    ntfs_volume_t *vol = attr->vol;
    uint32_t frs_size = vol->boot.mft_record_size;
    uint32_t bpc = vol->boot.bytes_per_cluster;

    if (!attr->non_resident) {
        uint8_t *frs = (uint8_t *)malloc(frs_size);
        if (frs == NULL) {
            return NTFS_ERR_NOMEM;
        }
        ntfs_mft_no_t rec_no = 0;
        ntfs_attr_hdr_t ahdr;
        size_t aoff = 0;
        ntfs_err_t err = locate_resident_attr_record(attr, frs, &rec_no, &ahdr, &aoff);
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

        size_t new_attr_len = 0;
        bool fits_res = (new_size <= (uint64_t)frs_size) &&
                        ntfs_add_size((size_t)ahdr.value_offset, (size_t)new_size, &new_attr_len);
        if (fits_res) {
            new_attr_len = NTFS_ALIGN8(new_attr_len);
            size_t new_used = (size_t)mhdr.bytes_in_use - ahdr.length + new_attr_len;
            fits_res = (new_used <= (size_t)mhdr.bytes_allocated);
        }

        if (fits_res) {
            size_t new_used = (size_t)mhdr.bytes_in_use - ahdr.length + new_attr_len;
            size_t tail_src = aoff + ahdr.length;
            size_t tail_len = (size_t)mhdr.bytes_in_use - tail_src;
            memmove(frs + aoff + new_attr_len, frs + tail_src, tail_len);
            if (new_size > ahdr.value_length) {
                memset(frs + aoff + ahdr.value_offset + ahdr.value_length, 0,
                       (size_t)(new_size - ahdr.value_length));
            }
            if (new_used < (size_t)mhdr.bytes_in_use) {
                memset(frs + new_used, 0, (size_t)mhdr.bytes_in_use - new_used);
            }

            ntfs_put_le32(frs + aoff + 0x04, (uint32_t)new_attr_len);
            ntfs_put_le32(frs + aoff + 0x10, (uint32_t)new_size);
            mhdr.bytes_in_use = (uint32_t)new_used;
            (void)ntfs_mft_write_hdr(frs, frs_size, &mhdr);

            err = ntfs_mft_write_record(vol, rec_no, frs);
            free(frs);
            if (err != NTFS_OK) {
                return err;
            }
            attr->data_size = new_size;
            attr->allocated_size = new_size;
            attr->initialized_size = new_size;
            return NTFS_OK;
        }

        free(frs);
        err = promote_resident_to_nonresident(attr, new_size);
        if (err != NTFS_OK) {
            return err;
        }
        attr->data_size = new_size;
        return ntfs_attr_persist_nonresident(attr);
    }

    /* Non-resident truncate: ALWAYS persist MFT before freeing clusters in $Bitmap */
    uint64_t new_clusters = 0;
    if (!bytes_to_clusters_checked(new_size, bpc, &new_clusters)) {
        return NTFS_ERR_OVERFLOW;
    }
    uint64_t old_clusters = attr->allocated_size / (uint64_t)bpc;

    ntfs_runlist_t saved_rl;
    ntfs_err_t err = runlist_clone(&attr->runlist, &saved_rl);
    if (err != NTFS_OK) {
        return err;
    }
    uint64_t saved_alloc = attr->allocated_size;
    uint64_t saved_data  = attr->data_size;
    uint64_t saved_init  = attr->initialized_size;

    ntfs_runlist_t added;
    ntfs_runlist_init(&added);

    if (new_size < attr->data_size) {
        if (attr->initialized_size > new_size) {
            attr->initialized_size = new_size;
        }

        err = ntfs_runlist_truncate(&attr->runlist, new_clusters);
        if (err == NTFS_OK) {
            attr->allocated_size = new_clusters * (uint64_t)bpc;
            attr->data_size = new_size;
            err = ntfs_attr_persist_nonresident(attr);
        }
        if (err != NTFS_OK) {
            ntfs_runlist_free(&attr->runlist);
            attr->runlist = saved_rl;
            attr->allocated_size = saved_alloc;
            attr->data_size = saved_data;
            attr->initialized_size = saved_init;
            return err;
        }

        /* Zero tail of the new final cluster ONLY AFTER MFT commit (initialized_size <= new_size) */
        uint64_t tail_end = new_clusters * (uint64_t)bpc;
        if (tail_end > new_size) {
            (void)zero_runlist_range(attr, new_size, tail_end - new_size);
        }

        /* Now that MFT + $ATTRIBUTE_LIST are committed on disk, free released clusters */
        if (vol->alloc != NULL && new_clusters < old_clusters) {
            ntfs_vcn_t cut = (ntfs_vcn_t)new_clusters;
            for (size_t i = 0; i < saved_rl.count; ++i) {
                const ntfs_run_t *r = &saved_rl.runs[i];
                if (r->lcn == NTFS_LCN_HOLE) {
                    continue;
                }
                ntfs_vcn_t r_end = r->vcn + (ntfs_vcn_t)r->len;
                if (r_end <= cut) {
                    continue;
                }
                if (r->vcn >= cut) {
                    (void)ntfs_free_cluster_range(vol->alloc, r->lcn, r->len);
                } else {
                    uint64_t keep = (uint64_t)(cut - r->vcn);
                    (void)ntfs_free_cluster_range(vol->alloc, r->lcn + (ntfs_lcn_t)keep,
                                                  r->len - keep);
                }
            }
        }
        ntfs_runlist_free(&saved_rl);
        return NTFS_OK;
    }

    /* Extend */
    if (new_clusters > old_clusters) {
        uint64_t add_cl = new_clusters - old_clusters;
        if ((attr->flags & NTFS_ATTR_FLAG_SPARSE) != 0u) {
            err = ntfs_runlist_append(&attr->runlist, (ntfs_vcn_t)old_clusters,
                                      NTFS_LCN_HOLE, add_cl);
        } else {
            if (vol->alloc == NULL) {
                err = NTFS_ERR_NOSPC;
            } else {
                err = ntfs_alloc_clusters(vol->alloc, add_cl, 0,
                                          (ntfs_vcn_t)old_clusters,
                                          NTFS_ALLOC_DATA, &added);
                if (err == NTFS_OK) {
                    err = ntfs_runlist_merge(&attr->runlist, &added);
                }
            }
        }
        if (err != NTFS_OK) {
            if (vol->alloc != NULL && added.count > 0u) {
                (void)ntfs_free_clusters(vol->alloc, &added);
            }
            ntfs_runlist_free(&added);
            ntfs_runlist_free(&attr->runlist);
            attr->runlist = saved_rl;
            attr->allocated_size = saved_alloc;
            attr->data_size = saved_data;
            attr->initialized_size = saved_init;
            return err;
        }
        attr->allocated_size = new_clusters * (uint64_t)bpc;
    }
    attr->data_size = new_size;

    err = ntfs_attr_persist_nonresident(attr);
    if (err != NTFS_OK) {
        if (vol->alloc != NULL && added.count > 0u) {
            (void)ntfs_free_clusters(vol->alloc, &added);
        }
        ntfs_runlist_free(&added);
        ntfs_runlist_free(&attr->runlist);
        attr->runlist = saved_rl;
        attr->allocated_size = saved_alloc;
        attr->data_size = saved_data;
        attr->initialized_size = saved_init;
        return err;
    }

    ntfs_runlist_free(&added);
    ntfs_runlist_free(&saved_rl);
    return NTFS_OK;
}

/* ==========================================================================
 * Extension MFT Record Spilling & $ATTRIBUTE_LIST Construction
 * ========================================================================== */

ntfs_err_t ntfs_mft_spill_to_extension(ntfs_volume_t *vol, ntfs_mft_no_t base_mft_no,
                                       uint8_t *base_frs) {
    if (vol == NULL || base_frs == NULL) {
        return NTFS_ERR_INVAL;
    }
    if (vol->opts.read_only || (vol->io != NULL && vol->io->read_only)) {
        return NTFS_ERR_ROFS;
    }

    uint32_t frs_size = vol->boot.mft_record_size;
    ntfs_mft_hdr_t bhdr;
    ntfs_err_t err = ntfs_mft_parse_hdr(base_frs, frs_size, &bhdr);
    if (err != NTFS_OK) {
        return err;
    }

    /* Select the largest movable attribute in base_frs, preferring non-$INDEX_ROOT */
    ntfs_attr_iter_t it;
    err = ntfs_attr_iter_init(base_frs, frs_size, &it);
    if (err != NTFS_OK) {
        return err;
    }

    size_t best_off = 0;
    ntfs_attr_hdr_t best_hdr;
    memset(&best_hdr, 0, sizeof(best_hdr));
    bool found = false;

    size_t fallback_off = 0;
    ntfs_attr_hdr_t fallback_hdr;
    memset(&fallback_hdr, 0, sizeof(fallback_hdr));
    bool found_fallback = false;

    ntfs_attr_hdr_t ahdr;
    size_t aoff = 0;
    while (ntfs_attr_iter_next(&it, &ahdr, &aoff) == NTFS_OK) {
        if (ahdr.type == NTFS_AT_STANDARD_INFORMATION ||
            ahdr.type == NTFS_AT_ATTRIBUTE_LIST) {
            continue;
        }
        if (base_mft_no == NTFS_MFT_MFT && ahdr.type == NTFS_AT_DATA &&
            ahdr.non_resident != 0u && ahdr.lowest_vcn == 0) {
            continue; /* Keep $MFT base $DATA extent in MFT #0 */
        }
        if (ahdr.type == NTFS_AT_INDEX_ROOT) {
            if (!found_fallback || ahdr.length > fallback_hdr.length) {
                fallback_off = aoff;
                fallback_hdr = ahdr;
                found_fallback = true;
            }
            continue;
        }
        if (!found || ahdr.length > best_hdr.length) {
            best_off = aoff;
            best_hdr = ahdr;
            found = true;
        }
    }

    if (!found && found_fallback) {
        best_off = fallback_off;
        best_hdr = fallback_hdr;
        found = true;
    }

    if (!found) {
        return NTFS_ERR_NOSPC;
    }

    /* Check existing $ATTRIBUTE_LIST before mutating anything on disk */
    ntfs_attr_hdr_t old_al;
    size_t old_al_off = 0;
    bool had_al = (frs_find_attr_ex(base_frs, frs_size, &vol->upcase,
                                    NTFS_AT_ATTRIBUTE_LIST, NULL, 0u,
                                    &old_al, &old_al_off) == NTFS_OK);

    uint8_t *ext_frs = (uint8_t *)malloc(frs_size);
    uint8_t *work_frs = (uint8_t *)malloc(frs_size);
    if (ext_frs == NULL || work_frs == NULL) {
        free(ext_frs);
        free(work_frs);
        return NTFS_ERR_NOMEM;
    }
    memcpy(work_frs, base_frs, frs_size);

    ntfs_mft_ref_t base_ref = NTFS_MAKE_MFT_REF(base_mft_no, bhdr.sequence_number);
    ntfs_mft_no_t ext_no = 0;
    uint16_t ext_seq = 0;
    err = ntfs_mft_alloc_record(vol, bhdr.flags & NTFS_MFT_REC_IS_DIRECTORY,
                                base_ref, &ext_no, &ext_seq, ext_frs);
    if (err != NTFS_OK) {
        free(ext_frs);
        free(work_frs);
        return err;
    }

    /* Copy chosen attribute into extension record */
    ntfs_mft_hdr_t ehdr;
    err = ntfs_mft_parse_hdr(ext_frs, frs_size, &ehdr);
    if (err != NTFS_OK) {
        (void)ntfs_mft_free_record(vol, ext_no);
        free(ext_frs);
        free(work_frs);
        return err;
    }
    if ((size_t)ehdr.attrs_offset + best_hdr.length + 8u > frs_size) {
        (void)ntfs_mft_free_record(vol, ext_no);
        free(ext_frs);
        free(work_frs);
        return NTFS_ERR_NOSPC;
    }

    memcpy(ext_frs + ehdr.attrs_offset, work_frs + best_off, best_hdr.length);
    uint16_t ext_inst = 0u;
    ntfs_put_le16(ext_frs + ehdr.attrs_offset + 0x0E, ext_inst);
    ntfs_put_le32(ext_frs + ehdr.attrs_offset + best_hdr.length, NTFS_AT_END);
    ehdr.bytes_in_use = (uint32_t)ehdr.attrs_offset + best_hdr.length + 8u;
    ehdr.next_attr_instance = 1u;
    (void)ntfs_mft_write_hdr(ext_frs, frs_size, &ehdr);

    err = ntfs_mft_write_record(vol, ext_no, ext_frs);
    free(ext_frs);
    if (err != NTFS_OK) {
        (void)ntfs_mft_free_record(vol, ext_no);
        free(work_frs);
        return err;
    }

    /* Save moved attribute metadata before deleting from work_frs */
    uint8_t moved_name[512];
    if (best_hdr.name_length > 0u) {
        memcpy(moved_name, work_frs + best_off + best_hdr.name_offset,
               (size_t)best_hdr.name_length * 2u);
    }

    err = ntfs_frs_delete_attr_at(work_frs, frs_size, best_off);
    if (err != NTFS_OK) {
        (void)ntfs_mft_free_record(vol, ext_no);
        free(work_frs);
        return err;
    }

    /* Rebuild $ATTRIBUTE_LIST dynamically (never silently drop entries or omit unlisted attrs) */
    uint8_t *al_buf = NULL;
    size_t al_len = 0;
    size_t al_cap = 0;
    ntfs_vcn_t mvcn = best_hdr.non_resident ? best_hdr.lowest_vcn : 0;
    ntfs_mft_ref_t ext_ref = NTFS_MAKE_MFT_REF(ext_no, ext_seq);

    if (had_al) {
        if (frs_find_attr_ex(work_frs, frs_size, &vol->upcase,
                             NTFS_AT_ATTRIBUTE_LIST, NULL, 0u,
                             &old_al, &old_al_off) != NTFS_OK) {
            (void)ntfs_mft_free_record(vol, ext_no);
            free(work_frs);
            return NTFS_ERR_CORRUPT;
        }
        uint8_t *old_al_bytes = NULL;
        size_t old_al_len = 0;
        err = read_attr_list_bytes(vol, work_frs, &old_al, old_al_off, &old_al_bytes, &old_al_len);
        if (err != NTFS_OK) {
            (void)ntfs_mft_free_record(vol, ext_no);
            free(work_frs);
            return err;
        }

        bool updated_moved = false;
        size_t pos = 0;
        while (pos + 0x1Au <= old_al_len && err == NTFS_OK) {
            uint32_t etype = ntfs_le32(old_al_bytes + pos + 0x00);
            uint16_t elen  = ntfs_le16(old_al_bytes + pos + 0x04);
            uint8_t  enlen = old_al_bytes[pos + 0x06];
            uint8_t  enoff = old_al_bytes[pos + 0x07];
            ntfs_vcn_t elow = ntfs_sle64(old_al_bytes + pos + 0x08);
            ntfs_mft_ref_t eref = ntfs_le64(old_al_bytes + pos + 0x10);
            uint16_t einstance = ntfs_le16(old_al_bytes + pos + 0x18);
            if (elen < 0x1Au || (elen & 7u) != 0u || !ntfs_range_ok(pos, (size_t)elen, old_al_len)) {
                err = NTFS_ERR_CORRUPT;
                break;
            }
            if (enlen > 0u && !ntfs_range_ok((size_t)enoff, (size_t)enlen * 2u, (size_t)elen)) {
                err = NTFS_ERR_CORRUPT;
                break;
            }
            const uint8_t *ename = (enlen > 0u) ? (old_al_bytes + pos + enoff) : NULL;

            if (!updated_moved && etype == best_hdr.type &&
                NTFS_MFT_NO(eref) == base_mft_no && einstance == best_hdr.instance) {
                err = append_al_entry_dyn(&al_buf, &al_len, &al_cap,
                                          etype, ename, enlen, elow, ext_ref, ext_inst);
                updated_moved = true;
            } else {
                if (!updated_moved &&
                    compare_attr_order(&vol->upcase,
                                       best_hdr.type, moved_name, best_hdr.name_length, mvcn,
                                       etype, ename, enlen, elow) < 0) {
                    err = append_al_entry_dyn(&al_buf, &al_len, &al_cap,
                                              best_hdr.type, moved_name, best_hdr.name_length,
                                              mvcn, ext_ref, ext_inst);
                    updated_moved = true;
                }
                if (err == NTFS_OK) {
                    err = append_al_entry_dyn(&al_buf, &al_len, &al_cap,
                                              etype, ename, enlen, elow, eref, einstance);
                }
            }
            pos += elen;
        }
        free(old_al_bytes);

        if (err == NTFS_OK && !updated_moved) {
            err = append_al_entry_dyn(&al_buf, &al_len, &al_cap,
                                      best_hdr.type, moved_name, best_hdr.name_length,
                                      mvcn, ext_ref, ext_inst);
        }
    } else {
        /* Build fresh $ATTRIBUTE_LIST from all remaining base attributes + moved attr */
        bool inserted_moved = false;
        err = ntfs_attr_iter_init(work_frs, frs_size, &it);
        while (err == NTFS_OK && ntfs_attr_iter_next(&it, &ahdr, &aoff) == NTFS_OK) {
            if (ahdr.type == NTFS_AT_ATTRIBUTE_LIST) {
                continue;
            }
            const uint8_t *aname = (ahdr.name_length > 0u)
                                       ? (work_frs + aoff + ahdr.name_offset)
                                       : NULL;
            ntfs_vcn_t avcn = ahdr.non_resident ? ahdr.lowest_vcn : 0;

            if (!inserted_moved &&
                compare_attr_order(&vol->upcase,
                                   best_hdr.type, moved_name, best_hdr.name_length, mvcn,
                                   ahdr.type, aname, ahdr.name_length, avcn) <= 0) {
                err = append_al_entry_dyn(&al_buf, &al_len, &al_cap,
                                          best_hdr.type, moved_name, best_hdr.name_length,
                                          mvcn, ext_ref, ext_inst);
                inserted_moved = true;
            }
            if (err == NTFS_OK) {
                err = append_al_entry_dyn(&al_buf, &al_len, &al_cap,
                                          ahdr.type, aname, ahdr.name_length,
                                          avcn, base_ref, ahdr.instance);
            }
        }
        if (err == NTFS_OK && !inserted_moved) {
            err = append_al_entry_dyn(&al_buf, &al_len, &al_cap,
                                      best_hdr.type, moved_name, best_hdr.name_length,
                                      mvcn, ext_ref, ext_inst);
        }
    }

    ntfs_runlist_t old_al_rl;
    ntfs_runlist_t new_al_rl;
    ntfs_runlist_init(&old_al_rl);
    ntfs_runlist_init(&new_al_rl);

    if (err == NTFS_OK) {
        err = write_attr_list_to_base_frs(vol, work_frs, frs_size, al_buf, al_len,
                                          &old_al_rl, &new_al_rl);
    }
    free(al_buf);
    if (err != NTFS_OK) {
        (void)ntfs_mft_free_record(vol, ext_no);
        free(work_frs);
        return err;
    }

    err = ntfs_mft_write_record(vol, base_mft_no, work_frs);
    if (err != NTFS_OK) {
        if (vol->alloc != NULL && new_al_rl.count > 0u) {
            (void)ntfs_free_clusters(vol->alloc, &new_al_rl);
        }
        ntfs_runlist_free(&new_al_rl);
        ntfs_runlist_free(&old_al_rl);
        (void)ntfs_mft_free_record(vol, ext_no);
        free(work_frs);
        return err;
    }

    if (vol->alloc != NULL && old_al_rl.count > 0u) {
        (void)ntfs_free_clusters(vol->alloc, &old_al_rl);
    }
    ntfs_runlist_free(&new_al_rl);
    ntfs_runlist_free(&old_al_rl);

    memcpy(base_frs, work_frs, frs_size);
    free(work_frs);
    return NTFS_OK;
}
