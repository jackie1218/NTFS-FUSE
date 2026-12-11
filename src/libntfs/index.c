/*
 * index.c - NTFS B+ Tree Index Engine ($I30 directories & view indexes)
 *
 * Implements $INDEX_ROOT (0x90), $INDEX_ALLOCATION (0xA0), and $BITMAP (0xB0)
 * per docs/spec/ntfs-core.md Section 4 & Section 5.3.
 */

#include "ntfs/index.h"

#include "ntfs/alloc.h"
#include "ntfs/attr.h"
#include "ntfs/cache.h"
#include "ntfs/endian.h"
#include "ntfs/mft.h"
#include "ntfs/name.h"
#include "ntfs/runlist.h"
#include "ntfs/usa.h"
#include "ntfs/volume.h"

#include <stdlib.h>
#include <string.h>

/* "$I30" in UTF-16LE (4 code units) */
static const uint8_t NTFS_IDX_NAME_I30[8] = {
    '$', 0, 'I', 0, '3', 0, '0', 0
};

/* ==========================================================================
 * Header & Entry Parsers + VCN Helpers
 * ========================================================================== */

static ntfs_err_t parse_index_hdr(const uint8_t *buf, size_t avail,
                                  ntfs_index_hdr_t *out) {
    if (!buf || !out || avail < 16u) {
        return NTFS_ERR_INVAL;
    }
    uint32_t entries_off = ntfs_le32(buf + 0x00);
    uint32_t idx_len     = ntfs_le32(buf + 0x04);
    uint32_t alloc_size  = ntfs_le32(buf + 0x08);
    uint8_t  flags       = buf[0x0C];

    if (entries_off < 16u || (entries_off & 7u) != 0u) {
        return NTFS_ERR_CORRUPT;
    }
    if (idx_len < entries_off || idx_len > alloc_size) {
        return NTFS_ERR_CORRUPT;
    }
    if ((size_t)idx_len > avail) {
        return NTFS_ERR_CORRUPT;
    }

    out->entries_offset = entries_off;
    out->index_length   = idx_len;
    out->allocated_size = alloc_size;
    out->flags          = flags;
    return NTFS_OK;
}

static void write_index_hdr(uint8_t *buf, const ntfs_index_hdr_t *hdr) {
    ntfs_put_le32(buf + 0x00, hdr->entries_offset);
    ntfs_put_le32(buf + 0x04, hdr->index_length);
    ntfs_put_le32(buf + 0x08, hdr->allocated_size);
    buf[0x0C] = hdr->flags;
    buf[0x0D] = 0;
    buf[0x0E] = 0;
    buf[0x0F] = 0;
}

ntfs_err_t ntfs_index_root_parse(const uint8_t *buf, size_t len,
                                 ntfs_index_root_t *out) {
    if (!buf || !out || len < 32u) {
        return NTFS_ERR_INVAL;
    }

    uint32_t attr_type      = ntfs_le32(buf + 0x00);
    uint32_t collation_rule = ntfs_le32(buf + 0x04);
    uint32_t blk_size       = ntfs_le32(buf + 0x08);
    int8_t   cpib           = (int8_t)buf[0x0C];

    if (blk_size < 512u || blk_size > 65536u || !NTFS_IS_POW2(blk_size)) {
        return NTFS_ERR_CORRUPT;
    }

    ntfs_index_hdr_t hdr;
    ntfs_err_t err = parse_index_hdr(buf + 0x10, len - 0x10u, &hdr);
    if (err != NTFS_OK) {
        return err;
    }

    out->attr_type                = attr_type;
    out->collation_rule           = collation_rule;
    out->index_block_size         = blk_size;
    out->clusters_per_index_block = cpib;
    out->header                   = hdr;
    return NTFS_OK;
}

ntfs_err_t ntfs_index_block_parse(const uint8_t *buf, size_t len,
                                  ntfs_index_block_hdr_t *out) {
    if (!buf || !out || len < NTFS_INDX_HDR_MIN_SIZE) {
        return NTFS_ERR_INVAL;
    }

    uint32_t magic = ntfs_le32(buf + 0x00);
    if (magic != NTFS_INDX_MAGIC) {
        return NTFS_ERR_CORRUPT;
    }

    uint16_t usa_off = ntfs_le16(buf + 0x04);
    uint16_t usa_cnt = ntfs_le16(buf + 0x06);
    ntfs_lsn_t lsn   = ntfs_sle64(buf + 0x08);
    ntfs_vcn_t vcn   = ntfs_sle64(buf + 0x10);

    ntfs_index_hdr_t hdr;
    ntfs_err_t err = parse_index_hdr(buf + 0x18, len - 0x18u, &hdr);
    if (err != NTFS_OK) {
        return err;
    }
    if ((size_t)hdr.allocated_size > len - 0x18u) {
        return NTFS_ERR_CORRUPT;
    }
    size_t usa_end = (size_t)usa_off + (size_t)usa_cnt * 2u;
    if (usa_off < NTFS_INDX_HDR_MIN_SIZE || usa_end > len ||
        0x18u + (size_t)hdr.entries_offset < usa_end) {
        return NTFS_ERR_CORRUPT;
    }

    out->magic      = magic;
    out->usa_offset = usa_off;
    out->usa_count  = usa_cnt;
    out->lsn        = lsn;
    out->vcn        = vcn;
    out->header     = hdr;
    return NTFS_OK;
}

ntfs_err_t ntfs_index_entry_parse(const uint8_t *buf, size_t avail,
                                  ntfs_index_entry_t *out) {
    if (!buf || !out || avail < 16u) {
        return NTFS_ERR_CORRUPT;
    }

    uint16_t length     = ntfs_le16(buf + 0x08);
    uint16_t key_length = ntfs_le16(buf + 0x0A);
    uint16_t flags      = ntfs_le16(buf + 0x0C);

    if (length < 16u || (length & 7u) != 0u || (size_t)length > avail) {
        return NTFS_ERR_CORRUPT;
    }

    size_t subnode_extra = (flags & NTFS_IE_NODE) ? 8u : 0u;
    if ((flags & NTFS_IE_END) != 0u) {
        if ((size_t)length < 16u + subnode_extra) {
            return NTFS_ERR_CORRUPT;
        }
        out->indexed_file = 0;
        out->data_offset  = 0;
        out->data_length  = 0;
        out->length       = length;
        out->key_length   = 0;
        out->flags        = flags;
        out->key          = NULL;
        out->subnode_vcn  = (flags & NTFS_IE_NODE) ? ntfs_sle64(buf + length - 8u) : 0;
        return NTFS_OK;
    }

    if (16u + (size_t)key_length + subnode_extra > (size_t)length) {
        return NTFS_ERR_CORRUPT;
    }

    out->indexed_file = ntfs_le64(buf + 0x00);
    out->data_offset  = ntfs_le16(buf + 0x00);
    out->data_length  = ntfs_le16(buf + 0x02);
    out->length       = length;
    out->key_length   = key_length;
    out->flags        = flags;
    out->key          = buf + 16u;
    out->subnode_vcn  = (flags & NTFS_IE_NODE) ? ntfs_sle64(buf + length - 8u) : 0;
    return NTFS_OK;
}

static uint64_t index_vcn_unit_for_block(const ntfs_volume_t *vol, uint32_t block_size) {
    if (!vol) {
        return 512u;
    }
    if (block_size >= vol->boot.bytes_per_cluster && vol->boot.bytes_per_cluster > 0u) {
        return (uint64_t)vol->boot.bytes_per_cluster;
    }
    return 512u;
}

static uint64_t idx_vcn_to_offset(const ntfs_volume_t *vol, uint32_t block_size, ntfs_vcn_t vcn) {
    if (vcn < 0) {
        return 0;
    }
    uint64_t unit = index_vcn_unit_for_block(vol, block_size);
    uint64_t off  = 0;
    if (!ntfs_mul_u64((uint64_t)vcn, unit, &off)) {
        return UINT64_MAX;
    }
    return off;
}

static ntfs_vcn_t idx_offset_to_vcn(const ntfs_volume_t *vol, uint32_t block_size,
                                    uint64_t byte_offset) {
    uint64_t unit = index_vcn_unit_for_block(vol, block_size);
    if (unit == 0) {
        return 0;
    }
    return (ntfs_vcn_t)(byte_offset / unit);
}

uint64_t ntfs_index_vcn_to_offset(const ntfs_volume_t *vol, ntfs_vcn_t vcn) {
    uint32_t bsz = vol ? vol->boot.index_block_size : 4096u;
    return idx_vcn_to_offset(vol, bsz, vcn);
}

ntfs_vcn_t ntfs_index_offset_to_vcn(const ntfs_volume_t *vol, uint64_t byte_offset) {
    uint32_t bsz = vol ? vol->boot.index_block_size : 4096u;
    return idx_offset_to_vcn(vol, bsz, byte_offset);
}

/* ==========================================================================
 * Collation Engine
 * ========================================================================== */

static int collate_keys(const ntfs_volume_t *vol, uint32_t rule,
                        const uint8_t *a, size_t a_len,
                        const uint8_t *b, size_t b_len) {
    switch (rule) {
    case NTFS_COLLATION_FILENAME: {
        if (a_len < 0x42u || b_len < 0x42u) {
            size_t m = a_len < b_len ? a_len : b_len;
            int c = (m > 0) ? memcmp(a, b, m) : 0;
            if (c != 0) {
                return c < 0 ? -1 : 1;
            }
            return (a_len < b_len) ? -1 : (a_len > b_len ? 1 : 0);
        }
        size_t na = a[0x40];
        size_t nb = b[0x40];
        if (0x42u + na * 2u > a_len) {
            na = (a_len - 0x42u) / 2u;
        }
        if (0x42u + nb * 2u > b_len) {
            nb = (b_len - 0x42u) / 2u;
        }
        return ntfs_collate_filename(&vol->upcase, a + 0x42, na, b + 0x42, nb);
    }

    case NTFS_COLLATION_UNICODE_STRING: {
        size_t na = a_len / 2u;
        size_t nb = b_len / 2u;
        return ntfs_collate_filename(&vol->upcase, a, na, b, nb);
    }

    case NTFS_COLLATION_NTOFS_ULONG: {
        if (a_len < 4u || b_len < 4u) {
            return (a_len < b_len) ? -1 : (a_len > b_len ? 1 : 0);
        }
        uint32_t va = ntfs_le32(a);
        uint32_t vb = ntfs_le32(b);
        return (va < vb) ? -1 : (va > vb ? 1 : 0);
    }

    case NTFS_COLLATION_NTOFS_SECURITY_HASH: {
        if (a_len < 4u || b_len < 4u) {
            return (a_len < b_len) ? -1 : (a_len > b_len ? 1 : 0);
        }
        uint32_t ha = ntfs_le32(a);
        uint32_t hb = ntfs_le32(b);
        if (ha != hb) {
            return (ha < hb) ? -1 : 1;
        }
        if (a_len >= 8u && b_len >= 8u) {
            uint32_t sa = ntfs_le32(a + 4u);
            uint32_t sb = ntfs_le32(b + 4u);
            if (sa != sb) {
                return (sa < sb) ? -1 : 1;
            }
        }
        return 0;
    }

    case NTFS_COLLATION_NTOFS_ULONGS: {
        size_t wa = a_len / 4u;
        size_t wb = b_len / 4u;
        size_t n  = wa < wb ? wa : wb;
        for (size_t i = 0; i < n; ++i) {
            uint32_t va = ntfs_le32(a + i * 4u);
            uint32_t vb = ntfs_le32(b + i * 4u);
            if (va != vb) {
                return (va < vb) ? -1 : 1;
            }
        }
        if (a_len != b_len) {
            return (a_len < b_len) ? -1 : 1;
        }
        return 0;
    }

    case NTFS_COLLATION_BINARY:
    case NTFS_COLLATION_NTOFS_SID:
    default: {
        size_t m = a_len < b_len ? a_len : b_len;
        int c = (m > 0) ? memcmp(a, b, m) : 0;
        if (c != 0) {
            return c < 0 ? -1 : 1;
        }
        return (a_len < b_len) ? -1 : (a_len > b_len ? 1 : 0);
    }
    }
}

/* ==========================================================================
 * Internal Index Context & Low-Level I/O Helpers
 * ========================================================================== */

typedef struct idx_ctx {
    ntfs_volume_t     *vol;
    ntfs_mft_no_t      mft_no;
    const uint8_t     *idx_name;
    uint8_t            idx_name_len;
    bool               is_i30;
    uint32_t           collation_rule;
    uint32_t           block_size;
    uint8_t           *frs;
    size_t             frs_size;
    ntfs_mft_no_t      root_mft_no;   /* MFT record holding $INDEX_ROOT (base or extension) */
    uint8_t           *root_frs;      /* Points to frs when root_mft_no == mft_no, else owned copy */
    size_t             root_attr_off;
    ntfs_attr_hdr_t    root_attr_hdr;
    ntfs_index_root_t  root;
    bool               has_alloc;
    ntfs_attr_handle_t alloc_attr;
    bool               has_bitmap;
    ntfs_attr_handle_t bitmap_attr;
} idx_ctx_t;

static bool is_i30_name(const uint8_t *name, uint8_t len) {
    return len == 4u && name != NULL && memcmp(name, NTFS_IDX_NAME_I30, 8u) == 0;
}

static void idx_ctx_close(idx_ctx_t *ctx) {
    if (!ctx) {
        return;
    }
    if (ctx->has_alloc) {
        ntfs_attr_close(&ctx->alloc_attr);
        ctx->has_alloc = false;
    }
    if (ctx->has_bitmap) {
        ntfs_attr_close(&ctx->bitmap_attr);
        ctx->has_bitmap = false;
    }
    if (ctx->root_frs && ctx->root_frs != ctx->frs) {
        free(ctx->root_frs);
    }
    ctx->root_frs = NULL;
    free(ctx->frs);
    ctx->frs = NULL;
}

/*
 * Locate $INDEX_ROOT (idx_name) in base FRS or in an extension FRS via $ATTRIBUTE_LIST.
 * Sets ctx->root_mft_no, ctx->root_frs, ctx->root_attr_hdr, and ctx->root_attr_off.
 */
static ntfs_err_t idx_locate_index_root(idx_ctx_t *ctx) {
    if (ctx->root_frs && ctx->root_frs != ctx->frs) {
        free(ctx->root_frs);
    }
    ctx->root_frs    = ctx->frs;
    ctx->root_mft_no = ctx->mft_no;

    ntfs_err_t err = ntfs_frs_find_attr(ctx->frs, ctx->frs_size, NTFS_AT_INDEX_ROOT,
                                        ctx->idx_name, ctx->idx_name_len,
                                        &ctx->root_attr_hdr, &ctx->root_attr_off);
    if (err == NTFS_OK) {
        return NTFS_OK;
    }

    /* Fall back to $ATTRIBUTE_LIST if $INDEX_ROOT spilled to an extension FRS */
    ntfs_attr_handle_t al_h;
    if (ntfs_attr_open(ctx->vol, ctx->mft_no, NTFS_AT_ATTRIBUTE_LIST, NULL, 0, &al_h) != NTFS_OK) {
        return err;
    }
    if (al_h.data_size == 0u || al_h.data_size > 262144u) {
        ntfs_attr_close(&al_h);
        return err;
    }
    uint8_t *al_buf = (uint8_t *)malloc((size_t)al_h.data_size);
    if (!al_buf) {
        ntfs_attr_close(&al_h);
        return NTFS_ERR_NOMEM;
    }
    size_t got = 0;
    ntfs_err_t rerr = ntfs_attr_pread(&al_h, al_buf, (size_t)al_h.data_size, 0, &got);
    ntfs_attr_close(&al_h);
    if (rerr != NTFS_OK) {
        free(al_buf);
        return rerr;
    }

    size_t name_bytes = (size_t)ctx->idx_name_len * 2u;
    size_t pos = 0;
    while (pos + 26u <= got) {
        uint32_t etype = ntfs_le32(al_buf + pos + 0x00);
        uint16_t elen  = ntfs_le16(al_buf + pos + 0x04);
        uint8_t  enlen = al_buf[pos + 0x06];
        uint8_t  enoff = al_buf[pos + 0x07];
        ntfs_mft_ref_t eref = ntfs_le64(al_buf + pos + 0x10);
        if (elen < 26u || (elen & 7u) != 0u || pos + elen > got) {
            break;
        }
        bool name_eq = (enlen == ctx->idx_name_len) &&
                       (enlen == 0u ||
                        (ntfs_range_ok(enoff, name_bytes, elen) &&
                         memcmp(al_buf + pos + enoff, ctx->idx_name, name_bytes) == 0));
        if (etype == NTFS_AT_INDEX_ROOT && name_eq) {
            ntfs_mft_no_t ext_no = NTFS_MFT_NO(eref);
            if (ext_no != ctx->mft_no) {
                uint8_t *efrs = (uint8_t *)malloc(ctx->frs_size);
                if (!efrs) {
                    free(al_buf);
                    return NTFS_ERR_NOMEM;
                }
                rerr = ntfs_mft_read_record(ctx->vol, ext_no, efrs);
                if (rerr == NTFS_OK) {
                    rerr = ntfs_frs_find_attr(efrs, ctx->frs_size, NTFS_AT_INDEX_ROOT,
                                              ctx->idx_name, ctx->idx_name_len,
                                              &ctx->root_attr_hdr, &ctx->root_attr_off);
                }
                if (rerr == NTFS_OK) {
                    ctx->root_mft_no = ext_no;
                    ctx->root_frs    = efrs;
                    free(al_buf);
                    return NTFS_OK;
                }
                free(efrs);
            }
        }
        pos += elen;
    }

    free(al_buf);
    return err;
}

static ntfs_err_t idx_ctx_open(ntfs_volume_t *vol, ntfs_mft_no_t mft_no,
                               const uint8_t *idx_name, uint8_t idx_name_len,
                               idx_ctx_t *ctx) {
    memset(ctx, 0, sizeof(*ctx));
    ctx->vol          = vol;
    ctx->mft_no       = mft_no;
    ctx->idx_name     = idx_name;
    ctx->idx_name_len = idx_name_len;
    ctx->is_i30       = is_i30_name(idx_name, idx_name_len);
    ctx->frs_size     = vol->boot.mft_record_size;

    ctx->frs = (uint8_t *)malloc(ctx->frs_size);
    if (!ctx->frs) {
        return NTFS_ERR_NOMEM;
    }

    ntfs_err_t err = ntfs_mft_read_record(vol, mft_no, ctx->frs);
    if (err != NTFS_OK) {
        idx_ctx_close(ctx);
        return err;
    }

    err = idx_locate_index_root(ctx);
    if (err != NTFS_OK) {
        idx_ctx_close(ctx);
        return err;
    }
    if (ctx->root_attr_hdr.non_resident != 0u) {
        idx_ctx_close(ctx);
        return NTFS_ERR_CORRUPT;
    }

    size_t val_off = ctx->root_attr_off + ctx->root_attr_hdr.value_offset;
    size_t val_len = ctx->root_attr_hdr.value_length;
    if (!ntfs_range_ok(val_off, val_len, ctx->frs_size)) {
        idx_ctx_close(ctx);
        return NTFS_ERR_CORRUPT;
    }

    err = ntfs_index_root_parse(ctx->root_frs + val_off, val_len, &ctx->root);
    if (err != NTFS_OK) {
        idx_ctx_close(ctx);
        return err;
    }

    ctx->collation_rule = ctx->root.collation_rule;
    ctx->block_size     = ctx->root.index_block_size;

    if ((ctx->root.header.flags & NTFS_INDEX_LARGE) != 0u) {
        err = ntfs_attr_open(vol, mft_no, NTFS_AT_INDEX_ALLOCATION,
                             idx_name, idx_name_len, &ctx->alloc_attr);
        if (err != NTFS_OK) {
            idx_ctx_close(ctx);
            return err;
        }
        ctx->has_alloc = true;

        err = ntfs_attr_open(vol, mft_no, NTFS_AT_BITMAP,
                             idx_name, idx_name_len, &ctx->bitmap_attr);
        if (err == NTFS_OK) {
            ctx->has_bitmap = true;
        }
    }

    return NTFS_OK;
}

static bool idx_dir_has_cs_flag(const idx_ctx_t *ctx) {
    ntfs_attr_hdr_t si_hdr;
    size_t si_off = 0;
    if (ntfs_frs_find_attr(ctx->frs, ctx->frs_size, NTFS_AT_STANDARD_INFORMATION,
                           NULL, 0, &si_hdr, &si_off) != NTFS_OK) {
        return false;
    }
    if (si_hdr.non_resident != 0u) {
        return false;
    }
    size_t val_off = si_off + si_hdr.value_offset;
    if (!ntfs_range_ok(val_off, si_hdr.value_length, ctx->frs_size)) {
        return false;
    }
    ntfs_std_info_t si;
    if (ntfs_std_info_parse(ctx->frs + val_off, si_hdr.value_length, &si) != NTFS_OK) {
        return false;
    }
    return (si.dir_flags & NTFS_FILE_CS_FLAG_CASE_SENSITIVE_DIR) != 0u;
}

static bool idx_effective_cs(const idx_ctx_t *ctx, bool caller_cs) {
    if (caller_cs) {
        return true;
    }
    if (ctx->vol->opts.case_mode == NTFS_CASE_ALWAYS) {
        return true;
    }
    if (ctx->vol->opts.case_mode == NTFS_CASE_NEVER) {
        return false;
    }
    return idx_dir_has_cs_flag(ctx);
}

static ntfs_err_t idx_read_block(idx_ctx_t *ctx, ntfs_vcn_t vcn, uint8_t *out_buf,
                                 ntfs_index_block_hdr_t *out_hdr) {
    if (!ctx->has_alloc || vcn < 0) {
        return NTFS_ERR_CORRUPT;
    }

    /* Check INDX cache for $I30 */
    if (ctx->is_i30 && ctx->vol->indx_cache != NULL) {
        if (ntfs_indx_cache_get(ctx->vol->indx_cache, ctx->mft_no, vcn, out_buf)) {
            ntfs_err_t perr = ntfs_index_block_parse(out_buf, ctx->block_size, out_hdr);
            if (perr == NTFS_OK && out_hdr->vcn == vcn) {
                return NTFS_OK;
            }
        }
    }

    uint64_t byte_off = idx_vcn_to_offset(ctx->vol, ctx->block_size, vcn);
    if (byte_off == UINT64_MAX) {
        return NTFS_ERR_CORRUPT;
    }

    /* Validate bitmap bit if bitmap exists */
    if (ctx->has_bitmap) {
        uint64_t blk_idx  = byte_off / ctx->block_size;
        uint64_t bm_byte  = blk_idx / 8u;
        uint8_t  bit_mask = (uint8_t)(1u << (blk_idx & 7u));
        uint8_t  bval     = 0;
        size_t   nread    = 0;
        if (bm_byte >= ctx->bitmap_attr.data_size) {
            return NTFS_ERR_CORRUPT;
        }
        ntfs_err_t berr = ntfs_attr_pread(&ctx->bitmap_attr, &bval, 1u, bm_byte, &nread);
        if (berr != NTFS_OK || nread != 1u || (bval & bit_mask) == 0u) {
            return NTFS_ERR_CORRUPT;
        }
    }

    size_t nread = 0;
    ntfs_err_t err = ntfs_attr_pread(&ctx->alloc_attr, out_buf, ctx->block_size,
                                     byte_off, &nread);
    if (err != NTFS_OK) {
        return err;
    }
    if (nread != ctx->block_size) {
        return NTFS_ERR_CORRUPT;
    }

    err = ntfs_usa_unfixup(out_buf, ctx->block_size, NTFS_INDX_HDR_MIN_SIZE, NULL);
    if (err != NTFS_OK) {
        return err;
    }

    err = ntfs_index_block_parse(out_buf, ctx->block_size, out_hdr);
    if (err != NTFS_OK) {
        return err;
    }
    if (out_hdr->vcn != vcn) {
        return NTFS_ERR_CORRUPT;
    }

    if (ctx->is_i30 && ctx->vol->indx_cache != NULL) {
        (void)ntfs_indx_cache_put(ctx->vol->indx_cache, ctx->mft_no, vcn,
                                  out_buf, false, out_hdr->lsn);
    }

    return NTFS_OK;
}

static ntfs_err_t idx_write_block(idx_ctx_t *ctx, ntfs_vcn_t vcn, const uint8_t *buf) {
    if (!ctx->has_alloc || vcn < 0) {
        return NTFS_ERR_CORRUPT;
    }

    uint64_t byte_off = idx_vcn_to_offset(ctx->vol, ctx->block_size, vcn);
    if (byte_off == UINT64_MAX) {
        return NTFS_ERR_CORRUPT;
    }

    uint8_t *wbuf = (uint8_t *)malloc(ctx->block_size);
    if (!wbuf) {
        return NTFS_ERR_NOMEM;
    }
    memcpy(wbuf, buf, ctx->block_size);

    ntfs_err_t err = ntfs_usa_fixup(wbuf, ctx->block_size, NTFS_INDX_HDR_MIN_SIZE);
    if (err != NTFS_OK) {
        free(wbuf);
        return err;
    }

    size_t nwritten = 0;
    err = ntfs_attr_pwrite(&ctx->alloc_attr, wbuf, ctx->block_size, byte_off, &nwritten);
    if (err != NTFS_OK) {
        free(wbuf);
        return err;
    }
    if (nwritten != ctx->block_size) {
        free(wbuf);
        return NTFS_ERR_IO;
    }

    if (ctx->is_i30 && ctx->vol->indx_cache != NULL) {
        /* Unfixup wbuf so cached copy retains the incremented USN */
        if (ntfs_usa_unfixup(wbuf, ctx->block_size, NTFS_INDX_HDR_MIN_SIZE, NULL) == NTFS_OK) {
            ntfs_lsn_t lsn = ntfs_sle64(wbuf + 0x08);
            (void)ntfs_indx_cache_put(ctx->vol->indx_cache, ctx->mft_no, vcn,
                                      wbuf, false, lsn);
        } else {
            ntfs_indx_cache_invalidate_dir(ctx->vol->indx_cache, ctx->mft_no);
        }
    }

    free(wbuf);
    return NTFS_OK;
}

/* Initialize a blank unfixed-up INDX block buffer at vcn. */
static void idx_init_block_buf(uint8_t *buf, uint32_t block_size, ntfs_vcn_t vcn) {
    memset(buf, 0, block_size);
    uint16_t usa_off     = 0x28u;
    uint16_t usa_cnt     = (uint16_t)(1u + block_size / NTFS_USA_STRIDE);
    uint32_t entries_off = (uint32_t)NTFS_ALIGN8((uint32_t)(usa_off + usa_cnt * 2u)) - 0x18u;

    ntfs_put_le32(buf + 0x00, NTFS_INDX_MAGIC);
    ntfs_put_le16(buf + 0x04, usa_off);
    ntfs_put_le16(buf + 0x06, usa_cnt);
    ntfs_put_sle64(buf + 0x08, 0);
    ntfs_put_sle64(buf + 0x10, vcn);

    /* Initial USN = 1 */
    ntfs_put_le16(buf + usa_off, 1u);

    /* Write INDEX_ENTRY_END (16 bytes) at 0x18 + entries_off */
    uint8_t *end_ent = buf + 0x18u + entries_off;
    ntfs_put_le16(end_ent + 0x08, 16u);
    ntfs_put_le16(end_ent + 0x0A, 0u);
    ntfs_put_le16(end_ent + 0x0C, NTFS_IE_END);

    ntfs_index_hdr_t hdr;
    hdr.entries_offset = entries_off;
    hdr.index_length   = entries_off + 16u;
    hdr.allocated_size = block_size - 0x18u;
    hdr.flags          = 0u;
    write_index_hdr(buf + 0x18u, &hdr);
}

/* Reload FRS & root_attr metadata after modifying FRS or non-resident attributes. */
static ntfs_err_t idx_ctx_refresh(idx_ctx_t *ctx) {
    ntfs_err_t err = ntfs_mft_read_record(ctx->vol, ctx->mft_no, ctx->frs);
    if (err != NTFS_OK) {
        return err;
    }
    err = idx_locate_index_root(ctx);
    if (err != NTFS_OK) {
        return err;
    }
    size_t val_off = ctx->root_attr_off + ctx->root_attr_hdr.value_offset;
    err = ntfs_index_root_parse(ctx->root_frs + val_off, ctx->root_attr_hdr.value_length,
                                &ctx->root);
    if (err != NTFS_OK) {
        return err;
    }

    if (ctx->has_alloc) {
        ntfs_attr_close(&ctx->alloc_attr);
        ctx->has_alloc = false;
    }
    if (ctx->has_bitmap) {
        ntfs_attr_close(&ctx->bitmap_attr);
        ctx->has_bitmap = false;
    }
    if ((ctx->root.header.flags & NTFS_INDEX_LARGE) != 0u) {
        if (ntfs_attr_open(ctx->vol, ctx->mft_no, NTFS_AT_INDEX_ALLOCATION,
                           ctx->idx_name, ctx->idx_name_len, &ctx->alloc_attr) == NTFS_OK) {
            ctx->has_alloc = true;
        }
        if (ntfs_attr_open(ctx->vol, ctx->mft_no, NTFS_AT_BITMAP,
                           ctx->idx_name, ctx->idx_name_len, &ctx->bitmap_attr) == NTFS_OK) {
            ctx->has_bitmap = true;
        }
    }
    return NTFS_OK;
}

/* Helper: add or update an $ATTRIBUTE_LIST entry in FRS if $ATTRIBUTE_LIST exists. */
static ntfs_err_t idx_al_register_attr(idx_ctx_t *ctx, uint8_t *frs, uint32_t type,
                                       uint16_t instance, ntfs_mft_ref_t target_ref) {
    ntfs_attr_hdr_t al_hdr;
    size_t al_off = 0;
    if (ntfs_frs_find_attr(frs, ctx->frs_size, NTFS_AT_ATTRIBUTE_LIST, NULL, 0,
                           &al_hdr, &al_off) != NTFS_OK) {
        return NTFS_OK; /* No $ATTRIBUTE_LIST on this directory */
    }

    size_t name_bytes = (size_t)ctx->idx_name_len * 2u;
    size_t new_elen   = NTFS_ALIGN8(26u + name_bytes);
    uint8_t new_ent[64];
    if (new_elen > sizeof(new_ent)) {
        return NTFS_ERR_NAMETOOLONG;
    }
    memset(new_ent, 0, new_elen);
    ntfs_put_le32(new_ent + 0x00, type);
    ntfs_put_le16(new_ent + 0x04, (uint16_t)new_elen);
    new_ent[0x06] = ctx->idx_name_len;
    new_ent[0x07] = 26u;
    ntfs_put_sle64(new_ent + 0x08, 0);
    ntfs_put_le64(new_ent + 0x10, target_ref);
    ntfs_put_le16(new_ent + 0x18, instance);
    if (name_bytes > 0) {
        memcpy(new_ent + 26u, ctx->idx_name, name_bytes);
    }

    bool al_nr = (al_hdr.non_resident != 0u);
    uint8_t *al_buf = NULL;
    size_t   al_len = 0;
    if (!al_nr) {
        size_t voff = al_off + al_hdr.value_offset;
        if (!ntfs_range_ok(voff, al_hdr.value_length, ctx->frs_size)) {
            return NTFS_ERR_CORRUPT;
        }
        al_len = al_hdr.value_length;
        al_buf = (uint8_t *)malloc(al_len + new_elen);
        if (!al_buf) {
            return NTFS_ERR_NOMEM;
        }
        memcpy(al_buf, frs + voff, al_len);
    } else {
        ntfs_attr_handle_t al_h;
        ntfs_err_t err = ntfs_attr_open(ctx->vol, ctx->mft_no, NTFS_AT_ATTRIBUTE_LIST,
                                        NULL, 0, &al_h);
        if (err != NTFS_OK) {
            return err;
        }
        al_len = (size_t)al_h.data_size;
        al_buf = (uint8_t *)malloc(al_len + new_elen);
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

    /* Rebuild AL replacing any existing matching (type, idx_name, lowest_vcn==0) entry */
    uint8_t *out_al = (uint8_t *)malloc(al_len + new_elen);
    if (!out_al) {
        free(al_buf);
        return NTFS_ERR_NOMEM;
    }
    size_t out_len  = 0;
    bool   inserted = false;
    size_t pos      = 0;
    while (pos + 26u <= al_len) {
        uint32_t etype = ntfs_le32(al_buf + pos + 0x00);
        uint16_t elen  = ntfs_le16(al_buf + pos + 0x04);
        uint8_t  enlen = al_buf[pos + 0x06];
        uint8_t  enoff = al_buf[pos + 0x07];
        ntfs_vcn_t elv = ntfs_sle64(al_buf + pos + 0x08);
        if (elen < 26u || (elen & 7u) != 0u || pos + elen > al_len) {
            break;
        }
        bool name_eq = (enlen == ctx->idx_name_len) &&
                       (enlen == 0u ||
                        (ntfs_range_ok(enoff, name_bytes, elen) &&
                         memcmp(al_buf + pos + enoff, ctx->idx_name, name_bytes) == 0));
        if (etype == type && name_eq && elv == 0) {
            pos += elen;
            continue;
        }
        bool comes_after = (etype > type);
        if (!comes_after && etype == type && ctx->idx_name_len > 0u) {
            if (enlen > 0u && ntfs_range_ok(enoff, (size_t)enlen * 2u, elen)) {
                int ncmp = ntfs_upcase_cmp_utf16le(&ctx->vol->upcase,
                                                   al_buf + pos + enoff, enlen,
                                                   ctx->idx_name, ctx->idx_name_len);
                if (ncmp > 0) {
                    comes_after = true;
                }
            }
        }
        if (!inserted && comes_after) {
            memcpy(out_al + out_len, new_ent, new_elen);
            out_len += new_elen;
            inserted = true;
        }
        memcpy(out_al + out_len, al_buf + pos, elen);
        out_len += elen;
        pos += elen;
    }
    if (!inserted) {
        memcpy(out_al + out_len, new_ent, new_elen);
        out_len += new_elen;
    }
    free(al_buf);

    ntfs_err_t err = NTFS_OK;
    if (!al_nr) {
        (void)ntfs_frs_delete_attr_at(frs, ctx->frs_size, al_off);
        err = ntfs_frs_insert_resident_attr(frs, ctx->frs_size, NTFS_AT_ATTRIBUTE_LIST,
                                            NULL, 0, 0u, out_al, out_len);
    } else {
        ntfs_attr_handle_t al_h;
        err = ntfs_attr_open(ctx->vol, ctx->mft_no, NTFS_AT_ATTRIBUTE_LIST, NULL, 0, &al_h);
        if (err == NTFS_OK) {
            size_t nw = 0;
            err = ntfs_attr_pwrite(&al_h, out_al, out_len, 0, &nw);
            if (err == NTFS_OK && al_h.data_size > out_len) {
                err = ntfs_attr_truncate(&al_h, out_len);
            }
            ntfs_attr_close(&al_h);
        }
    }
    free(out_al);
    return err;
}

/* Write a new $INDEX_ROOT value into its FRS (base or extension). Returns NTFS_ERR_NOSPC if it doesn't fit. */
static ntfs_err_t idx_write_root_value(idx_ctx_t *ctx, const uint8_t *new_root,
                                       size_t new_root_len) {
    /* Re-read latest base FRS & locate $INDEX_ROOT (base or extension) so we never clobber mapping pairs */
    ntfs_err_t err = ntfs_mft_read_record(ctx->vol, ctx->mft_no, ctx->frs);
    if (err != NTFS_OK) {
        return err;
    }
    err = idx_locate_index_root(ctx);
    if (err != NTFS_OK) {
        return err;
    }

    ntfs_mft_hdr_t mhdr;
    err = ntfs_mft_parse_hdr(ctx->root_frs, ctx->frs_size, &mhdr);
    if (err != NTFS_OK) {
        return err;
    }

    size_t new_attr_hdr_len = NTFS_ALIGN8(24u + (size_t)ctx->idx_name_len * 2u);
    size_t new_attr_len     = NTFS_ALIGN8(new_attr_hdr_len + new_root_len);
    size_t old_attr_len     = ctx->root_attr_hdr.length;

    if (new_attr_len > old_attr_len) {
        size_t grow = new_attr_len - old_attr_len;
        if ((size_t)mhdr.bytes_in_use + grow > (size_t)mhdr.bytes_allocated) {
            return NTFS_ERR_NOSPC;
        }
    }

    uint8_t *tmp_frs = (uint8_t *)malloc(ctx->frs_size);
    if (!tmp_frs) {
        return NTFS_ERR_NOMEM;
    }
    memcpy(tmp_frs, ctx->root_frs, ctx->frs_size);

    uint16_t orig_inst = ctx->root_attr_hdr.instance;

    err = ntfs_frs_delete_attr_at(tmp_frs, ctx->frs_size, ctx->root_attr_off);
    if (err != NTFS_OK) {
        free(tmp_frs);
        return err;
    }

    err = ntfs_frs_insert_resident_attr(tmp_frs, ctx->frs_size,
                                        NTFS_AT_INDEX_ROOT,
                                        ctx->idx_name, ctx->idx_name_len,
                                        0u, new_root, new_root_len);
    if (err != NTFS_OK) {
        free(tmp_frs);
        return err;
    }

    /* Preserve original instance tag on $INDEX_ROOT so any $ATTRIBUTE_LIST stays in sync */
    ntfs_attr_hdr_t new_ir_hdr;
    size_t new_ir_off = 0;
    if (ntfs_frs_find_attr(tmp_frs, ctx->frs_size, NTFS_AT_INDEX_ROOT,
                           ctx->idx_name, ctx->idx_name_len,
                           &new_ir_hdr, &new_ir_off) == NTFS_OK) {
        ntfs_put_le16(tmp_frs + new_ir_off + 0x0E, orig_inst);
    }

    err = ntfs_mft_write_record(ctx->vol, ctx->root_mft_no, tmp_frs);
    if (err != NTFS_OK) {
        free(tmp_frs);
        return err;
    }

    memcpy(ctx->root_frs, tmp_frs, ctx->frs_size);
    free(tmp_frs);

    /* Update cached root_attr_off & root_attr_hdr */
    err = ntfs_frs_find_attr(ctx->root_frs, ctx->frs_size, NTFS_AT_INDEX_ROOT,
                             ctx->idx_name, ctx->idx_name_len,
                             &ctx->root_attr_hdr, &ctx->root_attr_off);
    if (err != NTFS_OK) {
        return err;
    }
    size_t val_off = ctx->root_attr_off + ctx->root_attr_hdr.value_offset;
    return ntfs_index_root_parse(ctx->root_frs + val_off, ctx->root_attr_hdr.value_length,
                                 &ctx->root);
}

/* Strip all ($INDEX_ALLOCATION | $BITMAP, ctx->idx_name) from base FRS, $ATTRIBUTE_LIST, and ext FRSs. */
/* Helper: write updated $ATTRIBUTE_LIST bytes via ntfs_attr_pwrite + ntfs_attr_truncate. */
static ntfs_err_t idx_al_write_bytes(ntfs_volume_t *vol, ntfs_mft_no_t mft_no,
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
static bool idx_splice_live_al(uint8_t *orig_frs, const uint8_t *live_frs, size_t frs_size) {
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

static ntfs_err_t idx_strip_alloc_bitmap_across_al(idx_ctx_t *ctx) {
    ntfs_err_t err = ntfs_mft_read_record(ctx->vol, ctx->mft_no, ctx->frs);
    if (err != NTFS_OK) {
        return err;
    }

    uint8_t *orig_frs = (uint8_t *)malloc(ctx->frs_size);
    if (!orig_frs) {
        return NTFS_ERR_NOMEM;
    }
    memcpy(orig_frs, ctx->frs, ctx->frs_size);

    ntfs_mft_no_t *ext_to_clean = NULL;
    size_t         ext_cnt      = 0;
    size_t         ext_cap      = 0;
    size_t         name_bytes   = (size_t)ctx->idx_name_len * 2u;

    bool     has_al   = false;
    bool     al_nr    = false;
    bool     stripped = false;
    uint8_t *al_buf   = NULL;
    size_t   al_len   = 0;
    uint8_t *new_al   = NULL;
    size_t   nlen     = 0;

    ntfs_attr_hdr_t al_hdr;
    size_t al_off = 0;
    if (ntfs_frs_find_attr(ctx->frs, ctx->frs_size, NTFS_AT_ATTRIBUTE_LIST, NULL, 0,
                           &al_hdr, &al_off) == NTFS_OK) {
        has_al = true;
        al_nr  = (al_hdr.non_resident != 0u);
        ntfs_attr_handle_t al_h;
        err = ntfs_attr_open(ctx->vol, ctx->mft_no, NTFS_AT_ATTRIBUTE_LIST, NULL, 0, &al_h);
        if (err == NTFS_OK) {
            if (al_h.data_size > 262144u) {
                err = NTFS_ERR_CORRUPT;
            } else if (al_h.data_size > 0u) {
                al_buf = (uint8_t *)malloc((size_t)al_h.data_size);
                new_al = (uint8_t *)malloc((size_t)al_h.data_size);
                if (!al_buf || !new_al) {
                    err = NTFS_ERR_NOMEM;
                } else {
                    size_t got = 0;
                    err = ntfs_attr_pread(&al_h, al_buf, (size_t)al_h.data_size, 0, &got);
                    if (err == NTFS_OK) {
                        al_len = got;
                    }
                }
            }
            ntfs_attr_close(&al_h);
        }
        if (err != NTFS_OK) {
            free(al_buf);
            free(new_al);
            free(orig_frs);
            return err;
        }
        size_t pos = 0;
        while (al_buf && pos + 26u <= al_len) {
            uint32_t etype = ntfs_le32(al_buf + pos + 0x00);
            uint16_t elen  = ntfs_le16(al_buf + pos + 0x04);
            uint8_t  enlen = al_buf[pos + 0x06];
            uint8_t  enoff = al_buf[pos + 0x07];
            ntfs_mft_ref_t eref = ntfs_le64(al_buf + pos + 0x10);
            if (elen < 26u || (elen & 7u) != 0u || pos + elen > al_len) {
                break;
            }
            bool name_eq = (enlen == ctx->idx_name_len) &&
                           (enlen == 0u ||
                            (ntfs_range_ok(enoff, name_bytes, elen) &&
                             memcmp(al_buf + pos + enoff, ctx->idx_name, name_bytes) == 0));
            if ((etype == NTFS_AT_INDEX_ALLOCATION || etype == NTFS_AT_BITMAP) && name_eq) {
                ntfs_mft_no_t eno = NTFS_MFT_NO(eref);
                if (eno != ctx->mft_no) {
                    bool dup = false;
                    for (size_t j = 0; j < ext_cnt; ++j) {
                        if (ext_to_clean[j] == eno) {
                            dup = true;
                            break;
                        }
                    }
                    if (!dup) {
                        if (ext_cnt == ext_cap) {
                            size_t ncap = (ext_cap == 0u) ? 8u : (ext_cap * 2u);
                            ntfs_mft_no_t *nb = (ntfs_mft_no_t *)realloc(
                                ext_to_clean, ncap * sizeof(ntfs_mft_no_t));
                            if (nb) {
                                ext_to_clean = nb;
                                ext_cap      = ncap;
                            }
                        }
                        if (ext_cnt < ext_cap) {
                            ext_to_clean[ext_cnt++] = eno;
                        }
                    }
                }
                stripped = true;
                pos += elen;
                continue;
            }
            memcpy(new_al + nlen, al_buf + pos, elen);
            nlen += elen;
            pos += elen;
        }
        if (stripped && !al_nr) {
            (void)ntfs_frs_delete_attr_at(ctx->frs, ctx->frs_size, al_off);
            err = ntfs_frs_insert_resident_attr(ctx->frs, ctx->frs_size,
                                                NTFS_AT_ATTRIBUTE_LIST, NULL, 0, 0u, new_al, nlen);
            if (err != NTFS_OK) {
                memcpy(ctx->frs, orig_frs, ctx->frs_size);
                free(ext_to_clean);
                free(al_buf);
                free(new_al);
                free(orig_frs);
                return err;
            }
        }
    }

    ntfs_attr_hdr_t ah;
    size_t aoff = 0;
    while (ntfs_frs_find_attr(ctx->frs, ctx->frs_size, NTFS_AT_INDEX_ALLOCATION,
                              ctx->idx_name, ctx->idx_name_len, &ah, &aoff) == NTFS_OK) {
        (void)ntfs_frs_delete_attr_at(ctx->frs, ctx->frs_size, aoff);
    }
    while (ntfs_frs_find_attr(ctx->frs, ctx->frs_size, NTFS_AT_BITMAP,
                              ctx->idx_name, ctx->idx_name_len, &ah, &aoff) == NTFS_OK) {
        (void)ntfs_frs_delete_attr_at(ctx->frs, ctx->frs_size, aoff);
    }

    /* Commit base FRS FIRST, then update non-resident $ATTRIBUTE_LIST (rolling back on error) */
    err = ntfs_mft_write_record(ctx->vol, ctx->mft_no, ctx->frs);
    if (err == NTFS_OK && has_al && stripped && al_nr) {
        ntfs_attr_handle_t al_h;
        err = ntfs_attr_open(ctx->vol, ctx->mft_no, NTFS_AT_ATTRIBUTE_LIST, NULL, 0, &al_h);
        if (err == NTFS_OK) {
            size_t nw = 0;
            if (nlen > 0) {
                err = ntfs_attr_pwrite(&al_h, new_al, nlen, 0, &nw);
            }
            if (err == NTFS_OK && al_h.data_size > nlen) {
                err = ntfs_attr_truncate(&al_h, nlen);
            }
            ntfs_attr_close(&al_h);
        }
        if (err == NTFS_OK) {
            (void)ntfs_mft_read_record(ctx->vol, ctx->mft_no, ctx->frs);
        } else {
            /* Roll back non-resident AL & restore orig_frs so caller never frees live clusters */
            ntfs_err_t al_rb_err = NTFS_ERR_INVAL;
            if (al_buf) {
                ntfs_attr_handle_t al_rb;
                al_rb_err = ntfs_attr_open(ctx->vol, ctx->mft_no, NTFS_AT_ATTRIBUTE_LIST,
                                           NULL, 0, &al_rb);
                if (al_rb_err == NTFS_OK) {
                    size_t nw = 0;
                    if (al_len > 0) {
                        al_rb_err = ntfs_attr_pwrite(&al_rb, al_buf, al_len, 0, &nw);
                    }
                    if (al_rb_err == NTFS_OK && al_rb.data_size > al_len) {
                        al_rb_err = ntfs_attr_truncate(&al_rb, al_len);
                    }
                    ntfs_attr_close(&al_rb);
                }
            }
            bool can_write_orig = (al_rb_err == NTFS_OK);
            if (can_write_orig) {
                uint8_t *live_frs = (uint8_t *)malloc(ctx->frs_size);
                if (!live_frs || ntfs_mft_read_record(ctx->vol, ctx->mft_no, live_frs) != NTFS_OK ||
                    !idx_splice_live_al(orig_frs, live_frs, ctx->frs_size)) {
                    can_write_orig = false;
                }
                free(live_frs);
            }
            bool wrote_orig = false;
            if (can_write_orig && ntfs_mft_write_record(ctx->vol, ctx->mft_no, orig_frs) == NTFS_OK) {
                memcpy(ctx->frs, orig_frs, ctx->frs_size);
                wrote_orig = true;
            }
            if (!wrote_orig && new_al) {
                /* Keep on-disk AL coherent with live_frs; if rewrite fails, restore clean al_buf */
                if (idx_al_write_bytes(ctx->vol, ctx->mft_no, new_al, nlen) != NTFS_OK && al_buf) {
                    (void)idx_al_write_bytes(ctx->vol, ctx->mft_no, al_buf, al_len);
                }
            }
        }
    }

    if (err == NTFS_OK) {
        for (size_t j = 0; j < ext_cnt; ++j) {
            ntfs_mft_no_t eno = ext_to_clean[j];
            uint8_t *efrs = (uint8_t *)malloc(ctx->frs_size);
            if (efrs && ntfs_mft_read_record(ctx->vol, eno, efrs) == NTFS_OK) {
                bool emod = false;
                while (ntfs_frs_find_attr(efrs, ctx->frs_size, NTFS_AT_INDEX_ALLOCATION,
                                          ctx->idx_name, ctx->idx_name_len, &ah, &aoff) == NTFS_OK) {
                    (void)ntfs_frs_delete_attr_at(efrs, ctx->frs_size, aoff);
                    emod = true;
                }
                while (ntfs_frs_find_attr(efrs, ctx->frs_size, NTFS_AT_BITMAP,
                                          ctx->idx_name, ctx->idx_name_len, &ah, &aoff) == NTFS_OK) {
                    (void)ntfs_frs_delete_attr_at(efrs, ctx->frs_size, aoff);
                    emod = true;
                }
                if (emod) {
                    ntfs_attr_iter_t eit;
                    bool has_any = (ntfs_attr_iter_init(efrs, ctx->frs_size, &eit) == NTFS_OK &&
                                    ntfs_attr_iter_next(&eit, &ah, &aoff) == NTFS_OK);
                    if (!has_any && eno >= NTFS_FIRST_USER_MFT) {
                        (void)ntfs_mft_free_record(ctx->vol, eno);
                    } else {
                        (void)ntfs_mft_write_record(ctx->vol, eno, efrs);
                    }
                }
            }
            free(efrs);
        }
    }
    free(ext_to_clean);
    free(al_buf);
    free(new_al);
    free(orig_frs);
    return err;
}

/*
 * Atomically promote a SMALL index to LARGE:
 *   1. Allocate clusters & write USA-fixed-up VCN 0 block directly to disk FIRST.
 *   2. Pre-spill on unmodified base FRS (accounting for $INDEX_ROOT shrink & AL reserve).
 *   3. Commit $INDEX_ROOT (LARGE -> VCN 0), $INDEX_ALLOCATION, $BITMAP, and AL atomically.
 * Never overwrites on-disk $INDEX_ROOT before VCN 0 is populated on disk.
 */
static ntfs_err_t idx_create_alloc_and_bitmap(idx_ctx_t *ctx,
                                              const uint8_t *new_root_buf,
                                              size_t new_root_len,
                                              const uint8_t *vcn0_blk) {
    if (!ctx->vol->alloc) {
        return NTFS_ERR_ROFS;
    }

    uint32_t bpc = ctx->vol->boot.bytes_per_cluster;
    uint64_t clusters_needed = (ctx->block_size + bpc - 1u) / bpc;
    uint64_t alloc_bytes     = clusters_needed * (uint64_t)bpc;

    ntfs_runlist_t rl;
    ntfs_runlist_init(&rl);
    ntfs_err_t err = ntfs_alloc_clusters(ctx->vol->alloc, clusters_needed, 0, 0,
                                         NTFS_ALLOC_DATA, &rl);
    if (err != NTFS_OK) {
        ntfs_runlist_free(&rl);
        return err;
    }

    /* Step 1: Write USA-fixed-up VCN 0 block directly to rl's clusters BEFORE touching FRS */
    {
        uint8_t *wbuf = (uint8_t *)calloc(1u, (size_t)alloc_bytes);
        if (!wbuf) {
            (void)ntfs_free_clusters(ctx->vol->alloc, &rl);
            ntfs_runlist_free(&rl);
            return NTFS_ERR_NOMEM;
        }
        memcpy(wbuf, vcn0_blk, ctx->block_size);
        err = ntfs_usa_fixup(wbuf, ctx->block_size, NTFS_INDX_HDR_MIN_SIZE);
        uint64_t off_in_buf = 0;
        for (size_t r = 0; err == NTFS_OK && r < rl.count && off_in_buf < alloc_bytes; ++r) {
            uint64_t run_bytes = rl.runs[r].len * (uint64_t)bpc;
            if (run_bytes > alloc_bytes - off_in_buf) {
                run_bytes = alloc_bytes - off_in_buf;
            }
            if (rl.runs[r].lcn < 0) {
                err = NTFS_ERR_CORRUPT;
                break;
            }
            uint64_t disk_off = (uint64_t)rl.runs[r].lcn * (uint64_t)bpc;
            err = ntfs_io_pwrite(ctx->vol->io, wbuf + off_in_buf, (size_t)run_bytes, disk_off);
            off_in_buf += run_bytes;
        }
        free(wbuf);
        if (err != NTFS_OK || off_in_buf < alloc_bytes) {
            (void)ntfs_free_clusters(ctx->vol->alloc, &rl);
            ntfs_runlist_free(&rl);
            return (err != NTFS_OK) ? err : NTFS_ERR_IO;
        }
    }

    size_t mp_len = 0;
    err = ntfs_runlist_encode(&rl, 0, rl.count, NULL, 0, &mp_len);
    if (err != NTFS_OK) {
        (void)ntfs_free_clusters(ctx->vol->alloc, &rl);
        ntfs_runlist_free(&rl);
        return err;
    }

    uint8_t *mp_buf = (uint8_t *)malloc(mp_len);
    if (!mp_buf) {
        (void)ntfs_free_clusters(ctx->vol->alloc, &rl);
        ntfs_runlist_free(&rl);
        return NTFS_ERR_NOMEM;
    }
    err = ntfs_runlist_encode(&rl, 0, rl.count, mp_buf, mp_len, &mp_len);
    if (err != NTFS_OK) {
        free(mp_buf);
        (void)ntfs_free_clusters(ctx->vol->alloc, &rl);
        ntfs_runlist_free(&rl);
        return err;
    }

    /* Build non-resident $INDEX_ALLOCATION attribute record template */
    size_t name_bytes      = (size_t)ctx->idx_name_len * 2u;
    size_t name_off        = 0x40u;
    size_t mp_off          = NTFS_ALIGN8(name_off + name_bytes);
    size_t attr_len        = NTFS_ALIGN8(mp_off + mp_len);
    size_t bm_attr_len     = NTFS_ALIGN8(NTFS_ALIGN8(24u + name_bytes) + 8u);
    size_t al_reserve      = 2u * NTFS_ALIGN8(26u + name_bytes);
    size_t new_ir_attr_len = NTFS_ALIGN8(NTFS_ALIGN8(24u + name_bytes) + new_root_len);

    uint8_t *ia_rec = (uint8_t *)calloc(1u, attr_len);
    if (!ia_rec) {
        free(mp_buf);
        (void)ntfs_free_clusters(ctx->vol->alloc, &rl);
        ntfs_runlist_free(&rl);
        return NTFS_ERR_NOMEM;
    }

    /* Step 2: Read fresh base FRS & locate $INDEX_ROOT; pre-spill on unmodified FRS */
    err = ntfs_mft_read_record(ctx->vol, ctx->mft_no, ctx->frs);
    if (err == NTFS_OK) {
        err = idx_locate_index_root(ctx);
    }
    if (err != NTFS_OK) {
        free(ia_rec);
        free(mp_buf);
        (void)ntfs_free_clusters(ctx->vol->alloc, &rl);
        ntfs_runlist_free(&rl);
        return err;
    }

    ntfs_mft_hdr_t mhdr;
    bool has_al   = false;
    bool al_is_nr = false;
    bool fits_all = false;
    for (int sp = 0; sp < 9; ++sp) {
        err = ntfs_mft_parse_hdr(ctx->frs, ctx->frs_size, &mhdr);
        if (err != NTFS_OK) {
            break;
        }
        ntfs_attr_hdr_t al_chk;
        size_t al_chk_off = 0;
        has_al   = (ntfs_frs_find_attr(ctx->frs, ctx->frs_size, NTFS_AT_ATTRIBUTE_LIST,
                                       NULL, 0, &al_chk, &al_chk_off) == NTFS_OK);
        al_is_nr = (has_al && al_chk.non_resident != 0u);

        size_t raw_free    = (mhdr.bytes_allocated > mhdr.bytes_in_use)
                                 ? (size_t)(mhdr.bytes_allocated - mhdr.bytes_in_use)
                                 : 0u;
        size_t ir_in_base  = (ctx->root_mft_no == ctx->mft_no) ? (size_t)ctx->root_attr_hdr.length : 0u;
        size_t ir_new_need = (ctx->root_mft_no == ctx->mft_no) ? new_ir_attr_len : 0u;
        size_t al_need     = (has_al && !al_is_nr) ? al_reserve : 0u;
        bool   nr_al_tight = (al_is_nr && raw_free < 24u);

        if (raw_free + ir_in_base >= ir_new_need + attr_len + bm_attr_len + al_need &&
            !nr_al_tight) {
            fits_all = true;
            break;
        }
        if (sp == 8) {
            break;
        }
        ntfs_err_t serr = ntfs_mft_spill_to_extension(ctx->vol, ctx->mft_no, ctx->frs);
        if (serr != NTFS_OK) {
            break;
        }
        err = idx_locate_index_root(ctx);
        if (err != NTFS_OK) {
            break;
        }
    }

    if (err != NTFS_OK || !fits_all) {
        free(ia_rec);
        free(mp_buf);
        (void)ntfs_free_clusters(ctx->vol->alloc, &rl);
        ntfs_runlist_free(&rl);
        return (err != NTFS_OK) ? err : NTFS_ERR_NOSPC;
    }

    /* Snapshot post-spill orig_frs (and orig_al if non-resident AL) for rollback */
    uint8_t *orig_frs = (uint8_t *)malloc(ctx->frs_size);
    if (!orig_frs) {
        free(ia_rec);
        free(mp_buf);
        (void)ntfs_free_clusters(ctx->vol->alloc, &rl);
        ntfs_runlist_free(&rl);
        return NTFS_ERR_NOMEM;
    }
    memcpy(orig_frs, ctx->frs, ctx->frs_size);

    uint8_t *orig_al     = NULL;
    size_t   orig_al_len = 0;
    if (al_is_nr) {
        ntfs_attr_handle_t al_h;
        err = ntfs_attr_open(ctx->vol, ctx->mft_no, NTFS_AT_ATTRIBUTE_LIST, NULL, 0, &al_h);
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
            free(orig_frs);
            free(ia_rec);
            free(mp_buf);
            (void)ntfs_free_clusters(ctx->vol->alloc, &rl);
            ntfs_runlist_free(&rl);
            return err;
        }
    }

    /* Step 3: If $INDEX_ROOT is in base FRS, replace it with LARGE root in memory (preserving instance) */
    bool root_in_base = (ctx->root_mft_no == ctx->mft_no);
    if (root_in_base) {
        uint16_t orig_ir_inst = ctx->root_attr_hdr.instance;
        err = ntfs_frs_delete_attr_at(ctx->frs, ctx->frs_size, ctx->root_attr_off);
        if (err == NTFS_OK) {
            err = ntfs_frs_insert_resident_attr(ctx->frs, ctx->frs_size,
                                                NTFS_AT_INDEX_ROOT,
                                                ctx->idx_name, ctx->idx_name_len,
                                                0u, new_root_buf, new_root_len);
        }
        if (err == NTFS_OK) {
            ntfs_attr_hdr_t nir_h;
            size_t nir_off = 0;
            if (ntfs_frs_find_attr(ctx->frs, ctx->frs_size, NTFS_AT_INDEX_ROOT,
                                   ctx->idx_name, ctx->idx_name_len, &nir_h, &nir_off) == NTFS_OK) {
                ntfs_put_le16(ctx->frs + nir_off + 0x0E, orig_ir_inst);
            }
            err = ntfs_mft_parse_hdr(ctx->frs, ctx->frs_size, &mhdr);
        }
        if (err != NTFS_OK) {
            memcpy(ctx->frs, orig_frs, ctx->frs_size);
            free(orig_al);
            free(orig_frs);
            free(ia_rec);
            free(mp_buf);
            (void)ntfs_free_clusters(ctx->vol->alloc, &rl);
            ntfs_runlist_free(&rl);
            return err;
        }
    }

    uint16_t inst = mhdr.next_attr_instance++;
    ntfs_put_le32(ia_rec + 0x00, NTFS_AT_INDEX_ALLOCATION);
    ntfs_put_le32(ia_rec + 0x04, (uint32_t)attr_len);
    ia_rec[0x08] = 1u; /* non-resident */
    ia_rec[0x09] = ctx->idx_name_len;
    ntfs_put_le16(ia_rec + 0x0A, (uint16_t)name_off);
    ntfs_put_le16(ia_rec + 0x0C, 0u);
    ntfs_put_le16(ia_rec + 0x0E, inst);
    ntfs_put_sle64(ia_rec + 0x10, 0); /* lowest_vcn */
    ntfs_put_sle64(ia_rec + 0x18, (ntfs_vcn_t)(clusters_needed - 1u)); /* highest_vcn */
    ntfs_put_le16(ia_rec + 0x20, (uint16_t)mp_off);
    ntfs_put_le16(ia_rec + 0x22, 0u); /* compression_unit */
    ntfs_put_le64(ia_rec + 0x28, alloc_bytes);
    ntfs_put_le64(ia_rec + 0x30, alloc_bytes);
    ntfs_put_le64(ia_rec + 0x38, alloc_bytes);
    if (name_bytes > 0) {
        memcpy(ia_rec + name_off, ctx->idx_name, name_bytes);
    }
    memcpy(ia_rec + mp_off, mp_buf, mp_len);
    free(mp_buf);

    /* Find sorted insertion offset in FRS for type NTFS_AT_INDEX_ALLOCATION */
    ntfs_attr_iter_t it;
    err = ntfs_attr_iter_init(ctx->frs, ctx->frs_size, &it);
    if (err != NTFS_OK) {
        memcpy(ctx->frs, orig_frs, ctx->frs_size);
        free(orig_al);
        free(orig_frs);
        free(ia_rec);
        (void)ntfs_free_clusters(ctx->vol->alloc, &rl);
        ntfs_runlist_free(&rl);
        return err;
    }
    size_t insert_off = mhdr.attrs_offset;
    ntfs_attr_hdr_t ah;
    size_t aoff = 0;
    while (ntfs_attr_iter_next(&it, &ah, &aoff) == NTFS_OK) {
        if (ah.type > NTFS_AT_INDEX_ALLOCATION) {
            insert_off = aoff;
            break;
        }
        if (ah.type == NTFS_AT_INDEX_ALLOCATION) {
            int ncmp = 0;
            if (ah.name_length > 0 && ctx->idx_name_len > 0 &&
                ntfs_range_ok(aoff + ah.name_offset, (size_t)ah.name_length * 2u, ctx->frs_size)) {
                ncmp = ntfs_upcase_cmp_utf16le(&ctx->vol->upcase,
                                               ctx->frs + aoff + ah.name_offset, ah.name_length,
                                               ctx->idx_name, ctx->idx_name_len);
            } else if (ah.name_length != ctx->idx_name_len) {
                ncmp = (ah.name_length > ctx->idx_name_len) ? 1 : -1;
            }
            if (ncmp > 0 || (ncmp == 0 && ah.lowest_vcn > 0)) {
                insert_off = aoff;
                break;
            }
        }
        insert_off = aoff + ah.length;
    }

    size_t tail_len = (size_t)mhdr.bytes_in_use - insert_off;
    memmove(ctx->frs + insert_off + attr_len, ctx->frs + insert_off, tail_len);
    memcpy(ctx->frs + insert_off, ia_rec, attr_len);
    free(ia_rec);

    mhdr.bytes_in_use += (uint32_t)attr_len;
    err = ntfs_mft_write_hdr(ctx->frs, ctx->frs_size, &mhdr);
    if (err != NTFS_OK) {
        memcpy(ctx->frs, orig_frs, ctx->frs_size);
        free(orig_al);
        free(orig_frs);
        (void)ntfs_free_clusters(ctx->vol->alloc, &rl);
        ntfs_runlist_free(&rl);
        return err;
    }

    /* Insert resident 8-byte $BITMAP with bit 0 set */
    uint8_t bm_init[8];
    memset(bm_init, 0, sizeof(bm_init));
    bm_init[0] = 0x01u; /* VCN 0 allocated */
    err = ntfs_frs_insert_resident_attr(ctx->frs, ctx->frs_size,
                                        NTFS_AT_BITMAP,
                                        ctx->idx_name, ctx->idx_name_len,
                                        0u, bm_init, sizeof(bm_init));
    if (err != NTFS_OK) {
        memcpy(ctx->frs, orig_frs, ctx->frs_size);
        free(orig_al);
        free(orig_frs);
        (void)ntfs_free_clusters(ctx->vol->alloc, &rl);
        ntfs_runlist_free(&rl);
        return err;
    }

    ntfs_mft_ref_t base_ref = NTFS_MAKE_MFT_REF(ctx->mft_no, mhdr.sequence_number);
    uint16_t bm_inst = 0;
    bool has_bm_inst = false;
    {
        ntfs_attr_hdr_t bm_hdr;
        size_t bm_off = 0;
        if (ntfs_frs_find_attr(ctx->frs, ctx->frs_size, NTFS_AT_BITMAP,
                               ctx->idx_name, ctx->idx_name_len, &bm_hdr, &bm_off) == NTFS_OK) {
            bm_inst = bm_hdr.instance;
            has_bm_inst = true;
        }
    }

    /* Commit base FRS + $ATTRIBUTE_LIST */
    if (al_is_nr) {
        bool     base_written = false;
        uint8_t *ia_al        = NULL;
        size_t   ia_al_len    = 0;
        err = ntfs_mft_write_record(ctx->vol, ctx->mft_no, ctx->frs);
        if (err == NTFS_OK) {
            base_written = true;
            err = idx_al_register_attr(ctx, ctx->frs, NTFS_AT_INDEX_ALLOCATION, inst, base_ref);
        }
        if (err == NTFS_OK && has_bm_inst) {
            /* Snapshot committed post-IA AL BEFORE attempting BM registration */
            ntfs_attr_handle_t cur_al_h;
            if (ntfs_attr_open(ctx->vol, ctx->mft_no, NTFS_AT_ATTRIBUTE_LIST,
                               NULL, 0, &cur_al_h) == NTFS_OK) {
                if (cur_al_h.data_size > 0u && cur_al_h.data_size <= 262144u) {
                    ia_al = (uint8_t *)malloc((size_t)cur_al_h.data_size);
                    if (ia_al) {
                        size_t got = 0;
                        if (ntfs_attr_pread(&cur_al_h, ia_al,
                                            (size_t)cur_al_h.data_size, 0, &got) == NTFS_OK) {
                            ia_al_len = got;
                        } else {
                            free(ia_al);
                            ia_al = NULL;
                        }
                    }
                }
                ntfs_attr_close(&cur_al_h);
            }
            err = idx_al_register_attr(ctx, ctx->frs, NTFS_AT_BITMAP, bm_inst, base_ref);
        }
        if (err == NTFS_OK) {
            (void)ntfs_mft_read_record(ctx->vol, ctx->mft_no, ctx->frs);
            free(ia_al);
        } else {
            bool can_free_rl = !base_written;
            if (base_written) {
                /* Roll back non-res AL & restore orig_frs (restoring original SMALL $INDEX_ROOT too) */
                ntfs_err_t al_rb_err = NTFS_ERR_INVAL;
                if (orig_al) {
                    al_rb_err = idx_al_write_bytes(ctx->vol, ctx->mft_no, orig_al, orig_al_len);
                }
                bool can_write_orig = (al_rb_err == NTFS_OK);
                if (can_write_orig) {
                    uint8_t *live_frs = (uint8_t *)malloc(ctx->frs_size);
                    if (!live_frs || ntfs_mft_read_record(ctx->vol, ctx->mft_no, live_frs) != NTFS_OK ||
                        !idx_splice_live_al(orig_frs, live_frs, ctx->frs_size)) {
                        can_write_orig = false;
                    }
                    free(live_frs);
                }
                bool wrote_orig = false;
                if (can_write_orig &&
                    ntfs_mft_write_record(ctx->vol, ctx->mft_no, orig_frs) == NTFS_OK) {
                    memcpy(ctx->frs, orig_frs, ctx->frs_size);
                    can_free_rl = true;
                    wrote_orig  = true;
                }
                if (!wrote_orig && ia_al) {
                    /* Restore committed post-IA AL; if rewrite fails on MFT EIO, restore clean orig_al */
                    if (idx_al_write_bytes(ctx->vol, ctx->mft_no, ia_al, ia_al_len) != NTFS_OK &&
                        al_rb_err == NTFS_OK && orig_al) {
                        (void)idx_al_write_bytes(ctx->vol, ctx->mft_no, orig_al, orig_al_len);
                    }
                }
            } else {
                memcpy(ctx->frs, orig_frs, ctx->frs_size);
            }
            if (can_free_rl) {
                (void)ntfs_free_clusters(ctx->vol->alloc, &rl);
            }
            free(ia_al);
            free(orig_al);
            free(orig_frs);
            ntfs_runlist_free(&rl);
            return err;
        }
    } else {
        err = idx_al_register_attr(ctx, ctx->frs, NTFS_AT_INDEX_ALLOCATION, inst, base_ref);
        if (err == NTFS_OK && has_bm_inst) {
            err = idx_al_register_attr(ctx, ctx->frs, NTFS_AT_BITMAP, bm_inst, base_ref);
        }
        if (err != NTFS_OK) {
            memcpy(ctx->frs, orig_frs, ctx->frs_size);
            free(orig_al);
            free(orig_frs);
            (void)ntfs_free_clusters(ctx->vol->alloc, &rl);
            ntfs_runlist_free(&rl);
            return err;
        }
        err = ntfs_mft_write_record(ctx->vol, ctx->mft_no, ctx->frs);
        if (err != NTFS_OK) {
            memcpy(ctx->frs, orig_frs, ctx->frs_size);
            free(orig_al);
            free(orig_frs);
            (void)ntfs_free_clusters(ctx->vol->alloc, &rl);
            ntfs_runlist_free(&rl);
            return err;
        }
    }

    /* If $INDEX_ROOT lives in an extension FRS, update it LAST (after IA+BM+VCN0 are live) */
    if (!root_in_base) {
        err = idx_write_root_value(ctx, new_root_buf, new_root_len);
        if (err != NTFS_OK) {
            if (idx_strip_alloc_bitmap_across_al(ctx) == NTFS_OK) {
                (void)ntfs_free_clusters(ctx->vol->alloc, &rl);
            }
            free(orig_al);
            free(orig_frs);
            ntfs_runlist_free(&rl);
            return err;
        }
    }

    if (ctx->is_i30 && ctx->vol->indx_cache != NULL) {
        ntfs_indx_cache_invalidate_dir(ctx->vol->indx_cache, ctx->mft_no);
    }

    /* Best-effort post-commit refresh of cached ctx metadata (promotion is already committed) */
    ntfs_err_t rerr = idx_locate_index_root(ctx);
    if (rerr == NTFS_OK) {
        size_t val_off = ctx->root_attr_off + ctx->root_attr_hdr.value_offset;
        rerr = ntfs_index_root_parse(ctx->root_frs + val_off, ctx->root_attr_hdr.value_length,
                                     &ctx->root);
    }
    if (rerr == NTFS_OK) {
        rerr = ntfs_attr_open(ctx->vol, ctx->mft_no, NTFS_AT_INDEX_ALLOCATION,
                              ctx->idx_name, ctx->idx_name_len, &ctx->alloc_attr);
        if (rerr == NTFS_OK) {
            ctx->has_alloc = true;
            rerr = ntfs_attr_open(ctx->vol, ctx->mft_no, NTFS_AT_BITMAP,
                                  ctx->idx_name, ctx->idx_name_len, &ctx->bitmap_attr);
            if (rerr == NTFS_OK) {
                ctx->has_bitmap = true;
            } else {
                ntfs_attr_close(&ctx->alloc_attr);
                ctx->has_alloc = false;
            }
        }
    }

    free(orig_al);
    free(orig_frs);
    ntfs_runlist_free(&rl);
    return NTFS_OK;
}

/* Allocate a new INDX block from $BITMAP (extending $INDEX_ALLOCATION if needed). */
static ntfs_err_t idx_alloc_block(idx_ctx_t *ctx, ntfs_vcn_t *out_vcn) {
    if (!ctx->has_alloc || !ctx->has_bitmap) {
        return NTFS_ERR_CORRUPT;
    }

    const uint64_t max_bm_bytes = 16u * 1024u * 1024u;
    if (ctx->bitmap_attr.data_size > max_bm_bytes) {
        return NTFS_ERR_CORRUPT;
    }
    const uint64_t orig_bm_size = ctx->bitmap_attr.data_size;
    size_t bm_size = (size_t)orig_bm_size;
    if (bm_size == 0) {
        bm_size = 8u;
    }
    uint8_t *bm = (uint8_t *)calloc(1u, bm_size + 8u);
    if (!bm) {
        return NTFS_ERR_NOMEM;
    }

    if (ctx->bitmap_attr.data_size > 0) {
        size_t nread = 0;
        ntfs_err_t err = ntfs_attr_pread(&ctx->bitmap_attr, bm, bm_size, 0, &nread);
        if (err != NTFS_OK) {
            free(bm);
            return err;
        }
    }

    uint64_t free_bit = UINT64_MAX;
    for (size_t i = 0; i < bm_size; ++i) {
        if (bm[i] != 0xFFu) {
            for (unsigned b = 0; b < 8u; ++b) {
                if ((bm[i] & (1u << b)) == 0u) {
                    free_bit = (uint64_t)i * 8u + b;
                    break;
                }
            }
            break;
        }
    }

    if (free_bit == UINT64_MAX) {
        if (bm_size + 8u > max_bm_bytes) {
            free(bm);
            return NTFS_ERR_NOSPC;
        }
        free_bit = (uint64_t)bm_size * 8u;
        bm_size += 8u;
    }

    uint64_t byte_off = 0;
    uint64_t end_off  = 0;
    if (!ntfs_mul_u64(free_bit, (uint64_t)ctx->block_size, &byte_off) ||
        !ntfs_add_u64(byte_off, (uint64_t)ctx->block_size, &end_off)) {
        free(bm);
        return NTFS_ERR_OVERFLOW;
    }

    bm[free_bit / 8u] |= (uint8_t)(1u << (free_bit & 7u));

    size_t nw = 0;
    ntfs_err_t err = ntfs_attr_pwrite(&ctx->bitmap_attr, bm, bm_size, 0, &nw);
    if (err != NTFS_OK) {
        free(bm);
        return err;
    }

    ntfs_vcn_t vcn = idx_offset_to_vcn(ctx->vol, ctx->block_size, byte_off);

    /* Ensure $INDEX_ALLOCATION covers [byte_off, byte_off + block_size) */
    if (end_off > ctx->alloc_attr.data_size) {
        uint8_t *blank = (uint8_t *)malloc(ctx->block_size);
        if (!blank) {
            bm[free_bit / 8u] &= (uint8_t)~(1u << (free_bit & 7u));
            (void)ntfs_attr_pwrite(&ctx->bitmap_attr, bm, bm_size, 0, &nw);
            if (ctx->bitmap_attr.data_size > orig_bm_size) {
                (void)ntfs_attr_truncate(&ctx->bitmap_attr, orig_bm_size);
            }
            free(bm);
            return NTFS_ERR_NOMEM;
        }
        idx_init_block_buf(blank, ctx->block_size, vcn);
        err = idx_write_block(ctx, vcn, blank);
        free(blank);
        if (err != NTFS_OK) {
            bm[free_bit / 8u] &= (uint8_t)~(1u << (free_bit & 7u));
            (void)ntfs_attr_pwrite(&ctx->bitmap_attr, bm, bm_size, 0, &nw);
            if (ctx->bitmap_attr.data_size > orig_bm_size) {
                (void)ntfs_attr_truncate(&ctx->bitmap_attr, orig_bm_size);
            }
            free(bm);
            return err;
        }
    }
    free(bm);

    /* Refresh FRS in case $BITMAP or $INDEX_ALLOCATION updated the base FRS */
    (void)idx_ctx_refresh(ctx);

    *out_vcn = vcn;
    return NTFS_OK;
}

/* Free an INDX block bit in $BITMAP. */
static ntfs_err_t idx_free_block(idx_ctx_t *ctx, ntfs_vcn_t vcn) {
    if (!ctx->has_bitmap || vcn < 0) {
        return NTFS_OK;
    }
    uint64_t byte_off = idx_vcn_to_offset(ctx->vol, ctx->block_size, vcn);
    uint64_t blk_idx  = byte_off / ctx->block_size;
    uint64_t bm_byte  = blk_idx / 8u;
    if (bm_byte >= ctx->bitmap_attr.data_size) {
        return NTFS_OK;
    }

    uint8_t bval = 0;
    size_t nr = 0;
    ntfs_err_t err = ntfs_attr_pread(&ctx->bitmap_attr, &bval, 1u, bm_byte, &nr);
    if (err != NTFS_OK || nr != 1u) {
        return err;
    }

    bval &= (uint8_t)~(1u << (blk_idx & 7u));
    size_t nw = 0;
    err = ntfs_attr_pwrite(&ctx->bitmap_attr, &bval, 1u, bm_byte, &nw);
    if (ctx->is_i30 && ctx->vol->indx_cache != NULL) {
        ntfs_indx_cache_invalidate_dir(ctx->vol->indx_cache, ctx->mft_no);
    }
    (void)idx_ctx_refresh(ctx);
    return err;
}

/* ==========================================================================
 * Node Buffer Helpers (Unified over $INDEX_ROOT and INDX Block)
 * ========================================================================== */

typedef struct idx_node {
    bool              is_root;
    ntfs_vcn_t        vcn;         /* Valid if !is_root */
    uint8_t          *buf;         /* Owned buffer: root_val or block_size */
    size_t            buf_cap;     /* Max capacity of buf */
    size_t            hdr_off;     /* 0x10 for root, 0x18 for INDX block */
    ntfs_index_hdr_t  hdr;
} idx_node_t;

static void idx_node_free(idx_node_t *n) {
    if (n) {
        free(n->buf);
        n->buf = NULL;
    }
}

static ntfs_err_t idx_load_root_node(const idx_ctx_t *ctx, idx_node_t *out) {
    memset(out, 0, sizeof(*out));
    out->is_root = true;
    out->hdr_off = 0x10u;
    out->hdr     = ctx->root.header;

    size_t val_off = ctx->root_attr_off + ctx->root_attr_hdr.value_offset;
    size_t val_len = ctx->root_attr_hdr.value_length;
    /* Allocate generously (at least frs_size) so in-place edits have room */
    out->buf_cap = ctx->frs_size > val_len ? ctx->frs_size : val_len;
    out->buf     = (uint8_t *)calloc(1u, out->buf_cap);
    if (!out->buf) {
        return NTFS_ERR_NOMEM;
    }
    memcpy(out->buf, ctx->root_frs + val_off, val_len);
    return NTFS_OK;
}

static ntfs_err_t idx_load_block_node(idx_ctx_t *ctx, ntfs_vcn_t vcn, idx_node_t *out) {
    memset(out, 0, sizeof(*out));
    out->is_root = false;
    out->vcn     = vcn;
    out->hdr_off = 0x18u;
    out->buf_cap = ctx->block_size;
    out->buf     = (uint8_t *)malloc(ctx->block_size);
    if (!out->buf) {
        return NTFS_ERR_NOMEM;
    }

    ntfs_index_block_hdr_t bhdr;
    ntfs_err_t err = idx_read_block(ctx, vcn, out->buf, &bhdr);
    if (err != NTFS_OK) {
        idx_node_free(out);
        return err;
    }
    out->hdr = bhdr.header;
    return NTFS_OK;
}

/* Flush a modified idx_node_t back to disk (FRS for root, $INDEX_ALLOCATION for block). */
static ntfs_err_t idx_save_node(idx_ctx_t *ctx, idx_node_t *n) {
    if (n->is_root) {
        n->hdr.allocated_size = n->hdr.index_length;
        write_index_hdr(n->buf + n->hdr_off, &n->hdr);
        size_t root_len = 0x10u + n->hdr.index_length;
        return idx_write_root_value(ctx, n->buf, root_len);
    }
    /* Zero slack space between index_length and allocated_size */
    size_t used_end  = n->hdr_off + n->hdr.index_length;
    size_t alloc_end = n->hdr_off + n->hdr.allocated_size;
    if (used_end < alloc_end && alloc_end <= n->buf_cap) {
        memset(n->buf + used_end, 0, alloc_end - used_end);
    }
    write_index_hdr(n->buf + n->hdr_off, &n->hdr);
    return idx_write_block(ctx, n->vcn, n->buf);
}

/* Compute max allowed index_length for a node. */
static size_t idx_node_max_index_length(const idx_ctx_t *ctx, const idx_node_t *n) {
    if (!n->is_root) {
        return n->hdr.allocated_size;
    }
    ntfs_mft_hdr_t mhdr;
    if (ntfs_mft_parse_hdr(ctx->root_frs, ctx->frs_size, &mhdr) != NTFS_OK) {
        return n->hdr.index_length;
    }
    size_t free_in_frs = (mhdr.bytes_allocated > mhdr.bytes_in_use)
                             ? (size_t)(mhdr.bytes_allocated - mhdr.bytes_in_use)
                             : 0u;
    /* Use on-disk ctx->root.header.index_length so in-memory shrinks never under-report root budget */
    return (size_t)ctx->root.header.index_length + free_in_frs;
}

/* Build a raw INDEX_ENTRY into out_buf (must hold >= out_len bytes). */
static size_t idx_build_entry(bool is_i30, ntfs_mft_ref_t indexed_file,
                              const void *key, size_t key_len,
                              const void *data, size_t data_len,
                              bool is_node, ntfs_vcn_t subnode_vcn,
                              uint8_t *out_buf) {
    size_t sub_extra = is_node ? 8u : 0u;
    size_t total_len;
    if (is_i30) {
        total_len = NTFS_ALIGN8(16u + key_len + sub_extra);
    } else {
        total_len = NTFS_ALIGN8(16u + key_len + data_len + sub_extra);
    }

    if (out_buf) {
        memset(out_buf, 0, total_len);
        if (is_i30) {
            ntfs_put_le64(out_buf + 0x00, indexed_file);
        } else {
            ntfs_put_le16(out_buf + 0x00, (uint16_t)(16u + key_len));
            ntfs_put_le16(out_buf + 0x02, (uint16_t)data_len);
            ntfs_put_le32(out_buf + 0x04, 0u);
        }
        ntfs_put_le16(out_buf + 0x08, (uint16_t)total_len);
        ntfs_put_le16(out_buf + 0x0A, (uint16_t)key_len);
        ntfs_put_le16(out_buf + 0x0C, is_node ? NTFS_IE_NODE : 0u);
        ntfs_put_le16(out_buf + 0x0E, 0u);
        if (key_len > 0 && key != NULL) {
            memcpy(out_buf + 16u, key, key_len);
        }
        if (!is_i30 && data_len > 0 && data != NULL) {
            memcpy(out_buf + 16u + key_len, data, data_len);
        }
        if (is_node) {
            ntfs_put_sle64(out_buf + total_len - 8u, subnode_vcn);
        }
    }
    return total_len;
}

/* ==========================================================================
 * Generic B+ Tree Lookup
 * ========================================================================== */

typedef struct idx_path_frame {
    bool       is_root;
    ntfs_vcn_t vcn;
    size_t     entry_off; /* Offset relative to node->buf */
} idx_path_frame_t;

/*
 * Search for key in index.
 * For $I30: if case_sensitive == false, matches on primary $UpCase equality
 * (preferring exact case match when multiple adjacent collisions exist).
 * Records traversal path in out_path (up to NTFS_INDEX_MAX_DEPTH).
 * If found: returns NTFS_OK and populates out_node (caller frees) & out_entry_off.
 * If not found: returns NTFS_ERR_NOENT and populates out_node (leaf) & out_entry_off
 * (insertion point in that leaf) if out_node != NULL.
 */
static ntfs_err_t idx_search(idx_ctx_t *ctx, const uint8_t *key, size_t key_len,
                             bool case_sensitive,
                             idx_path_frame_t *out_path, size_t *out_depth,
                             idx_node_t *out_node, size_t *out_entry_off) {
    idx_node_t cur;
    ntfs_err_t err = idx_load_root_node(ctx, &cur);
    if (err != NTFS_OK) {
        return err;
    }

    size_t depth = 0;
    ntfs_vcn_t visited[NTFS_INDEX_MAX_DEPTH];
    size_t visited_cnt = 0;

    for (;;) {
        if (depth >= NTFS_INDEX_MAX_DEPTH) {
            idx_node_free(&cur);
            return NTFS_ERR_CYCLE;
        }

        size_t pos = cur.hdr_off + cur.hdr.entries_offset;
        size_t end = cur.hdr_off + cur.hdr.index_length;

        bool   found_ci     = false;
        size_t found_ci_off = 0;

        while (pos < end) {
            ntfs_index_entry_t ent;
            err = ntfs_index_entry_parse(cur.buf + pos, end - pos, &ent);
            if (err != NTFS_OK) {
                idx_node_free(&cur);
                return err;
            }

            if ((ent.flags & NTFS_IE_END) != 0u) {
                if (found_ci) {
                    if (out_path && out_depth) {
                        out_path[depth].is_root   = cur.is_root;
                        out_path[depth].vcn       = cur.vcn;
                        out_path[depth].entry_off = found_ci_off;
                        *out_depth                = depth + 1u;
                    }
                    if (out_node) {
                        *out_node = cur;
                    } else {
                        idx_node_free(&cur);
                    }
                    if (out_entry_off) {
                        *out_entry_off = found_ci_off;
                    }
                    return NTFS_OK;
                }
                if ((ent.flags & NTFS_IE_NODE) != 0u) {
                    if (out_path) {
                        out_path[depth].is_root   = cur.is_root;
                        out_path[depth].vcn       = cur.vcn;
                        out_path[depth].entry_off = pos;
                    }
                    ntfs_vcn_t next_vcn = ent.subnode_vcn;
                    for (size_t v = 0; v < visited_cnt; ++v) {
                        if (visited[v] == next_vcn) {
                            idx_node_free(&cur);
                            return NTFS_ERR_CYCLE;
                        }
                    }
                    visited[visited_cnt++] = next_vcn;
                    idx_node_free(&cur);
                    err = idx_load_block_node(ctx, next_vcn, &cur);
                    if (err != NTFS_OK) {
                        return err;
                    }
                    depth++;
                    goto next_level;
                }
                /* Leaf END reached: not found */
                if (out_path && out_depth) {
                    out_path[depth].is_root   = cur.is_root;
                    out_path[depth].vcn       = cur.vcn;
                    out_path[depth].entry_off = pos;
                    *out_depth                = depth + 1u;
                }
                if (out_node) {
                    *out_node = cur;
                } else {
                    idx_node_free(&cur);
                }
                if (out_entry_off) {
                    *out_entry_off = pos;
                }
                return NTFS_ERR_NOENT;
            }

            /* Non-END entry comparison */
            int cmp = 0;
            if (ctx->collation_rule == NTFS_COLLATION_FILENAME &&
                key_len >= 0x42u && ent.key_length >= 0x42u) {
                size_t na = key[0x40];
                size_t nb = ent.key[0x40];
                if (0x42u + na * 2u > key_len) {
                    na = (key_len - 0x42u) / 2u;
                }
                if (0x42u + nb * 2u > ent.key_length) {
                    nb = (ent.key_length - 0x42u) / 2u;
                }
                int pcmp = ntfs_upcase_cmp_utf16le(&ctx->vol->upcase,
                                                   key + 0x42, na,
                                                   ent.key + 0x42, nb);
                if (pcmp == 0) {
                    int rcmp = ntfs_cmp_utf16le_exact(key + 0x42, na,
                                                      ent.key + 0x42, nb);
                    if (rcmp == 0) {
                        cmp = 0;
                    } else if (!case_sensitive) {
                        /* Record first CI match, keep scanning for exact match */
                        if (!found_ci) {
                            found_ci     = true;
                            found_ci_off = pos;
                        }
                        if (rcmp < 0 && (ent.flags & NTFS_IE_NODE) != 0u) {
                            /* There might be an exact match in left subtree, but CI match is already valid;
                             * descend only if we want exact match, else return CI match. */
                            cmp = 0;
                            pos = found_ci_off;
                        } else {
                            pos += ent.length;
                            continue;
                        }
                    } else {
                        cmp = rcmp;
                    }
                } else {
                    cmp = pcmp;
                }
            } else {
                cmp = collate_keys(ctx->vol, ctx->collation_rule,
                                   key, key_len, ent.key, ent.key_length);
            }

            if (cmp == 0) {
                if (out_path && out_depth) {
                    out_path[depth].is_root   = cur.is_root;
                    out_path[depth].vcn       = cur.vcn;
                    out_path[depth].entry_off = pos;
                    *out_depth                = depth + 1u;
                }
                if (out_node) {
                    *out_node = cur;
                } else {
                    idx_node_free(&cur);
                }
                if (out_entry_off) {
                    *out_entry_off = pos;
                }
                return NTFS_OK;
            }

            if (cmp < 0) {
                if (found_ci) {
                    if (out_path && out_depth) {
                        out_path[depth].is_root   = cur.is_root;
                        out_path[depth].vcn       = cur.vcn;
                        out_path[depth].entry_off = found_ci_off;
                        *out_depth                = depth + 1u;
                    }
                    if (out_node) {
                        *out_node = cur;
                    } else {
                        idx_node_free(&cur);
                    }
                    if (out_entry_off) {
                        *out_entry_off = found_ci_off;
                    }
                    return NTFS_OK;
                }
                if ((ent.flags & NTFS_IE_NODE) != 0u) {
                    if (out_path) {
                        out_path[depth].is_root   = cur.is_root;
                        out_path[depth].vcn       = cur.vcn;
                        out_path[depth].entry_off = pos;
                    }
                    ntfs_vcn_t next_vcn = ent.subnode_vcn;
                    for (size_t v = 0; v < visited_cnt; ++v) {
                        if (visited[v] == next_vcn) {
                            idx_node_free(&cur);
                            return NTFS_ERR_CYCLE;
                        }
                    }
                    visited[visited_cnt++] = next_vcn;
                    idx_node_free(&cur);
                    err = idx_load_block_node(ctx, next_vcn, &cur);
                    if (err != NTFS_OK) {
                        return err;
                    }
                    depth++;
                    goto next_level;
                }
                /* Leaf insertion point */
                if (out_path && out_depth) {
                    out_path[depth].is_root   = cur.is_root;
                    out_path[depth].vcn       = cur.vcn;
                    out_path[depth].entry_off = pos;
                    *out_depth                = depth + 1u;
                }
                if (out_node) {
                    *out_node = cur;
                } else {
                    idx_node_free(&cur);
                }
                if (out_entry_off) {
                    *out_entry_off = pos;
                }
                return NTFS_ERR_NOENT;
            }

            pos += ent.length;
        }

        /* Reached end of node without INDEX_ENTRY_END */
        idx_node_free(&cur);
        return NTFS_ERR_CORRUPT;

    next_level:
        continue;
    }
}

/* ==========================================================================
 * Generic B+ Tree Insertion, Root Promotion & Node Split
 * ========================================================================== */

/*
 * Insert raw entry `ent_bytes[ent_len]` at `ins_off` (relative to node->buf)
 * in `path[level]`, handling root promotion and recursive node splits up the path.
 */
static ntfs_err_t idx_insert_at_level(idx_ctx_t *ctx,
                                      const idx_path_frame_t *path, size_t level,
                                      idx_node_t *node, size_t ins_off,
                                      const uint8_t *ent_bytes, size_t ent_len) {
    size_t max_len = idx_node_max_index_length(ctx, node);

    /* Case A: Fits in current node */
    if ((size_t)node->hdr.index_length + ent_len <= max_len) {
        size_t end_off = node->hdr_off + node->hdr.index_length;
        if (end_off + ent_len > node->buf_cap) {
            return NTFS_ERR_NOSPC;
        }
        memmove(node->buf + ins_off + ent_len, node->buf + ins_off, end_off - ins_off);
        memcpy(node->buf + ins_off, ent_bytes, ent_len);
        node->hdr.index_length += (uint32_t)ent_len;
        return idx_save_node(ctx, node);
    }

    /* Case B: Node is $INDEX_ROOT and overflows MFT record -> promote to INDX block */
    if (node->is_root) {
        ntfs_vcn_t new_vcn = 0;
        if (!ctx->has_alloc) {
            /* Pre-build combined entries and verify they fit in INDX block VCN 0 BEFORE mutating root */
            size_t old_ent_len  = node->hdr.index_length - node->hdr.entries_offset;
            size_t combined_len = old_ent_len + ent_len;

            uint8_t *blk = (uint8_t *)malloc(ctx->block_size);
            if (!blk) {
                return NTFS_ERR_NOMEM;
            }
            idx_init_block_buf(blk, ctx->block_size, 0);
            ntfs_index_block_hdr_t bhdr;
            (void)ntfs_index_block_parse(blk, ctx->block_size, &bhdr);
            if (bhdr.header.entries_offset + combined_len > bhdr.header.allocated_size) {
                free(blk);
                return NTFS_ERR_NOSPC;
            }

            size_t blk_ent_off = 0x18u + bhdr.header.entries_offset;
            size_t rel_ins     = ins_off - (node->hdr_off + node->hdr.entries_offset);
            memcpy(blk + blk_ent_off, node->buf + node->hdr_off + node->hdr.entries_offset, rel_ins);
            memcpy(blk + blk_ent_off + rel_ins, ent_bytes, ent_len);
            memcpy(blk + blk_ent_off + rel_ins + ent_len,
                   node->buf + ins_off, old_ent_len - rel_ins);
            bhdr.header.index_length = bhdr.header.entries_offset + (uint32_t)combined_len;
            bhdr.header.flags = (node->hdr.flags & NTFS_INDEX_LARGE) ? NTFS_INDEX_LARGE : 0u;
        write_index_hdr(blk + 0x18u, &bhdr.header);

            /* Build shrunk LARGE $INDEX_ROOT pointing to VCN 0 and promote atomically */
            uint8_t new_root_buf[56];
            memset(new_root_buf, 0, sizeof(new_root_buf));
            memcpy(new_root_buf, node->buf, 16u); /* attr_type, collation, blk_size, cpib */
            ntfs_index_hdr_t rhdr;
            rhdr.entries_offset = 16u;
            rhdr.index_length   = 16u + 24u;
            rhdr.allocated_size = 16u + 24u;
            rhdr.flags          = NTFS_INDEX_LARGE;
            write_index_hdr(new_root_buf + 16u, &rhdr);
            /* Single END | NODE entry pointing to VCN 0 */
            ntfs_put_le16(new_root_buf + 32u + 0x08, 24u);
            ntfs_put_le16(new_root_buf + 32u + 0x0C, NTFS_IE_END | NTFS_IE_NODE);
            ntfs_put_sle64(new_root_buf + 32u + 0x10, 0);

            ntfs_err_t err = idx_create_alloc_and_bitmap(ctx, new_root_buf,
                                                         sizeof(new_root_buf), blk);
            free(blk);
            return err;
        }

        /* $INDEX_ALLOCATION already exists: promote current root entries into a new INDX block */
        size_t old_ent_start = node->hdr_off + node->hdr.entries_offset;
        size_t old_ent_len   = node->hdr.index_length - node->hdr.entries_offset;
        size_t rel_ins       = ins_off - old_ent_start;

        uint8_t *blk = (uint8_t *)malloc(ctx->block_size);
        if (!blk) {
            return NTFS_ERR_NOMEM;
        }
        idx_init_block_buf(blk, ctx->block_size, 0);
        ntfs_index_block_hdr_t bhdr;
        (void)ntfs_index_block_parse(blk, ctx->block_size, &bhdr);
        if (bhdr.header.entries_offset + old_ent_len > bhdr.header.allocated_size) {
            free(blk);
            return NTFS_ERR_CORRUPT;
        }

        bool fits_direct = (bhdr.header.entries_offset + old_ent_len + ent_len <=
                            bhdr.header.allocated_size);

        /* Snapshot unmodified on-disk $INDEX_ROOT for rollback if fallback split fails */
        uint8_t *orig_root     = NULL;
        size_t   orig_root_len = 0;
        if (!fits_direct) {
            size_t rval_off = ctx->root_attr_off + ctx->root_attr_hdr.value_offset;
            orig_root_len   = ctx->root_attr_hdr.value_length;
            if (!ntfs_range_ok(rval_off, orig_root_len, ctx->frs_size)) {
                free(blk);
                return NTFS_ERR_CORRUPT;
            }
            orig_root = (uint8_t *)malloc(orig_root_len);
            if (!orig_root) {
                free(blk);
                return NTFS_ERR_NOMEM;
            }
            memcpy(orig_root, ctx->root_frs + rval_off, orig_root_len);
        }

        ntfs_err_t err = idx_alloc_block(ctx, &new_vcn);
        if (err != NTFS_OK) {
            free(orig_root);
            free(blk);
            return err;
        }

        idx_init_block_buf(blk, ctx->block_size, new_vcn);
        (void)ntfs_index_block_parse(blk, ctx->block_size, &bhdr);
        size_t blk_ent_off = 0x18u + bhdr.header.entries_offset;

        if (fits_direct) {
            /* Fast path: build promoted block WITH ent_bytes already inserted (atomic on commit) */
            memcpy(blk + blk_ent_off, node->buf + old_ent_start, rel_ins);
            memcpy(blk + blk_ent_off + rel_ins, ent_bytes, ent_len);
            memcpy(blk + blk_ent_off + rel_ins + ent_len,
                   node->buf + ins_off, old_ent_len - rel_ins);
            bhdr.header.index_length = bhdr.header.entries_offset + (uint32_t)(old_ent_len + ent_len);
        } else {
            /* Fallback: copy old root entries first, then split via idx_insert_at_level */
            memcpy(blk + blk_ent_off, node->buf + old_ent_start, old_ent_len);
            bhdr.header.index_length = bhdr.header.entries_offset + (uint32_t)old_ent_len;
        }
        bhdr.header.flags = (node->hdr.flags & NTFS_INDEX_LARGE) ? NTFS_INDEX_LARGE : 0u;
        write_index_hdr(blk + 0x18u, &bhdr.header);
        err = idx_write_block(ctx, new_vcn, blk);
        free(blk);
        if (err != NTFS_OK) {
            (void)idx_free_block(ctx, new_vcn);
            free(orig_root);
            return err;
        }

        /* Replace $INDEX_ROOT with single END|NODE -> new_vcn */
        uint8_t new_root_buf[56];
        memset(new_root_buf, 0, sizeof(new_root_buf));
        memcpy(new_root_buf, node->buf, 16u);
        ntfs_index_hdr_t rhdr;
        rhdr.entries_offset = 16u;
        rhdr.index_length   = 16u + 24u;
        rhdr.allocated_size = 16u + 24u;
        rhdr.flags          = NTFS_INDEX_LARGE;
        write_index_hdr(new_root_buf + 16u, &rhdr);
        ntfs_put_le16(new_root_buf + 32u + 0x08, 24u);
        ntfs_put_le16(new_root_buf + 32u + 0x0C, NTFS_IE_END | NTFS_IE_NODE);
        ntfs_put_sle64(new_root_buf + 32u + 0x10, new_vcn);

        err = idx_write_root_value(ctx, new_root_buf, sizeof(new_root_buf));
        if (err != NTFS_OK) {
            (void)idx_free_block(ctx, new_vcn);
            free(orig_root);
            return err;
        }
        if (fits_direct) {
            free(orig_root);
            return NTFS_OK;
        }

        /* Fallback split: insert ent_bytes into new_vcn; restore orig_root & free new_vcn on error */
        idx_path_frame_t new_path[2];
        new_path[0].is_root   = true;
        new_path[0].vcn       = 0;
        new_path[0].entry_off = 32u; /* Offset of END|NODE in root_val */
        new_path[1].is_root   = false;
        new_path[1].vcn       = new_vcn;
        new_path[1].entry_off = blk_ent_off + rel_ins;

        idx_node_t promoted;
        err = idx_load_block_node(ctx, new_vcn, &promoted);
        if (err == NTFS_OK) {
            err = idx_insert_at_level(ctx, new_path, 1u, &promoted,
                                      blk_ent_off + rel_ins, ent_bytes, ent_len);
            idx_node_free(&promoted);
        }
        if (err != NTFS_OK) {
            ntfs_err_t rberr = idx_write_root_value(ctx, orig_root, orig_root_len);
            if (rberr == NTFS_ERR_NOSPC && ctx->root_mft_no == ctx->mft_no) {
                for (int sp = 0; sp < 4 && rberr == NTFS_ERR_NOSPC; ++sp) {
                    if (ntfs_mft_spill_to_extension(ctx->vol, ctx->mft_no, ctx->frs) != NTFS_OK) {
                        break;
                    }
                    rberr = idx_write_root_value(ctx, orig_root, orig_root_len);
                }
            }
            if (rberr == NTFS_OK) {
                (void)idx_free_block(ctx, new_vcn);
            }
        }
        free(orig_root);
        return err;
    }

    /* Case C: INDX block overflows -> Node Split */
    if (level == 0) {
        return NTFS_ERR_CORRUPT;
    }

    size_t ent_start   = node->hdr_off + node->hdr.entries_offset;
    size_t old_ent_len = node->hdr.index_length - node->hdr.entries_offset;
    size_t comb_len    = old_ent_len + ent_len;
    size_t rel_ins     = ins_off - ent_start;

    uint8_t *comb = (uint8_t *)malloc(comb_len);
    if (!comb) {
        return NTFS_ERR_NOMEM;
    }
    memcpy(comb, node->buf + ent_start, rel_ins);
    memcpy(comb + rel_ins, ent_bytes, ent_len);
    memcpy(comb + rel_ins + ent_len, node->buf + ins_off, old_ent_len - rel_ins);

    /* Find median entry straddling comb_len / 2, keeping >= 1 entry on both sides when count >= 3 */
    size_t median_off = 0;
    ntfs_index_entry_t median_ent;
    memset(&median_ent, 0, sizeof(median_ent));
    {
        /* Pass 1: count non-END entries */
        size_t pos = 0;
        size_t non_end_cnt = 0;
        while (pos < comb_len) {
            ntfs_index_entry_t e;
            ntfs_err_t perr = ntfs_index_entry_parse(comb + pos, comb_len - pos, &e);
            if (perr != NTFS_OK) {
                free(comb);
                return perr;
            }
            if ((e.flags & NTFS_IE_END) != 0u) {
                break;
            }
            non_end_cnt++;
            pos += e.length;
        }
        if (non_end_cnt == 0u) {
            free(comb);
            return NTFS_ERR_CORRUPT;
        }

        /* Pass 2: select median entry index in [min_idx .. max_idx] */
        size_t min_idx = (non_end_cnt >= 3u) ? 1u : 0u;
        size_t max_idx = (non_end_cnt >= 3u) ? (non_end_cnt - 2u) : (non_end_cnt - 1u);
        pos = 0;
        size_t idx = 0;
        bool picked = false;
        while (pos < comb_len) {
            ntfs_index_entry_t e;
            ntfs_err_t perr = ntfs_index_entry_parse(comb + pos, comb_len - pos, &e);
            if (perr != NTFS_OK || (e.flags & NTFS_IE_END) != 0u) {
                break;
            }
            if (idx >= min_idx && idx <= max_idx) {
                median_off = pos;
                median_ent = e;
                picked     = true;
                if (pos + e.length >= comb_len / 2u) {
                    break;
                }
            }
            pos += e.length;
            idx++;
        }
        if (!picked) {
            free(comb);
            return NTFS_ERR_CORRUPT;
        }
    }

    /* Allocate new left INDX block */
    ntfs_vcn_t left_vcn = 0;
    ntfs_err_t err = idx_alloc_block(ctx, &left_vcn);
    if (err != NTFS_OK) {
        free(comb);
        return err;
    }

    /* Populate left block: entries [0 .. median_off) + END (inheriting median's subnode_vcn if internal) */
    uint8_t *left_buf = (uint8_t *)malloc(ctx->block_size);
    if (!left_buf) {
        (void)idx_free_block(ctx, left_vcn);
        free(comb);
        return NTFS_ERR_NOMEM;
    }
    idx_init_block_buf(left_buf, ctx->block_size, left_vcn);
    ntfs_index_block_hdr_t lhdr;
    (void)ntfs_index_block_parse(left_buf, ctx->block_size, &lhdr);
    size_t l_ent_start = 0x18u + lhdr.header.entries_offset;

    size_t left_end_len = (median_ent.flags & NTFS_IE_NODE) ? 24u : 16u;
    if (lhdr.header.entries_offset + median_off + left_end_len > lhdr.header.allocated_size) {
        free(left_buf);
        (void)idx_free_block(ctx, left_vcn);
        free(comb);
        return NTFS_ERR_NOSPC;
    }
    if (median_off > 0) {
        memcpy(left_buf + l_ent_start, comb, median_off);
    }
    uint8_t *l_end = left_buf + l_ent_start + median_off;
    memset(l_end, 0, left_end_len);
    ntfs_put_le16(l_end + 0x08, (uint16_t)left_end_len);
    if ((median_ent.flags & NTFS_IE_NODE) != 0u) {
        ntfs_put_le16(l_end + 0x0C, NTFS_IE_END | NTFS_IE_NODE);
        ntfs_put_sle64(l_end + 0x10, median_ent.subnode_vcn);
    } else {
        ntfs_put_le16(l_end + 0x0C, NTFS_IE_END);
    }
    lhdr.header.flags = ((node->hdr.flags & NTFS_INDEX_LARGE) != 0u ||
                         (median_ent.flags & NTFS_IE_NODE) != 0u)
                            ? NTFS_INDEX_LARGE
                            : 0u;
    lhdr.header.index_length = lhdr.header.entries_offset + (uint32_t)(median_off + left_end_len);
    write_index_hdr(left_buf + 0x18u, &lhdr.header);

    err = idx_write_block(ctx, left_vcn, left_buf);
    free(left_buf);
    if (err != NTFS_OK) {
        (void)idx_free_block(ctx, left_vcn);
        free(comb);
        return err;
    }

    /* Read unmodified on-disk node block for full rollback if parent split/insert fails */
    uint8_t *orig_node_buf = (uint8_t *)malloc(ctx->block_size);
    if (!orig_node_buf) {
        (void)idx_free_block(ctx, left_vcn);
        free(comb);
        return NTFS_ERR_NOMEM;
    }
    ntfs_index_block_hdr_t orig_hdr;
    err = idx_read_block(ctx, node->vcn, orig_node_buf, &orig_hdr);
    if (err != NTFS_OK) {
        free(orig_node_buf);
        (void)idx_free_block(ctx, left_vcn);
        free(comb);
        return err;
    }

    /* Populate right block (original node->vcn): entries [median_off + median_ent.length .. comb_len) */
    size_t right_start = median_off + median_ent.length;
    size_t right_len   = comb_len - right_start;
    if (node->hdr.entries_offset + right_len > node->hdr.allocated_size) {
        free(orig_node_buf);
        (void)idx_free_block(ctx, left_vcn);
        free(comb);
        return NTFS_ERR_NOSPC;
    }
    memcpy(node->buf + ent_start, comb + right_start, right_len);
    if ((median_ent.flags & NTFS_IE_NODE) != 0u) {
        node->hdr.flags |= NTFS_INDEX_LARGE;
    }
    node->hdr.index_length = node->hdr.entries_offset + (uint32_t)right_len;
    err = idx_save_node(ctx, node);
    if (err != NTFS_OK) {
        free(orig_node_buf);
        (void)idx_free_block(ctx, left_vcn);
        free(comb);
        return err;
    }

    /* Build promoted entry P from median_ent with NTFS_IE_NODE set and subnode_vcn = left_vcn */
    size_t prom_len = (median_ent.flags & NTFS_IE_NODE)
                          ? (size_t)median_ent.length
                          : (size_t)median_ent.length + 8u;
    uint8_t *prom = (uint8_t *)calloc(1u, prom_len);
    if (!prom) {
        (void)idx_write_block(ctx, node->vcn, orig_node_buf);
        (void)idx_free_block(ctx, left_vcn);
        free(orig_node_buf);
        free(comb);
        return NTFS_ERR_NOMEM;
    }
    memcpy(prom, comb + median_off, median_ent.length);
    ntfs_put_le16(prom + 0x08, (uint16_t)prom_len);
    ntfs_put_le16(prom + 0x0C, (uint16_t)(median_ent.flags | NTFS_IE_NODE));
    ntfs_put_sle64(prom + prom_len - 8u, left_vcn);
    free(comb);

    /* Insert promoted entry into parent at path[level - 1] */
    idx_node_t parent;
    if (path[level - 1u].is_root) {
        err = idx_load_root_node(ctx, &parent);
    } else {
        err = idx_load_block_node(ctx, path[level - 1u].vcn, &parent);
    }
    if (err != NTFS_OK) {
        (void)idx_write_block(ctx, node->vcn, orig_node_buf);
        (void)idx_free_block(ctx, left_vcn);
        free(orig_node_buf);
        free(prom);
        return err;
    }

    err = idx_insert_at_level(ctx, path, level - 1u, &parent,
                              path[level - 1u].entry_off, prom, prom_len);
    idx_node_free(&parent);
    free(prom);
    if (err != NTFS_OK) {
        /* Restore original node on disk so left half + median are never lost */
        (void)idx_write_block(ctx, node->vcn, orig_node_buf);
        (void)idx_free_block(ctx, left_vcn);
    }
    free(orig_node_buf);
    return err;
}

static ntfs_err_t idx_insert_generic(idx_ctx_t *ctx, ntfs_mft_ref_t indexed_file,
                                     const void *key, size_t key_len,
                                     const void *data, size_t data_len,
                                     bool case_sensitive) {
    idx_path_frame_t path[NTFS_INDEX_MAX_DEPTH];
    size_t depth = 0;
    idx_node_t leaf;
    size_t ins_off = 0;

    ntfs_err_t err = idx_search(ctx, (const uint8_t *)key, key_len, case_sensitive,
                                path, &depth, &leaf, &ins_off);
    if (err == NTFS_OK) {
        idx_node_free(&leaf);
        return NTFS_ERR_EXIST;
    }
    if (err != NTFS_ERR_NOENT) {
        return err;
    }

    size_t ent_len = idx_build_entry(ctx->is_i30, indexed_file, key, key_len,
                                     data, data_len, false, 0, NULL);
    uint8_t *ent_buf = (uint8_t *)malloc(ent_len);
    if (!ent_buf) {
        idx_node_free(&leaf);
        return NTFS_ERR_NOMEM;
    }
    idx_build_entry(ctx->is_i30, indexed_file, key, key_len,
                    data, data_len, false, 0, ent_buf);

    err = idx_insert_at_level(ctx, path, depth - 1u, &leaf, ins_off, ent_buf, ent_len);
    free(ent_buf);
    idx_node_free(&leaf);
    return err;
}

/* ==========================================================================
 * Generic B+ Tree Deletion (with Split-on-Delete & Empty Block Reclamation)
 * ========================================================================== */

/* Reclaim an empty INDX block at path[level] and detach it from parent path[level - 1]. */
static ntfs_err_t idx_reclaim_empty_block(idx_ctx_t *ctx,
                                          const idx_path_frame_t *path, size_t level,
                                          ntfs_vcn_t empty_vcn) {
    if (level == 0) {
        return idx_free_block(ctx, empty_vcn);
    }

    idx_node_t parent;
    ntfs_err_t err;
    if (path[level - 1u].is_root) {
        err = idx_load_root_node(ctx, &parent);
    } else {
        err = idx_load_block_node(ctx, path[level - 1u].vcn, &parent);
    }
    if (err != NTFS_OK) {
        return err;
    }

    size_t pe_off = path[level - 1u].entry_off;
    size_t p_end  = parent.hdr_off + parent.hdr.index_length;
    if (pe_off >= p_end) {
        idx_node_free(&parent);
        return NTFS_OK;
    }
    ntfs_index_entry_t pe;
    err = ntfs_index_entry_parse(parent.buf + pe_off, p_end - pe_off, &pe);
    if (err != NTFS_OK || (pe.flags & NTFS_IE_NODE) == 0u || pe.subnode_vcn != empty_vcn) {
        idx_node_free(&parent);
        return NTFS_OK;
    }

    size_t first_off = parent.hdr_off + parent.hdr.entries_offset;

    /*
     * Case 1: Parent has ONLY END(NODE -> empty_vcn).
     * Never free empty_vcn before detaching parent, and never turn a non-root internal node
     * into a leaf when siblings remain internal (preserves uniform B+ tree depth).
     */
    if (pe_off == first_off && (pe.flags & NTFS_IE_END) != 0u) {
        /* Check if entire ancestor spine up to root is single-entry [END -> child] */
        bool all_spine_empty = true;
        if (!parent.is_root) {
            for (size_t k = level - 1u; k > 0u; --k) {
                idx_node_t anc;
                ntfs_err_t aerr = path[k - 1u].is_root
                                      ? idx_load_root_node(ctx, &anc)
                                      : idx_load_block_node(ctx, path[k - 1u].vcn, &anc);
                if (aerr != NTFS_OK) {
                    all_spine_empty = false;
                    break;
                }
                size_t a_first = anc.hdr_off + anc.hdr.entries_offset;
                size_t a_end   = anc.hdr_off + anc.hdr.index_length;
                ntfs_index_entry_t ae;
                bool only_end = (path[k - 1u].entry_off == a_first &&
                                 ntfs_index_entry_parse(anc.buf + a_first, a_end - a_first, &ae) == NTFS_OK &&
                                 (ae.flags & NTFS_IE_END) != 0u &&
                                 (ae.flags & NTFS_IE_NODE) != 0u);
                idx_node_free(&anc);
                if (!only_end) {
                    all_spine_empty = false;
                    break;
                }
            }
        }

        if (all_spine_empty) {
            /* Entire B+ tree is empty: demote root to NTFS_INDEX_SMALL FIRST, then strip alloc/bitmap */
            idx_node_t root_n;
            if (parent.is_root) {
                root_n = parent;
            } else {
                idx_node_free(&parent);
                err = idx_load_root_node(ctx, &root_n);
                if (err != NTFS_OK) {
                    return err;
                }
            }
            size_t r_first = root_n.hdr_off + root_n.hdr.entries_offset;
            ntfs_put_le16(root_n.buf + r_first + 0x08, 16u);
            ntfs_put_le16(root_n.buf + r_first + 0x0C, NTFS_IE_END);
            root_n.hdr.index_length = root_n.hdr.entries_offset + 16u;
            root_n.hdr.flags        = NTFS_INDEX_SMALL;

            ntfs_runlist_t ia_rl, bm_rl;
            ntfs_runlist_init(&ia_rl);
            ntfs_runlist_init(&bm_rl);
            bool free_ia = false;
            bool free_bm = false;

            if (ctx->has_alloc && ctx->alloc_attr.non_resident) {
                (void)ntfs_runlist_merge(&ia_rl, &ctx->alloc_attr.runlist);
                free_ia = true;
            }
            if (ctx->has_bitmap && ctx->bitmap_attr.non_resident) {
                (void)ntfs_runlist_merge(&bm_rl, &ctx->bitmap_attr.runlist);
                free_bm = true;
            }

            /* Snapshot original $INDEX_ROOT value so strip failure can restore LARGE root */
            uint8_t *orig_root     = NULL;
            size_t   orig_root_len = 0;
            {
                size_t rval_off = ctx->root_attr_off + ctx->root_attr_hdr.value_offset;
                if (ntfs_range_ok(rval_off, ctx->root_attr_hdr.value_length, ctx->frs_size)) {
                    orig_root_len = ctx->root_attr_hdr.value_length;
                    orig_root     = (uint8_t *)malloc(orig_root_len);
                    if (orig_root) {
                        memcpy(orig_root, ctx->root_frs + rval_off, orig_root_len);
                    }
                }
            }

            err = idx_save_node(ctx, &root_n);
            idx_node_free(&root_n);
            if (err == NTFS_OK) {
                err = idx_strip_alloc_bitmap_across_al(ctx);
                if (err == NTFS_OK) {
                    if (ctx->has_alloc) {
                        ntfs_attr_close(&ctx->alloc_attr);
                        ctx->has_alloc = false;
                    }
                    if (ctx->has_bitmap) {
                        ntfs_attr_close(&ctx->bitmap_attr);
                        ctx->has_bitmap = false;
                    }
                    if (free_ia && ctx->vol->alloc) {
                        (void)ntfs_free_clusters(ctx->vol->alloc, &ia_rl);
                    }
                    if (free_bm && ctx->vol->alloc) {
                        (void)ntfs_free_clusters(ctx->vol->alloc, &bm_rl);
                    }
                    if (ctx->is_i30 && ctx->vol->indx_cache) {
                        ntfs_indx_cache_invalidate_dir(ctx->vol->indx_cache, ctx->mft_no);
                    }
                } else if (orig_root) {
                    /* Restore original LARGE $INDEX_ROOT so IA/BM are not orphaned behind SMALL root */
                    (void)idx_write_root_value(ctx, orig_root, orig_root_len);
                }
            }
            free(orig_root);
            ntfs_runlist_free(&ia_rl);
            ntfs_runlist_free(&bm_rl);
            return err;
        }
        /* Non-empty ancestor exists: fall through to leaf [END] fallback to preserve uniform depth */
    }

    /*
     * Case 2: PE is END(NODE -> empty_vcn) with a preceding entry PE_prev(NODE -> sib_vcn).
     * Demote PE_prev into the end of sib_vcn (if sib_vcn is a leaf with space) and point END -> sib_vcn,
     * preserving uniform B+ tree depth (every internal entry retains NTFS_IE_NODE).
     */
    if ((pe.flags & NTFS_IE_END) != 0u && pe_off > first_off) {
        size_t prev_off = first_off;
        size_t pos      = first_off;
        while (pos < pe_off) {
            ntfs_index_entry_t tmp;
            if (ntfs_index_entry_parse(parent.buf + pos, p_end - pos, &tmp) != NTFS_OK) {
                break;
            }
            prev_off = pos;
            pos += tmp.length;
        }
        ntfs_index_entry_t prev_e;
        if (pos == pe_off &&
            ntfs_index_entry_parse(parent.buf + prev_off, p_end - prev_off, &prev_e) == NTFS_OK &&
            (prev_e.flags & NTFS_IE_NODE) != 0u) {
            idx_node_t sib;
            if (idx_load_block_node(ctx, prev_e.subnode_vcn, &sib) == NTFS_OK) {
                size_t s_first = sib.hdr_off + sib.hdr.entries_offset;
                size_t s_end   = sib.hdr_off + sib.hdr.index_length;
                ntfs_index_entry_t s_fe;
                bool sib_is_leaf = (ntfs_index_entry_parse(sib.buf + s_first, s_end - s_first, &s_fe) == NTFS_OK &&
                                    (s_fe.flags & NTFS_IE_NODE) == 0u);
                size_t dem_len = (size_t)prev_e.length - 8u;
                if (sib_is_leaf && (size_t)sib.hdr.index_length + dem_len <= (size_t)sib.hdr.allocated_size) {
                    /* Walk sib to find actual END entry offset (handles non-16B END safely) */
                    size_t sib_ins = s_first;
                    size_t sib_end_len = 0;
                    while (sib_ins < s_end) {
                        ntfs_index_entry_t se;
                        if (ntfs_index_entry_parse(sib.buf + sib_ins, s_end - sib_ins, &se) != NTFS_OK) {
                            sib_end_len = 0;
                            break;
                        }
                        if ((se.flags & NTFS_IE_END) != 0u) {
                            sib_end_len = se.length;
                            break;
                        }
                        sib_ins += se.length;
                    }
                    if (sib_end_len >= 16u && sib_ins + sib_end_len <= s_end) {
                        memmove(sib.buf + sib_ins + dem_len, sib.buf + sib_ins, sib_end_len);
                        memcpy(sib.buf + sib_ins, parent.buf + prev_off, dem_len);
                        ntfs_put_le16(sib.buf + sib_ins + 0x08, (uint16_t)dem_len);
                        ntfs_put_le16(sib.buf + sib_ins + 0x0C, (uint16_t)(prev_e.flags & ~NTFS_IE_NODE));
                        sib.hdr.index_length += (uint32_t)dem_len;

                        if (idx_save_node(ctx, &sib) == NTFS_OK) {
                            ntfs_vcn_t sib_vcn = prev_e.subnode_vcn;
                            idx_node_free(&sib);
                            /* Remove prev_e from parent and redirect END -> sib_vcn */
                            memmove(parent.buf + prev_off, parent.buf + pe_off, p_end - pe_off);
                            parent.hdr.index_length -= prev_e.length;
                            ntfs_put_sle64(parent.buf + prev_off + pe.length - 8u, sib_vcn);
                            err = idx_save_node(ctx, &parent);
                            idx_node_free(&parent);
                            if (err == NTFS_OK) {
                                (void)idx_free_block(ctx, empty_vcn);
                            }
                            return err;
                        }
                    }
                }
                idx_node_free(&sib);
            }
        }
    }

    /*
     * Case 3: PE is a non-END internal key (NODE -> empty_vcn) followed by next_e(NODE -> sib_vcn).
     * Demote PE into the start of sib_vcn (if sib_vcn is a leaf with space) and remove PE from parent.
     */
    if ((pe.flags & NTFS_IE_END) == 0u && pe_off + pe.length < p_end) {
        size_t next_off = pe_off + pe.length;
        ntfs_index_entry_t next_e;
        if (ntfs_index_entry_parse(parent.buf + next_off, p_end - next_off, &next_e) == NTFS_OK &&
            (next_e.flags & NTFS_IE_NODE) != 0u) {
            idx_node_t sib;
            if (idx_load_block_node(ctx, next_e.subnode_vcn, &sib) == NTFS_OK) {
                size_t s_first = sib.hdr_off + sib.hdr.entries_offset;
                size_t s_end   = sib.hdr_off + sib.hdr.index_length;
                ntfs_index_entry_t s_fe;
                bool sib_is_leaf = (ntfs_index_entry_parse(sib.buf + s_first, s_end - s_first, &s_fe) == NTFS_OK &&
                                    (s_fe.flags & NTFS_IE_NODE) == 0u);
                size_t dem_len = (size_t)pe.length - 8u;
                if (sib_is_leaf && (size_t)sib.hdr.index_length + dem_len <= (size_t)sib.hdr.allocated_size) {
                    memmove(sib.buf + s_first + dem_len, sib.buf + s_first, s_end - s_first);
                    memcpy(sib.buf + s_first, parent.buf + pe_off, dem_len);
                    ntfs_put_le16(sib.buf + s_first + 0x08, (uint16_t)dem_len);
                    ntfs_put_le16(sib.buf + s_first + 0x0C, (uint16_t)(pe.flags & ~NTFS_IE_NODE));
                    sib.hdr.index_length += (uint32_t)dem_len;

                    if (idx_save_node(ctx, &sib) == NTFS_OK) {
                        idx_node_free(&sib);
                        memmove(parent.buf + pe_off, parent.buf + next_off, p_end - next_off);
                        parent.hdr.index_length -= pe.length;
                        err = idx_save_node(ctx, &parent);
                        idx_node_free(&parent);
                        if (err == NTFS_OK) {
                            (void)idx_free_block(ctx, empty_vcn);
                        }
                        return err;
                    }
                }
                idx_node_free(&sib);
            }
        }
    }

    /*
     * Fallback: keep empty_vcn as a valid empty leaf block [END] so parent retains uniform
     * NTFS_IE_NODE depth across all entries (valid in Windows NTFS B+ trees).
     */
    idx_node_free(&parent);
    uint8_t *blank = (uint8_t *)malloc(ctx->block_size);
    if (!blank) {
        return NTFS_ERR_NOMEM;
    }
    idx_init_block_buf(blank, ctx->block_size, empty_vcn);
    err = idx_write_block(ctx, empty_vcn, blank);
    free(blank);
    return err;
}

static ntfs_err_t idx_delete_generic(idx_ctx_t *ctx, const void *key, size_t key_len,
                                     bool case_sensitive) {
    idx_path_frame_t path[NTFS_INDEX_MAX_DEPTH];
    size_t depth = 0;
    idx_node_t node;
    size_t ent_off = 0;

    ntfs_err_t err = idx_search(ctx, (const uint8_t *)key, key_len, case_sensitive,
                                path, &depth, &node, &ent_off);
    if (err != NTFS_OK) {
        if (err == NTFS_ERR_NOENT) {
            idx_node_free(&node);
        }
        return err;
    }

    size_t n_end = node.hdr_off + node.hdr.index_length;
    ntfs_index_entry_t ent;
    err = ntfs_index_entry_parse(node.buf + ent_off, n_end - ent_off, &ent);
    if (err != NTFS_OK || (ent.flags & NTFS_IE_END) != 0u) {
        idx_node_free(&node);
        return NTFS_ERR_CORRUPT;
    }

    /* Case A: Leaf entry */
    if ((ent.flags & NTFS_IE_NODE) == 0u) {
        size_t after = ent_off + ent.length;
        memmove(node.buf + ent_off, node.buf + after, n_end - after);
        node.hdr.index_length -= ent.length;

        /* Check if INDX block is now empty */
        if (!node.is_root) {
            size_t first_off = node.hdr_off + node.hdr.entries_offset;
            ntfs_index_entry_t first_e;
            if (ntfs_index_entry_parse(node.buf + first_off,
                                       node.hdr.index_length - node.hdr.entries_offset,
                                       &first_e) == NTFS_OK &&
                (first_e.flags & NTFS_IE_END) != 0u &&
                (first_e.flags & NTFS_IE_NODE) == 0u) {
                ntfs_vcn_t vcn = node.vcn;
                idx_node_free(&node);
                return idx_reclaim_empty_block(ctx, path, depth - 1u, vcn);
            }
        }

        err = idx_save_node(ctx, &node);
        idx_node_free(&node);
        return err;
    }

    /* Case B: Internal entry -> find in-order successor S in right subtree */
    size_t next_off = ent_off + ent.length;
    if (next_off >= n_end) {
        idx_node_free(&node);
        return NTFS_ERR_CORRUPT;
    }
    ntfs_index_entry_t next_ent;
    err = ntfs_index_entry_parse(node.buf + next_off, n_end - next_off, &next_ent);
    if (err != NTFS_OK) {
        idx_node_free(&node);
        return err;
    }

    if ((next_ent.flags & NTFS_IE_NODE) == 0u) {
        /*
         * Right sibling has no child subtree (can happen after earlier empty-block reclaim).
         * Find in-order predecessor in ent.subnode_vcn instead, or if not possible, error.
         */
        idx_path_frame_t sub_path[NTFS_INDEX_MAX_DEPTH];
        memcpy(sub_path, path, depth * sizeof(idx_path_frame_t));
        size_t sdepth = depth;
        ntfs_vcn_t cur_vcn = ent.subnode_vcn;

        idx_node_t leaf;
        memset(&leaf, 0, sizeof(leaf));
        for (;;) {
            if (sdepth >= NTFS_INDEX_MAX_DEPTH) {
                idx_node_free(&node);
                return NTFS_ERR_CYCLE;
            }
            err = idx_load_block_node(ctx, cur_vcn, &leaf);
            if (err != NTFS_OK) {
                idx_node_free(&node);
                return err;
            }
            /* Walk to last non-END entry (and check END's subnode_vcn) */
            size_t pos      = leaf.hdr_off + leaf.hdr.entries_offset;
            size_t lend     = leaf.hdr_off + leaf.hdr.index_length;
            size_t last_off = pos;
            bool   has_key  = false;
            ntfs_index_entry_t e;
            while (pos < lend) {
                err = ntfs_index_entry_parse(leaf.buf + pos, lend - pos, &e);
                if (err != NTFS_OK) {
                    idx_node_free(&leaf);
                    idx_node_free(&node);
                    return err;
                }
                if ((e.flags & NTFS_IE_END) != 0u) {
                    if ((e.flags & NTFS_IE_NODE) != 0u) {
                        sub_path[sdepth].is_root   = false;
                        sub_path[sdepth].vcn       = leaf.vcn;
                        sub_path[sdepth].entry_off = pos;
                        cur_vcn = e.subnode_vcn;
                        sdepth++;
                        idx_node_free(&leaf);
                        goto pred_next;
                    }
                    break;
                }
                last_off = pos;
                has_key  = true;
                pos += e.length;
            }
            if (!has_key) {
                /* Empty [END] leaf block in ent.subnode_vcn */
                ntfs_vcn_t empty_vcn = leaf.vcn;
                idx_node_free(&leaf);
                if (sdepth == depth) {
                    size_t after_e = ent_off + ent.length;
                    memmove(node.buf + ent_off, node.buf + after_e, n_end - after_e);
                    node.hdr.index_length -= ent.length;
                    err = idx_save_node(ctx, &node);
                    idx_node_free(&node);
                    if (err == NTFS_OK) {
                        (void)idx_free_block(ctx, empty_vcn);
                    }
                    return err;
                }
                /* Multi-level empty leaf: backtrack up sub_path for any ancestor's last non-END key */
                for (size_t k = sdepth; k > depth; --k) {
                    idx_node_t anc;
                    if (idx_load_block_node(ctx, sub_path[k - 1u].vcn, &anc) != NTFS_OK) {
                        break;
                    }
                    size_t a_pos      = anc.hdr_off + anc.hdr.entries_offset;
                    size_t a_end      = anc.hdr_off + anc.hdr.index_length;
                    size_t a_last_off = 0;
                    bool   a_has_key  = false;
                    ntfs_index_entry_t a_last_e;
                    memset(&a_last_e, 0, sizeof(a_last_e));
                    while (a_pos < a_end) {
                        ntfs_index_entry_t tmp;
                        if (ntfs_index_entry_parse(anc.buf + a_pos, a_end - a_pos, &tmp) != NTFS_OK) {
                            a_has_key = false;
                            break;
                        }
                        if ((tmp.flags & NTFS_IE_END) != 0u) {
                            break;
                        }
                        a_last_off = a_pos;
                        a_last_e   = tmp;
                        a_has_key  = true;
                        a_pos += tmp.length;
                    }
                    if (a_has_key) {
                        /* Promote a_last_e into node FIRST (safe on ENOSPC/split-on-delete) */
                        bool a_had_node = (a_last_e.flags & NTFS_IE_NODE) != 0u;
                        size_t repl_len = a_had_node ? (size_t)a_last_e.length
                                                     : ((size_t)a_last_e.length + 8u);
                        uint8_t *repl = (uint8_t *)calloc(1u, repl_len);
                        if (!repl) {
                            idx_node_free(&anc);
                            idx_node_free(&node);
                            return NTFS_ERR_NOMEM;
                        }
                        memcpy(repl, anc.buf + a_last_off, a_last_e.length);
                        ntfs_put_le16(repl + 0x08, (uint16_t)repl_len);
                        ntfs_put_le16(repl + 0x0C, NTFS_IE_NODE);
                        ntfs_put_sle64(repl + repl_len - 8u, ent.subnode_vcn);

                        size_t after_e = ent_off + ent.length;
                        memmove(node.buf + ent_off, node.buf + after_e, n_end - after_e);
                        node.hdr.index_length -= ent.length;
                        err = idx_insert_at_level(ctx, path, depth - 1u, &node,
                                                  ent_off, repl, repl_len);
                        free(repl);
                        idx_node_free(&node);
                        if (err != NTFS_OK) {
                            idx_node_free(&anc);
                            return err;
                        }

                        /* Now remove a_last_e from anc, redirecting anc's END|NODE -> a_last_e.subnode_vcn */
                        size_t a_after = a_last_off + a_last_e.length;
                        memmove(anc.buf + a_last_off, anc.buf + a_after, a_end - a_after);
                        anc.hdr.index_length -= a_last_e.length;
                        if (a_had_node) {
                            ntfs_index_entry_t end_e;
                            if (ntfs_index_entry_parse(anc.buf + a_last_off,
                                                       anc.hdr_off + anc.hdr.index_length - a_last_off,
                                                       &end_e) == NTFS_OK &&
                                (end_e.flags & NTFS_IE_NODE) != 0u) {
                                ntfs_put_sle64(anc.buf + a_last_off + end_e.length - 8u,
                                               a_last_e.subnode_vcn);
                            }
                        } else {
                            ntfs_index_entry_t end_e;
                            if (ntfs_index_entry_parse(anc.buf + a_last_off,
                                                       anc.hdr_off + anc.hdr.index_length - a_last_off,
                                                       &end_e) == NTFS_OK &&
                                (end_e.flags & NTFS_IE_NODE) != 0u && end_e.length >= 24u) {
                                ntfs_put_le16(anc.buf + a_last_off + 0x08, (uint16_t)(end_e.length - 8u));
                                ntfs_put_le16(anc.buf + a_last_off + 0x0C,
                                              (uint16_t)(end_e.flags & ~NTFS_IE_NODE));
                                anc.hdr.index_length -= 8u;
                            }
                        }
                        err = idx_save_node(ctx, &anc);
                        idx_node_free(&anc);
                        if (err == NTFS_OK) {
                            (void)idx_free_block(ctx, empty_vcn);
                            for (size_t d = k; d < sdepth; ++d) {
                                (void)idx_free_block(ctx, sub_path[d].vcn);
                            }
                        }
                        return err;
                    }
                    idx_node_free(&anc);
                }
                /* Entire left subtree ent.subnode_vcn is an empty spine: delete ent & free spine */
                size_t after_e = ent_off + ent.length;
                memmove(node.buf + ent_off, node.buf + after_e, n_end - after_e);
                node.hdr.index_length -= ent.length;
                err = idx_save_node(ctx, &node);
                idx_node_free(&node);
                if (err == NTFS_OK) {
                    (void)idx_free_block(ctx, empty_vcn);
                    for (size_t d = depth; d < sdepth; ++d) {
                        (void)idx_free_block(ctx, sub_path[d].vcn);
                    }
                }
                return err;
            }
            /* Found last non-END entry at last_off in leaf: this IS the true in-order predecessor */
            ntfs_index_entry_t pred;
            err = ntfs_index_entry_parse(leaf.buf + last_off, lend - last_off, &pred);
            if (err != NTFS_OK) {
                idx_node_free(&leaf);
                idx_node_free(&node);
                return err;
            }
            bool pred_had_node = (pred.flags & NTFS_IE_NODE) != 0u;
            ntfs_vcn_t pred_child_vcn = pred.subnode_vcn;

            /* Build promoted entry from pred with NTFS_IE_NODE pointing to ent.subnode_vcn */
            size_t repl_len = pred_had_node ? (size_t)pred.length : ((size_t)pred.length + 8u);
            uint8_t *repl = (uint8_t *)calloc(1u, repl_len);
            if (!repl) {
                idx_node_free(&leaf);
                idx_node_free(&node);
                return NTFS_ERR_NOMEM;
            }
            memcpy(repl, leaf.buf + last_off, pred.length);
            ntfs_put_le16(repl + 0x08, (uint16_t)repl_len);
            ntfs_put_le16(repl + 0x0C, NTFS_IE_NODE);
            ntfs_put_sle64(repl + repl_len - 8u, ent.subnode_vcn);

            /* Update node FIRST via idx_insert_at_level so ENOSPC on split-on-delete never loses pred */
            size_t max_len  = idx_node_max_index_length(ctx, &node);
            bool will_split = ((size_t)node.hdr.index_length - ent.length + repl_len > max_len);
            size_t after_e  = ent_off + ent.length;
            memmove(node.buf + ent_off, node.buf + after_e, n_end - after_e);
            node.hdr.index_length -= ent.length;
            err = idx_insert_at_level(ctx, path, depth - 1u, &node, ent_off, repl, repl_len);
            free(repl);
            idx_node_free(&node);
            if (err != NTFS_OK) {
                idx_node_free(&leaf);
                return err;
            }

            /* Now remove pred from leaf; if pred had a child subtree, transfer it to leaf's END entry */
            size_t after_p = last_off + pred.length;
            memmove(leaf.buf + last_off, leaf.buf + after_p, lend - after_p);
            leaf.hdr.index_length -= pred.length;
            if (pred_had_node) {
                uint8_t *end_p = leaf.buf + last_off;
                memset(end_p, 0, 24u);
                ntfs_put_le16(end_p + 0x08, 24u);
                ntfs_put_le16(end_p + 0x0C, NTFS_IE_END | NTFS_IE_NODE);
                ntfs_put_sle64(end_p + 0x10, pred_child_vcn);
                leaf.hdr.index_length += 8u;
            }
            ntfs_vcn_t leaf_vcn = leaf.vcn;

            size_t lfirst = leaf.hdr_off + leaf.hdr.entries_offset;
            ntfs_index_entry_t lf_e;
            bool leaf_empty = (ntfs_index_entry_parse(leaf.buf + lfirst,
                                   leaf.hdr.index_length - leaf.hdr.entries_offset,
                                   &lf_e) == NTFS_OK &&
                               (lf_e.flags & NTFS_IE_END) != 0u &&
                               (lf_e.flags & NTFS_IE_NODE) == 0u);
            err = idx_save_node(ctx, &leaf);
            idx_node_free(&leaf);
            if (err == NTFS_OK && leaf_empty && !will_split) {
                err = idx_reclaim_empty_block(ctx, sub_path, sdepth, leaf_vcn);
            }
            return err;

        pred_next:
            continue;
        }
    }

    /* Normal Case B: descend right subtree (next_ent.subnode_vcn) to leftmost leaf */
    idx_path_frame_t sub_path[NTFS_INDEX_MAX_DEPTH];
    memcpy(sub_path, path, depth * sizeof(idx_path_frame_t));
    sub_path[depth - 1u].entry_off = next_off;
    size_t sdepth = depth;
    ntfs_vcn_t cur_vcn = next_ent.subnode_vcn;

    idx_node_t leaf;
    memset(&leaf, 0, sizeof(leaf));
    for (;;) {
        if (sdepth >= NTFS_INDEX_MAX_DEPTH) {
            idx_node_free(&node);
            return NTFS_ERR_CYCLE;
        }
        err = idx_load_block_node(ctx, cur_vcn, &leaf);
        if (err != NTFS_OK) {
            idx_node_free(&node);
            return err;
        }
        size_t first_off = leaf.hdr_off + leaf.hdr.entries_offset;
        size_t lend      = leaf.hdr_off + leaf.hdr.index_length;
        ntfs_index_entry_t first_e;
        err = ntfs_index_entry_parse(leaf.buf + first_off, lend - first_off, &first_e);
        if (err != NTFS_OK) {
            idx_node_free(&leaf);
            idx_node_free(&node);
            return err;
        }
        if ((first_e.flags & NTFS_IE_NODE) != 0u) {
            sub_path[sdepth].is_root   = false;
            sub_path[sdepth].vcn       = leaf.vcn;
            sub_path[sdepth].entry_off = first_off;
            cur_vcn = first_e.subnode_vcn;
            sdepth++;
            idx_node_free(&leaf);
            continue;
        }
        if ((first_e.flags & NTFS_IE_END) != 0u) {
            /*
             * Right subtree hit an empty [END] leaf block (from earlier fallback or split-on-delete).
             * If it is directly next_ent.subnode_vcn, redirect next_ent -> ent.subnode_vcn,
             * delete ent from node, and free the empty block (O(1), preserves uniform depth!).
             */
            ntfs_vcn_t empty_vcn = leaf.vcn;
            idx_node_free(&leaf);
            if (sdepth == depth) {
                ntfs_put_sle64(node.buf + next_off + next_ent.length - 8u, ent.subnode_vcn);
                size_t after_e = ent_off + ent.length;
                memmove(node.buf + ent_off, node.buf + after_e, n_end - after_e);
                node.hdr.index_length -= ent.length;
                err = idx_save_node(ctx, &node);
                idx_node_free(&node);
                if (err == NTFS_OK) {
                    (void)idx_free_block(ctx, empty_vcn);
                }
                return err;
            }
            /* Multi-level empty leaf: backtrack up sub_path for any ancestor key */
            for (size_t k = sdepth; k > depth; --k) {
                idx_node_t anc;
                if (idx_load_block_node(ctx, sub_path[k - 1u].vcn, &anc) != NTFS_OK) {
                    break;
                }
                size_t a_first = anc.hdr_off + anc.hdr.entries_offset;
                size_t a_end   = anc.hdr_off + anc.hdr.index_length;
                ntfs_index_entry_t ae;
                if (ntfs_index_entry_parse(anc.buf + a_first, a_end - a_first, &ae) == NTFS_OK &&
                    (ae.flags & NTFS_IE_END) == 0u) {
                    /* Promote ae into node FIRST so ENOSPC on split-on-delete never loses ae */
                    size_t repl_len = (size_t)ae.length;
                    uint8_t *repl = (uint8_t *)calloc(1u, repl_len);
                    if (!repl) {
                        idx_node_free(&anc);
                        idx_node_free(&node);
                        return NTFS_ERR_NOMEM;
                    }
                    memcpy(repl, anc.buf + a_first, repl_len);
                    ntfs_put_sle64(repl + repl_len - 8u, ent.subnode_vcn);

                    size_t after_e = ent_off + ent.length;
                    memmove(node.buf + ent_off, node.buf + after_e, n_end - after_e);
                    node.hdr.index_length -= ent.length;
                    err = idx_insert_at_level(ctx, path, depth - 1u, &node,
                                              ent_off, repl, repl_len);
                    free(repl);
                    idx_node_free(&node);
                    if (err != NTFS_OK) {
                        idx_node_free(&anc);
                        return err;
                    }

                    /* Now remove ae from anc, save anc, and free empty_vcn + detached empty spine */
                    memmove(anc.buf + a_first, anc.buf + a_first + ae.length,
                            a_end - (a_first + ae.length));
                    anc.hdr.index_length -= ae.length;
                    err = idx_save_node(ctx, &anc);
                    idx_node_free(&anc);
                    if (err == NTFS_OK) {
                        (void)idx_free_block(ctx, empty_vcn);
                        for (size_t d = k; d < sdepth; ++d) {
                            (void)idx_free_block(ctx, sub_path[d].vcn);
                        }
                    }
                    return err;
                }
                idx_node_free(&anc);
            }
            /* Entire right subtree next_ent.subnode_vcn is an empty spine: redirect & free spine */
            ntfs_put_sle64(node.buf + next_off + next_ent.length - 8u, ent.subnode_vcn);
            size_t after_e = ent_off + ent.length;
            memmove(node.buf + ent_off, node.buf + after_e, n_end - after_e);
            node.hdr.index_length -= ent.length;
            err = idx_save_node(ctx, &node);
            idx_node_free(&node);
            if (err == NTFS_OK) {
                (void)idx_free_block(ctx, empty_vcn);
                for (size_t d = depth; d < sdepth; ++d) {
                    (void)idx_free_block(ctx, sub_path[d].vcn);
                }
            }
            return err;
        }

        /* Found successor S at first_off in leaf */
        size_t repl_len = (size_t)first_e.length + 8u;
        uint8_t *repl = (uint8_t *)calloc(1u, repl_len);
        if (!repl) {
            idx_node_free(&leaf);
            idx_node_free(&node);
            return NTFS_ERR_NOMEM;
        }
        memcpy(repl, leaf.buf + first_off, first_e.length);
        ntfs_put_le16(repl + 0x08, (uint16_t)repl_len);
        ntfs_put_le16(repl + 0x0C, NTFS_IE_NODE);
        ntfs_put_sle64(repl + repl_len - 8u, ent.subnode_vcn);

        /* Check whether replacing ent with repl fits in node without splitting */
        size_t max_len = idx_node_max_index_length(ctx, &node);
        bool will_split = ((size_t)node.hdr.index_length - ent.length + repl_len > max_len);

        /* Update node FIRST via idx_insert_at_level so ENOSPC on split-on-delete never loses S */
        size_t after_e = ent_off + ent.length;
        memmove(node.buf + ent_off, node.buf + after_e, n_end - after_e);
        node.hdr.index_length -= ent.length;

        err = idx_insert_at_level(ctx, path, depth - 1u, &node, ent_off, repl, repl_len);
        free(repl);
        idx_node_free(&node);
        if (err != NTFS_OK) {
            idx_node_free(&leaf);
            return err;
        }

        /* Now safely delete S from leaf and save leaf */
        size_t after_s = first_off + first_e.length;
        memmove(leaf.buf + first_off, leaf.buf + after_s, lend - after_s);
        leaf.hdr.index_length -= first_e.length;
        ntfs_vcn_t leaf_vcn = leaf.vcn;

        ntfs_index_entry_t check_e;
        bool leaf_empty = (ntfs_index_entry_parse(leaf.buf + first_off,
                               leaf.hdr.index_length - leaf.hdr.entries_offset,
                               &check_e) == NTFS_OK &&
                           (check_e.flags & NTFS_IE_END) != 0u &&
                           (check_e.flags & NTFS_IE_NODE) == 0u);

        err = idx_save_node(ctx, &leaf);
        idx_node_free(&leaf);
        if (err == NTFS_OK && leaf_empty && !will_split) {
            sub_path[depth - 1u].entry_off = ent_off + repl_len;
            err = idx_reclaim_empty_block(ctx, sub_path, sdepth, leaf_vcn);
        }
        return err;
    }
}

/* ==========================================================================
 * Directory ($I30) Public API
 * ========================================================================== */

static size_t build_lookup_fn_key(const uint8_t *name_utf16le, size_t name_chars,
                                  uint8_t *out_key) {
    memset(out_key, 0, 0x42u);
    out_key[0x40] = (uint8_t)name_chars;
    out_key[0x41] = NTFS_FN_WIN32;
    if (name_chars > 0) {
        memcpy(out_key + 0x42u, name_utf16le, name_chars * 2u);
    }
    return 0x42u + name_chars * 2u;
}

ntfs_err_t ntfs_dir_lookup(ntfs_volume_t *vol, ntfs_mft_no_t dir_mft_no,
                           const uint8_t *name_utf16le, size_t name_chars,
                           bool case_sensitive,
                           ntfs_mft_ref_t *out_ref, ntfs_file_name_t *out_fn) {
    if (!vol || !name_utf16le || name_chars == 0 || name_chars > NTFS_MAX_NAME_CHARS) {
        return NTFS_ERR_INVAL;
    }

    pthread_mutex_lock(&vol->dir_op_locks[dir_mft_no & 63u]);
    idx_ctx_t ctx;
    ntfs_err_t err = idx_ctx_open(vol, dir_mft_no, NTFS_IDX_NAME_I30, 4u, &ctx);
    if (err != NTFS_OK) {
        pthread_mutex_unlock(&vol->dir_op_locks[dir_mft_no & 63u]);
        return err;
    }

    bool eff_cs = idx_effective_cs(&ctx, case_sensitive);

    uint8_t key_buf[0x42u + NTFS_MAX_NAME_CHARS * 2u];
    size_t key_len = build_lookup_fn_key(name_utf16le, name_chars, key_buf);

    idx_node_t found_node;
    size_t found_off = 0;
    /* Always prefer exact-case match first so case-colliding siblings in subtrees are never masked */
    err = idx_search(&ctx, key_buf, key_len, true, NULL, NULL, &found_node, &found_off);
    if (err == NTFS_ERR_NOENT && !eff_cs) {
        idx_node_free(&found_node);
        err = idx_search(&ctx, key_buf, key_len, false, NULL, NULL, &found_node, &found_off);
    }
    if (err == NTFS_OK) {
        ntfs_index_entry_t ent;
        size_t n_end = found_node.hdr_off + found_node.hdr.index_length;
        err = ntfs_index_entry_parse(found_node.buf + found_off, n_end - found_off, &ent);
        if (err == NTFS_OK) {
            if (out_ref) {
                *out_ref = ent.indexed_file;
            }
            if (out_fn) {
                err = ntfs_file_name_parse(ent.key, ent.key_length, out_fn);
            }
        }
        idx_node_free(&found_node);
    } else if (err == NTFS_ERR_NOENT) {
        idx_node_free(&found_node);
    }

    idx_ctx_close(&ctx);
    pthread_mutex_unlock(&vol->dir_op_locks[dir_mft_no & 63u]);
    return err;
}

/* Recursive in-order traversal for ntfs_dir_enum / ntfs_dir_enum_after */
typedef struct enum_state {
    idx_ctx_t       *ctx;
    uint64_t         start_cookie;
    uint64_t         ordinal;
    const uint8_t   *after_name;
    size_t           after_chars;
    ntfs_dir_enum_cb cb;
    void            *cb_ctx;
    bool             stopped;
    ntfs_vcn_t       ancestors[NTFS_INDEX_MAX_DEPTH];
    size_t           depth;
} enum_state_t;

static ntfs_err_t enum_walk_node(enum_state_t *st, const idx_node_t *node) {
    size_t pos = node->hdr_off + node->hdr.entries_offset;
    size_t end = node->hdr_off + node->hdr.index_length;

    while (pos < end && !st->stopped) {
        ntfs_index_entry_t ent;
        ntfs_err_t err = ntfs_index_entry_parse(node->buf + pos, end - pos, &ent);
        if (err != NTFS_OK) {
            return err;
        }

        /* For key-based resume (ntfs_dir_enum_after), compare entry key against after_name */
        int key_cmp = 1;
        if (st->after_name != NULL && st->after_chars > 0u &&
            (ent.flags & NTFS_IE_END) == 0u && ent.key_length >= 0x42u) {
            size_t nchars = ent.key[0x40];
            if (0x42u + nchars * 2u > ent.key_length) {
                nchars = (ent.key_length - 0x42u) / 2u;
            }
            key_cmp = ntfs_collate_filename(&st->ctx->vol->upcase,
                                            ent.key + 0x42u, nchars,
                                            st->after_name, st->after_chars);
        }

        /* Only descend left subtree if keys in it can be > after_name */
        if ((ent.flags & NTFS_IE_NODE) != 0u &&
            ((ent.flags & NTFS_IE_END) != 0u || key_cmp > 0)) {
            if (st->depth >= NTFS_INDEX_MAX_DEPTH) {
                return NTFS_ERR_CYCLE;
            }
            for (size_t i = 0; i < st->depth; ++i) {
                if (st->ancestors[i] == ent.subnode_vcn) {
                    return NTFS_ERR_CYCLE;
                }
            }
            idx_node_t child;
            err = idx_load_block_node(st->ctx, ent.subnode_vcn, &child);
            if (err != NTFS_OK) {
                return err;
            }
            st->ancestors[st->depth++] = ent.subnode_vcn;
            err = enum_walk_node(st, &child);
            st->depth--;
            idx_node_free(&child);
            if (err != NTFS_OK || st->stopped) {
                return err;
            }
        }

        if ((ent.flags & NTFS_IE_END) != 0u) {
            break;
        }

        st->ordinal++;
        bool emit = (st->after_name != NULL && st->after_chars > 0u)
                        ? (key_cmp > 0)
                        : (st->ordinal > st->start_cookie);
        if (emit) {
            ntfs_file_name_t fn;
            if (ntfs_file_name_parse(ent.key, ent.key_length, &fn) == NTFS_OK) {
                if (!st->cb(ent.indexed_file, &fn, st->ordinal, st->cb_ctx)) {
                    st->stopped = true;
                    return NTFS_OK;
                }
            }
        }

        pos += ent.length;
    }

    return NTFS_OK;
}

ntfs_err_t ntfs_dir_enum(ntfs_volume_t *vol, ntfs_mft_no_t dir_mft_no,
                         uint64_t start_cookie, ntfs_dir_enum_cb cb, void *ctx_arg) {
    if (!vol || !cb) {
        return NTFS_ERR_INVAL;
    }

    pthread_mutex_lock(&vol->dir_op_locks[dir_mft_no & 63u]);
    idx_ctx_t ctx;
    ntfs_err_t err = idx_ctx_open(vol, dir_mft_no, NTFS_IDX_NAME_I30, 4u, &ctx);
    if (err != NTFS_OK) {
        pthread_mutex_unlock(&vol->dir_op_locks[dir_mft_no & 63u]);
        return err;
    }

    idx_node_t root_node;
    err = idx_load_root_node(&ctx, &root_node);
    if (err != NTFS_OK) {
        idx_ctx_close(&ctx);
        pthread_mutex_unlock(&vol->dir_op_locks[dir_mft_no & 63u]);
        return err;
    }

    enum_state_t st;
    memset(&st, 0, sizeof(st));
    st.ctx          = &ctx;
    st.start_cookie = start_cookie;
    st.cb           = cb;
    st.cb_ctx       = ctx_arg;

    err = enum_walk_node(&st, &root_node);
    idx_node_free(&root_node);
    idx_ctx_close(&ctx);
    pthread_mutex_unlock(&vol->dir_op_locks[dir_mft_no & 63u]);
    return err;
}

ntfs_err_t ntfs_dir_enum_after(ntfs_volume_t *vol, ntfs_mft_no_t dir_mft_no,
                               const uint8_t *after_name_utf16le, size_t after_name_chars,
                               ntfs_dir_enum_cb cb, void *ctx_arg) {
    if (!vol || !cb) {
        return NTFS_ERR_INVAL;
    }
    if (!after_name_utf16le || after_name_chars == 0u) {
        return ntfs_dir_enum(vol, dir_mft_no, 0u, cb, ctx_arg);
    }

    pthread_mutex_lock(&vol->dir_op_locks[dir_mft_no & 63u]);
    idx_ctx_t ctx;
    ntfs_err_t err = idx_ctx_open(vol, dir_mft_no, NTFS_IDX_NAME_I30, 4u, &ctx);
    if (err != NTFS_OK) {
        pthread_mutex_unlock(&vol->dir_op_locks[dir_mft_no & 63u]);
        return err;
    }

    idx_node_t root_node;
    err = idx_load_root_node(&ctx, &root_node);
    if (err != NTFS_OK) {
        idx_ctx_close(&ctx);
        pthread_mutex_unlock(&vol->dir_op_locks[dir_mft_no & 63u]);
        return err;
    }

    enum_state_t st;
    memset(&st, 0, sizeof(st));
    st.ctx         = &ctx;
    st.after_name  = after_name_utf16le;
    st.after_chars = after_name_chars;
    st.cb          = cb;
    st.cb_ctx      = ctx_arg;

    err = enum_walk_node(&st, &root_node);
    idx_node_free(&root_node);
    idx_ctx_close(&ctx);
    pthread_mutex_unlock(&vol->dir_op_locks[dir_mft_no & 63u]);
    return err;
}

ntfs_err_t ntfs_dir_insert(ntfs_volume_t *vol, ntfs_mft_no_t dir_mft_no,
                           ntfs_mft_ref_t file_ref, const ntfs_file_name_t *fn,
                           bool case_sensitive) {
    if (!vol || !fn || fn->name_len == 0) {
        return NTFS_ERR_INVAL;
    }
    if (vol->opts.read_only) {
        return NTFS_ERR_ROFS;
    }

    uint8_t fn_buf[0x42u + NTFS_MAX_NAME_CHARS * 2u];
    size_t  fn_len = 0;
    ntfs_err_t err = ntfs_file_name_serialize(fn, fn_buf, sizeof(fn_buf), &fn_len);
    if (err != NTFS_OK) {
        return err;
    }

    pthread_mutex_lock(&vol->dir_op_locks[dir_mft_no & 63u]);
    idx_ctx_t ctx;
    err = idx_ctx_open(vol, dir_mft_no, NTFS_IDX_NAME_I30, 4u, &ctx);
    if (err != NTFS_OK) {
        pthread_mutex_unlock(&vol->dir_op_locks[dir_mft_no & 63u]);
        return err;
    }

    bool eff_cs = idx_effective_cs(&ctx, case_sensitive);
    err = idx_insert_generic(&ctx, file_ref, fn_buf, fn_len, NULL, 0, eff_cs);
    idx_ctx_close(&ctx);
    pthread_mutex_unlock(&vol->dir_op_locks[dir_mft_no & 63u]);
    return err;
}

ntfs_err_t ntfs_dir_delete(ntfs_volume_t *vol, ntfs_mft_no_t dir_mft_no,
                           const uint8_t *name_utf16le, size_t name_chars,
                           bool case_sensitive) {
    if (!vol || !name_utf16le || name_chars == 0 || name_chars > NTFS_MAX_NAME_CHARS) {
        return NTFS_ERR_INVAL;
    }
    if (vol->opts.read_only) {
        return NTFS_ERR_ROFS;
    }

    pthread_mutex_lock(&vol->dir_op_locks[dir_mft_no & 63u]);
    idx_ctx_t ctx;
    ntfs_err_t err = idx_ctx_open(vol, dir_mft_no, NTFS_IDX_NAME_I30, 4u, &ctx);
    if (err != NTFS_OK) {
        pthread_mutex_unlock(&vol->dir_op_locks[dir_mft_no & 63u]);
        return err;
    }

    bool eff_cs = idx_effective_cs(&ctx, case_sensitive);
    uint8_t key_buf[0x42u + NTFS_MAX_NAME_CHARS * 2u];
    size_t key_len = build_lookup_fn_key(name_utf16le, name_chars, key_buf);

    /* Prefer exact-case match first even in CI mode so we never delete a wrong-case sibling */
    err = idx_delete_generic(&ctx, key_buf, key_len, true);
    if (err == NTFS_ERR_NOENT && !eff_cs) {
        err = idx_delete_generic(&ctx, key_buf, key_len, false);
    }
    idx_ctx_close(&ctx);
    pthread_mutex_unlock(&vol->dir_op_locks[dir_mft_no & 63u]);
    return err;
}

ntfs_err_t ntfs_dir_update_fn(ntfs_volume_t *vol, ntfs_mft_no_t dir_mft_no,
                              ntfs_mft_ref_t file_ref, const ntfs_file_name_t *fn) {
    if (!vol || !fn || fn->name_len == 0) {
        return NTFS_ERR_INVAL;
    }
    if (vol->opts.read_only) {
        return NTFS_ERR_ROFS;
    }

    uint8_t fn_buf[0x42u + NTFS_MAX_NAME_CHARS * 2u];
    size_t  fn_len = 0;
    ntfs_err_t err = ntfs_file_name_serialize(fn, fn_buf, sizeof(fn_buf), &fn_len);
    if (err != NTFS_OK) {
        return err;
    }

    pthread_mutex_lock(&vol->dir_op_locks[dir_mft_no & 63u]);
    idx_ctx_t ctx;
    err = idx_ctx_open(vol, dir_mft_no, NTFS_IDX_NAME_I30, 4u, &ctx);
    if (err != NTFS_OK) {
        pthread_mutex_unlock(&vol->dir_op_locks[dir_mft_no & 63u]);
        return err;
    }

    idx_node_t node;
    size_t ent_off = 0;
    err = idx_search(&ctx, fn_buf, fn_len, true, NULL, NULL, &node, &ent_off);
    if (err == NTFS_ERR_NOENT) {
        idx_node_free(&node);
        err = idx_search(&ctx, fn_buf, fn_len, false, NULL, NULL, &node, &ent_off);
    }
    if (err != NTFS_OK) {
        if (err == NTFS_ERR_NOENT) {
            idx_node_free(&node);
        }
        idx_ctx_close(&ctx);
        pthread_mutex_unlock(&vol->dir_op_locks[dir_mft_no & 63u]);
        return err;
    }

    size_t n_end = node.hdr_off + node.hdr.index_length;
    ntfs_index_entry_t ent;
    err = ntfs_index_entry_parse(node.buf + ent_off, n_end - ent_off, &ent);
    if (err != NTFS_OK) {
        idx_node_free(&node);
        idx_ctx_close(&ctx);
        pthread_mutex_unlock(&vol->dir_op_locks[dir_mft_no & 63u]);
        return err;
    }

    if (ent.key_length == fn_len && ent.key_length >= 0x42u &&
        NTFS_MFT_NO(ent.indexed_file) == NTFS_MFT_NO(file_ref)) {
        ntfs_put_le64(node.buf + ent_off + 0x00, file_ref);
        /* Update only the 0x40-byte duplicated info header, preserving original name casing & type */
        memcpy(node.buf + ent_off + 16u, fn_buf, 0x40u);
        err = idx_save_node(&ctx, &node);
    } else if (NTFS_MFT_NO(ent.indexed_file) != NTFS_MFT_NO(file_ref)) {
        err = NTFS_ERR_NOENT;
    } else {
        err = NTFS_ERR_CORRUPT;
    }

    idx_node_free(&node);
    idx_ctx_close(&ctx);
    pthread_mutex_unlock(&vol->dir_op_locks[dir_mft_no & 63u]);
    return err;
}

static bool dir_is_empty_cb(ntfs_mft_ref_t ref, const ntfs_file_name_t *fn,
                            uint64_t cookie, void *ctx) {
    NTFS_UNUSED(ref);
    NTFS_UNUSED(cookie);
    /* Ignore "." self-entry if present (e.g. root directory) */
    if (fn->name_len == 1u && fn->name_utf16le[0] == '.' && fn->name_utf16le[1] == 0u) {
        return true;
    }
    bool *empty = (bool *)ctx;
    *empty = false;
    return false;
}

ntfs_err_t ntfs_dir_is_empty(ntfs_volume_t *vol, ntfs_mft_no_t dir_mft_no,
                             bool *out_empty) {
    if (!vol || !out_empty) {
        return NTFS_ERR_INVAL;
    }
    *out_empty = true;
    return ntfs_dir_enum(vol, dir_mft_no, 0, dir_is_empty_cb, out_empty);
}

/* Check whether an $ATTRIBUTE_LIST entry refers to an $I30 index attribute. */
static bool al_entry_is_i30(uint32_t type, uint8_t name_len, const uint8_t *name_ptr) {
    if (type != NTFS_AT_INDEX_ROOT &&
        type != NTFS_AT_INDEX_ALLOCATION &&
        type != NTFS_AT_BITMAP) {
        return false;
    }
    return name_len == 4u && name_ptr != NULL &&
           memcmp(name_ptr, NTFS_IDX_NAME_I30, 8u) == 0;
}

ntfs_err_t ntfs_dir_rebuild(ntfs_volume_t *vol, ntfs_mft_no_t dir_mft_no,
                            const ntfs_dir_rebuild_item_t *items, size_t count) {
    if (!vol || (count > 0 && !items)) {
        return NTFS_ERR_INVAL;
    }
    if (vol->opts.read_only) {
        return NTFS_ERR_ROFS;
    }

    size_t frs_size = vol->boot.mft_record_size;
    uint8_t *frs = (uint8_t *)malloc(frs_size);
    if (!frs) {
        return NTFS_ERR_NOMEM;
    }

    pthread_mutex_lock(&vol->dir_op_locks[dir_mft_no & 63u]);

    ntfs_err_t err = ntfs_mft_read_record(vol, dir_mft_no, frs);
    if (err != NTFS_OK) {
        pthread_mutex_unlock(&vol->dir_op_locks[dir_mft_no & 63u]);
        free(frs);
        return err;
    }

    ntfs_mft_hdr_t base_hdr;
    err = ntfs_mft_parse_hdr(frs, frs_size, &base_hdr);
    if (err != NTFS_OK) {
        pthread_mutex_unlock(&vol->dir_op_locks[dir_mft_no & 63u]);
        free(frs);
        return err;
    }
    ntfs_mft_ref_t base_ref = NTFS_MAKE_MFT_REF(dir_mft_no, base_hdr.sequence_number);

    /* Collect existing $INDEX_ALLOCATION / $BITMAP runlists; defer free until FRS write succeeds */
    ntfs_runlist_t old_ia_rl, old_bm_rl;
    ntfs_runlist_init(&old_ia_rl);
    ntfs_runlist_init(&old_bm_rl);
    bool free_old_ia = false;
    bool free_old_bm = false;

    ntfs_attr_handle_t old_ia;
    if (ntfs_attr_open(vol, dir_mft_no, NTFS_AT_INDEX_ALLOCATION,
                       NTFS_IDX_NAME_I30, 4u, &old_ia) == NTFS_OK) {
        if (old_ia.non_resident && ntfs_runlist_merge(&old_ia_rl, &old_ia.runlist) == NTFS_OK) {
            free_old_ia = true;
        }
        ntfs_attr_close(&old_ia);
    }
    ntfs_attr_handle_t old_bm;
    if (ntfs_attr_open(vol, dir_mft_no, NTFS_AT_BITMAP,
                       NTFS_IDX_NAME_I30, 4u, &old_bm) == NTFS_OK) {
        if (old_bm.non_resident && ntfs_runlist_merge(&old_bm_rl, &old_bm.runlist) == NTFS_OK) {
            free_old_bm = true;
        }
        ntfs_attr_close(&old_bm);
    }

    /* Pre-spill on unmodified base FRS BEFORE stripping $I30 so disk is never left without $I30.
     * Reserve 80B for fresh small $INDEX_ROOT + 40B for resident $ATTRIBUTE_LIST entry growth. */
    {
        const size_t min_ir_bytes  = 80u;       /* NTFS_ALIGN8(24 + 8) + 48 */
        const size_t al_grow_bytes = 40u;       /* ir_al_ent */
        for (int sp = 0; sp < 4; ++sp) {
            ntfs_mft_hdr_t chdr;
            if (ntfs_mft_parse_hdr(frs, frs_size, &chdr) != NTFS_OK) {
                err = NTFS_ERR_CORRUPT;
                break;
            }
            size_t base_i30_bytes = 0;
            ntfs_attr_iter_t it;
            if (ntfs_attr_iter_init(frs, frs_size, &it) == NTFS_OK) {
                ntfs_attr_hdr_t ah_s;
                size_t aoff_s = 0;
                while (ntfs_attr_iter_next(&it, &ah_s, &aoff_s) == NTFS_OK) {
                    const uint8_t *aname = (ah_s.name_length > 0 &&
                                            ntfs_range_ok(aoff_s + ah_s.name_offset,
                                                          (size_t)ah_s.name_length * 2u, frs_size))
                                               ? (frs + aoff_s + ah_s.name_offset)
                                               : NULL;
                    if (al_entry_is_i30(ah_s.type, ah_s.name_length, aname)) {
                        base_i30_bytes += ah_s.length;
                    }
                }
            }
            size_t raw_free = (chdr.bytes_allocated > chdr.bytes_in_use)
                                  ? (size_t)(chdr.bytes_allocated - chdr.bytes_in_use)
                                  : 0u;
            size_t free_after_del = raw_free + base_i30_bytes;
            ntfs_attr_hdr_t al_chk_h;
            size_t al_chk_o = 0;
            bool nr_al_tight = (raw_free < 24u &&
                                ntfs_frs_find_attr(frs, frs_size, NTFS_AT_ATTRIBUTE_LIST, NULL, 0,
                                                   &al_chk_h, &al_chk_o) == NTFS_OK &&
                                al_chk_h.non_resident != 0u);
            if (free_after_del >= min_ir_bytes + al_grow_bytes && !nr_al_tight) {
                break;
            }
            ntfs_err_t serr = ntfs_mft_spill_to_extension(vol, dir_mft_no, frs);
            if (serr != NTFS_OK) {
                if (free_after_del < min_ir_bytes || nr_al_tight) {
                    err = serr;
                }
                break;
            }
        }
        if (err != NTFS_OK) {
            ntfs_runlist_free(&old_ia_rl);
            ntfs_runlist_free(&old_bm_rl);
            pthread_mutex_unlock(&vol->dir_op_locks[dir_mft_no & 63u]);
            free(frs);
            return err;
        }
    }

    /* Snapshot post-spill base FRS for rollback if post-write AL update fails */
    uint8_t *orig_frs = (uint8_t *)malloc(frs_size);
    if (!orig_frs) {
        ntfs_runlist_free(&old_ia_rl);
        ntfs_runlist_free(&old_bm_rl);
        pthread_mutex_unlock(&vol->dir_op_locks[dir_mft_no & 63u]);
        free(frs);
        return NTFS_ERR_NOMEM;
    }
    memcpy(orig_frs, frs, frs_size);

    /* Check if directory has an $ATTRIBUTE_LIST (post-spill) and read it (propagating errors) */
    bool     has_al   = false;
    bool     al_nr    = false;
    uint8_t *al_buf   = NULL;
    size_t   al_len   = 0;
    ntfs_attr_hdr_t al_hdr;
    size_t   al_off   = 0;
    if (ntfs_frs_find_attr(frs, frs_size, NTFS_AT_ATTRIBUTE_LIST, NULL, 0,
                           &al_hdr, &al_off) == NTFS_OK) {
        has_al = true;
        al_nr  = (al_hdr.non_resident != 0u);
        ntfs_attr_handle_t al_h;
        err = ntfs_attr_open(vol, dir_mft_no, NTFS_AT_ATTRIBUTE_LIST, NULL, 0, &al_h);
        if (err == NTFS_OK) {
            if (al_h.data_size > 262144u) {
                err = NTFS_ERR_CORRUPT;
            } else if (al_h.data_size > 0u) {
                al_buf = (uint8_t *)malloc((size_t)al_h.data_size);
                if (!al_buf) {
                    err = NTFS_ERR_NOMEM;
                } else {
                    size_t got = 0;
                    err = ntfs_attr_pread(&al_h, al_buf, (size_t)al_h.data_size, 0, &got);
                    if (err == NTFS_OK) {
                        al_len = got;
                    }
                }
            }
            ntfs_attr_close(&al_h);
        }
        if (err != NTFS_OK) {
            free(orig_frs);
            free(al_buf);
            ntfs_runlist_free(&old_ia_rl);
            ntfs_runlist_free(&old_bm_rl);
            pthread_mutex_unlock(&vol->dir_op_locks[dir_mft_no & 63u]);
            free(frs);
            return err;
        }
    }

    /* Delete existing $INDEX_ROOT, $INDEX_ALLOCATION, $BITMAP for $I30 from base FRS */
    ntfs_attr_hdr_t ah;
    size_t aoff = 0;
    while (ntfs_frs_find_attr(frs, frs_size, NTFS_AT_INDEX_ROOT,
                              NTFS_IDX_NAME_I30, 4u, &ah, &aoff) == NTFS_OK) {
        (void)ntfs_frs_delete_attr_at(frs, frs_size, aoff);
    }
    while (ntfs_frs_find_attr(frs, frs_size, NTFS_AT_INDEX_ALLOCATION,
                              NTFS_IDX_NAME_I30, 4u, &ah, &aoff) == NTFS_OK) {
        (void)ntfs_frs_delete_attr_at(frs, frs_size, aoff);
    }
    while (ntfs_frs_find_attr(frs, frs_size, NTFS_AT_BITMAP,
                              NTFS_IDX_NAME_I30, 4u, &ah, &aoff) == NTFS_OK) {
        (void)ntfs_frs_delete_attr_at(frs, frs_size, aoff);
    }

    /* Build fresh empty small $INDEX_ROOT (48 bytes = 16 + 16 + 16) */
    uint8_t empty_root[48];
    memset(empty_root, 0, sizeof(empty_root));
    ntfs_put_le32(empty_root + 0x00, NTFS_AT_FILE_NAME);
    ntfs_put_le32(empty_root + 0x04, NTFS_COLLATION_FILENAME);
    uint32_t ir_bpc = vol->boot.bytes_per_cluster;
    uint32_t ir_bsz = vol->boot.index_block_size;
    ntfs_put_le32(empty_root + 0x08, ir_bsz);
    empty_root[0x0C] = (uint8_t)((ir_bsz >= ir_bpc && ir_bpc > 0u)
                                     ? (ir_bsz / ir_bpc)
                                     : (ir_bsz / 512u));

    ntfs_index_hdr_t rhdr;
    rhdr.entries_offset = 16u;
    rhdr.index_length   = 32u;
    rhdr.allocated_size = 32u;
    rhdr.flags          = NTFS_INDEX_SMALL;
    write_index_hdr(empty_root + 0x10, &rhdr);

    ntfs_put_le16(empty_root + 0x20 + 0x08, 16u);
    ntfs_put_le16(empty_root + 0x20 + 0x0C, NTFS_IE_END);

    err = ntfs_frs_insert_resident_attr(frs, frs_size, NTFS_AT_INDEX_ROOT,
                                        NTFS_IDX_NAME_I30, 4u, 0u,
                                        empty_root, sizeof(empty_root));
    if (err != NTFS_OK) {
        free(orig_frs);
        free(al_buf);
        ntfs_runlist_free(&old_ia_rl);
        ntfs_runlist_free(&old_bm_rl);
        pthread_mutex_unlock(&vol->dir_op_locks[dir_mft_no & 63u]);
        free(frs);
        return err;
    }

    /* If directory has $ATTRIBUTE_LIST, strip stale $I30 entries & register new $INDEX_ROOT;
     * defer mutating/freeing extension FRSs until AFTER base FRS write succeeds! */
    ntfs_mft_no_t *ext_to_clean = NULL;
    size_t         ext_clean_cnt = 0;
    size_t         ext_clean_cap = 0;
    uint8_t *new_al          = NULL;
    size_t   new_al_len      = 0;
    bool     al_pwrite_after = al_nr;
    if (has_al && al_buf != NULL && al_len > 0) {
        ntfs_attr_hdr_t new_ir_hdr;
        size_t new_ir_off = 0;
        uint16_t new_ir_inst = 0;
        if (ntfs_frs_find_attr(frs, frs_size, NTFS_AT_INDEX_ROOT,
                               NTFS_IDX_NAME_I30, 4u, &new_ir_hdr, &new_ir_off) == NTFS_OK) {
            new_ir_inst = new_ir_hdr.instance;
        }

        /* Build new $ATTRIBUTE_LIST entry for the fresh base $INDEX_ROOT ($I30): 40 bytes */
        uint8_t ir_al_ent[40];
        memset(ir_al_ent, 0, sizeof(ir_al_ent));
        ntfs_put_le32(ir_al_ent + 0x00, NTFS_AT_INDEX_ROOT);
        ntfs_put_le16(ir_al_ent + 0x04, (uint16_t)sizeof(ir_al_ent));
        ir_al_ent[0x06] = 4u;  /* name_length */
        ir_al_ent[0x07] = 26u; /* name_offset */
        ntfs_put_sle64(ir_al_ent + 0x08, 0); /* lowest_vcn */
        ntfs_put_le64(ir_al_ent + 0x10, base_ref);
        ntfs_put_le16(ir_al_ent + 0x18, new_ir_inst);
        memcpy(ir_al_ent + 26u, NTFS_IDX_NAME_I30, 8u);

        new_al = (uint8_t *)malloc(al_len + sizeof(ir_al_ent));
        if (!new_al) {
            err = NTFS_ERR_NOMEM;
        } else {
            bool inserted_ir = false;
            size_t pos = 0;
            while (pos + 26u <= al_len) {
                uint32_t etype    = ntfs_le32(al_buf + pos + 0x00);
                uint16_t elen     = ntfs_le16(al_buf + pos + 0x04);
                uint8_t  ename_ln = al_buf[pos + 0x06];
                uint8_t  ename_of = al_buf[pos + 0x07];
                ntfs_mft_ref_t eref = ntfs_le64(al_buf + pos + 0x10);
                if (elen < 26u || (elen & 7u) != 0u || pos + elen > al_len) {
                    break;
                }
                const uint8_t *ename_ptr =
                    (ename_ln > 0 && ntfs_range_ok(ename_of, (size_t)ename_ln * 2u, elen))
                        ? (al_buf + pos + ename_of)
                        : NULL;

                if (al_entry_is_i30(etype, ename_ln, ename_ptr)) {
                    ntfs_mft_no_t ext_no = NTFS_MFT_NO(eref);
                    if (ext_no != dir_mft_no) {
                        bool dup = false;
                        for (size_t j = 0; j < ext_clean_cnt; ++j) {
                            if (ext_to_clean[j] == ext_no) {
                                dup = true;
                                break;
                            }
                        }
                        if (!dup) {
                            if (ext_clean_cnt == ext_clean_cap) {
                                size_t ncap = (ext_clean_cap == 0u) ? 8u : (ext_clean_cap * 2u);
                                ntfs_mft_no_t *nb = (ntfs_mft_no_t *)realloc(
                                    ext_to_clean, ncap * sizeof(ntfs_mft_no_t));
                                if (nb) {
                                    ext_to_clean  = nb;
                                    ext_clean_cap = ncap;
                                }
                            }
                            if (ext_clean_cnt < ext_clean_cap) {
                                ext_to_clean[ext_clean_cnt++] = ext_no;
                            }
                        }
                    }
                    pos += elen;
                    continue;
                }

                bool ir_comes_before = (etype > NTFS_AT_INDEX_ROOT);
                if (!ir_comes_before && etype == NTFS_AT_INDEX_ROOT && ename_ln > 0 && ename_ptr) {
                    if (ntfs_upcase_cmp_utf16le(&vol->upcase, ename_ptr, ename_ln,
                                                NTFS_IDX_NAME_I30, 4u) > 0) {
                        ir_comes_before = true;
                    }
                }
                if (!inserted_ir && ir_comes_before) {
                    memcpy(new_al + new_al_len, ir_al_ent, sizeof(ir_al_ent));
                    new_al_len += sizeof(ir_al_ent);
                    inserted_ir = true;
                }
                memcpy(new_al + new_al_len, al_buf + pos, elen);
                new_al_len += elen;
                pos += elen;
            }
            if (!inserted_ir) {
                memcpy(new_al + new_al_len, ir_al_ent, sizeof(ir_al_ent));
                new_al_len += sizeof(ir_al_ent);
            }

            if (!al_nr) {
                /* Only replace resident AL in-place if it fits; otherwise auto-promote via pwrite */
                ntfs_mft_hdr_t chdr;
                if (ntfs_frs_find_attr(frs, frs_size, NTFS_AT_ATTRIBUTE_LIST, NULL, 0,
                                       &al_hdr, &al_off) == NTFS_OK &&
                    ntfs_mft_parse_hdr(frs, frs_size, &chdr) == NTFS_OK) {
                    size_t new_al_attr_len = NTFS_ALIGN8(24u + new_al_len);
                    size_t free_bytes      = (chdr.bytes_allocated > chdr.bytes_in_use)
                                                 ? (size_t)(chdr.bytes_allocated - chdr.bytes_in_use)
                                                 : 0u;
                    if (new_al_attr_len <= (size_t)al_hdr.length + free_bytes) {
                        (void)ntfs_frs_delete_attr_at(frs, frs_size, al_off);
                        err = ntfs_frs_insert_resident_attr(frs, frs_size, NTFS_AT_ATTRIBUTE_LIST,
                                                            NULL, 0, 0u, new_al, new_al_len);
                    } else {
                        al_pwrite_after = true;
                    }
                }
            }
        }
    }
    bool base_written = false;
    if (err == NTFS_OK) {
        err = ntfs_mft_write_record(vol, dir_mft_no, frs);
        if (err == NTFS_OK) {
            base_written = true;
        }
    }
    free(frs);

    /* If $ATTRIBUTE_LIST was non-resident or overflowed resident space, update via pwrite */
    if (err == NTFS_OK && has_al && al_pwrite_after && new_al != NULL) {
        ntfs_attr_handle_t al_h;
        err = ntfs_attr_open(vol, dir_mft_no, NTFS_AT_ATTRIBUTE_LIST, NULL, 0, &al_h);
        if (err == NTFS_OK) {
            size_t nw = 0;
            err = ntfs_attr_pwrite(&al_h, new_al, new_al_len, 0, &nw);
            if (err == NTFS_OK && al_h.data_size > new_al_len) {
                err = ntfs_attr_truncate(&al_h, new_al_len);
            }
            ntfs_attr_close(&al_h);
        }
    }

    /* Roll back cleanly to post-spill orig_frs + al_buf if AL update failed after base write */
    if (err != NTFS_OK && base_written) {
        ntfs_runlist_t rb_al_rl;
        ntfs_runlist_init(&rb_al_rl);
        bool free_rb_al     = false;
        bool can_write_orig = true;

        if (has_al && al_nr && al_buf) {
            ntfs_err_t al_rb_err = NTFS_ERR_INVAL;
            ntfs_attr_handle_t al_rb;
            al_rb_err = ntfs_attr_open(vol, dir_mft_no, NTFS_AT_ATTRIBUTE_LIST, NULL, 0, &al_rb);
            if (al_rb_err == NTFS_OK) {
                size_t nw = 0;
                if (al_len > 0) {
                    al_rb_err = ntfs_attr_pwrite(&al_rb, al_buf, al_len, 0, &nw);
                }
                if (al_rb_err == NTFS_OK && al_rb.data_size > al_len) {
                    al_rb_err = ntfs_attr_truncate(&al_rb, al_len);
                }
                ntfs_attr_close(&al_rb);
            }
            if (al_rb_err != NTFS_OK) {
                can_write_orig = false;
            } else {
                uint8_t *live_frs = (uint8_t *)malloc(frs_size);
                if (!live_frs || ntfs_mft_read_record(vol, dir_mft_no, live_frs) != NTFS_OK ||
                    !idx_splice_live_al(orig_frs, live_frs, frs_size)) {
                    can_write_orig = false;
                }
                free(live_frs);
            }
            bool wrote_orig = false;
            if (can_write_orig && ntfs_mft_write_record(vol, dir_mft_no, orig_frs) == NTFS_OK) {
                wrote_orig = true;
            }
            if (!wrote_orig && new_al) {
                if (idx_al_write_bytes(vol, dir_mft_no, new_al, new_al_len) != NTFS_OK && al_buf) {
                    (void)idx_al_write_bytes(vol, dir_mft_no, al_buf, al_len);
                }
            }
            can_write_orig = false; /* Already handled write above */
        } else if (has_al && !al_nr) {
            bool cur_al_promoted = false;
            ntfs_attr_handle_t cur_al;
            if (ntfs_attr_open(vol, dir_mft_no, NTFS_AT_ATTRIBUTE_LIST, NULL, 0, &cur_al) == NTFS_OK) {
                if (cur_al.non_resident) {
                    cur_al_promoted = true;
                    if (ntfs_runlist_merge(&rb_al_rl, &cur_al.runlist) == NTFS_OK) {
                        free_rb_al = true;
                    }
                }
                ntfs_attr_close(&cur_al);
            }
            bool wrote_orig = false;
            if (can_write_orig && ntfs_mft_write_record(vol, dir_mft_no, orig_frs) == NTFS_OK) {
                wrote_orig = true;
                if (free_rb_al && vol->alloc) {
                    (void)ntfs_free_clusters(vol->alloc, &rb_al_rl);
                }
            }
            if (!wrote_orig && cur_al_promoted && al_buf) {
                /* Promoted non-res AL has data_size == al_len: restore clean al_buf (0 MFT writes) */
                (void)idx_al_write_bytes(vol, dir_mft_no, al_buf, al_len);
            }
            can_write_orig = false;
        }
        if (can_write_orig && ntfs_mft_write_record(vol, dir_mft_no, orig_frs) == NTFS_OK &&
            free_rb_al && vol->alloc) {
            (void)ntfs_free_clusters(vol->alloc, &rb_al_rl);
        }
        ntfs_runlist_free(&rb_al_rl);
    }
    free(orig_frs);
    free(al_buf);
    free(new_al);

    /* Now that base FRS & $ATTRIBUTE_LIST are committed, clean/free extension FRSs & old clusters */
    if (err == NTFS_OK) {
        for (size_t j = 0; j < ext_clean_cnt; ++j) {
            ntfs_mft_no_t ext_no = ext_to_clean[j];
            uint8_t *efrs = (uint8_t *)malloc(frs_size);
            if (efrs && ntfs_mft_read_record(vol, ext_no, efrs) == NTFS_OK) {
                bool emod = false;
                ntfs_attr_hdr_t eah;
                size_t eaoff = 0;
                const uint32_t i30_types[3] = {
                    NTFS_AT_INDEX_ROOT, NTFS_AT_INDEX_ALLOCATION, NTFS_AT_BITMAP
                };
                for (size_t t = 0; t < 3u; ++t) {
                    while (ntfs_frs_find_attr(efrs, frs_size, i30_types[t],
                                              NTFS_IDX_NAME_I30, 4u, &eah, &eaoff) == NTFS_OK) {
                        (void)ntfs_frs_delete_attr_at(efrs, frs_size, eaoff);
                        emod = true;
                    }
                }
                if (emod) {
                    /* If extension FRS has 0 remaining attributes, free the record; else write back */
                    ntfs_attr_iter_t eit;
                    bool has_any = false;
                    if (ntfs_attr_iter_init(efrs, frs_size, &eit) == NTFS_OK &&
                        ntfs_attr_iter_next(&eit, &eah, &eaoff) == NTFS_OK) {
                        has_any = true;
                    }
                    if (!has_any) {
                        (void)ntfs_mft_free_record(vol, ext_no);
                    } else {
                        (void)ntfs_mft_write_record(vol, ext_no, efrs);
                    }
                }
            }
            free(efrs);
        }
        if (free_old_ia && vol->alloc) {
            (void)ntfs_free_clusters(vol->alloc, &old_ia_rl);
        }
        if (free_old_bm && vol->alloc) {
            (void)ntfs_free_clusters(vol->alloc, &old_bm_rl);
        }
        if (vol->indx_cache) {
            ntfs_indx_cache_invalidate_dir(vol->indx_cache, dir_mft_no);
        }
    }
    free(ext_to_clean);
    ntfs_runlist_free(&old_ia_rl);
    ntfs_runlist_free(&old_bm_rl);
    pthread_mutex_unlock(&vol->dir_op_locks[dir_mft_no & 63u]);

    if (err != NTFS_OK) {
        return err;
    }

    /* Re-insert every item using exact case-sensitive matching so POSIX siblings survive */
    for (size_t i = 0; i < count; ++i) {
        err = ntfs_dir_insert(vol, dir_mft_no, items[i].file_ref, &items[i].fn, true);
        if (err != NTFS_OK && err != NTFS_ERR_EXIST) {
            return err;
        }
    }

    return NTFS_OK;
}

/* ==========================================================================
 * Generic View Index Public API ($SDH, $SII, $O, $Q, $R)
 * ========================================================================== */

ntfs_err_t ntfs_view_index_lookup(ntfs_volume_t *vol, ntfs_mft_no_t mft_no,
                                  const uint8_t *idx_name_utf16le, uint8_t idx_name_len,
                                  uint32_t collation_rule,
                                  const void *key, size_t key_len,
                                  void *out_data, size_t data_cap, size_t *out_data_len) {
    if (!vol || !idx_name_utf16le || idx_name_len == 0 || !key || key_len == 0) {
        return NTFS_ERR_INVAL;
    }

    idx_ctx_t ctx;
    ntfs_err_t err = idx_ctx_open(vol, mft_no, idx_name_utf16le, idx_name_len, &ctx);
    if (err != NTFS_OK) {
        return err;
    }

    if (collation_rule != 0u) {
        ctx.collation_rule = collation_rule;
    }

    idx_node_t node;
    size_t ent_off = 0;
    err = idx_search(&ctx, (const uint8_t *)key, key_len, true, NULL, NULL, &node, &ent_off);
    if (err == NTFS_OK) {
        size_t n_end = node.hdr_off + node.hdr.index_length;
        ntfs_index_entry_t ent;
        err = ntfs_index_entry_parse(node.buf + ent_off, n_end - ent_off, &ent);
        if (err == NTFS_OK) {
            size_t max_payload = (size_t)ent.length - ((ent.flags & NTFS_IE_NODE) ? 8u : 0u);
            if (!ntfs_range_ok(ent.data_offset, ent.data_length, max_payload)) {
                err = NTFS_ERR_CORRUPT;
            } else {
                if (out_data_len) {
                    *out_data_len = ent.data_length;
                }
                if (out_data && ent.data_length > 0) {
                    if (data_cap < ent.data_length) {
                        err = NTFS_ERR_RANGE;
                    } else {
                        memcpy(out_data, node.buf + ent_off + ent.data_offset, ent.data_length);
                    }
                }
            }
        }
        idx_node_free(&node);
    } else if (err == NTFS_ERR_NOENT) {
        idx_node_free(&node);
    }

    idx_ctx_close(&ctx);
    return err;
}

ntfs_err_t ntfs_view_index_insert(ntfs_volume_t *vol, ntfs_mft_no_t mft_no,
                                  const uint8_t *idx_name_utf16le, uint8_t idx_name_len,
                                  uint32_t collation_rule,
                                  const void *key, size_t key_len,
                                  const void *data, size_t data_len) {
    if (!vol || !idx_name_utf16le || idx_name_len == 0 || !key || key_len == 0) {
        return NTFS_ERR_INVAL;
    }
    if (vol->opts.read_only) {
        return NTFS_ERR_ROFS;
    }

    idx_ctx_t ctx;
    ntfs_err_t err = idx_ctx_open(vol, mft_no, idx_name_utf16le, idx_name_len, &ctx);
    if (err != NTFS_OK) {
        return err;
    }

    if (collation_rule != 0u) {
        ctx.collation_rule = collation_rule;
    }

    err = idx_insert_generic(&ctx, 0, key, key_len, data, data_len, true);
    idx_ctx_close(&ctx);
    return err;
}

ntfs_err_t ntfs_view_index_delete(ntfs_volume_t *vol, ntfs_mft_no_t mft_no,
                                  const uint8_t *idx_name_utf16le, uint8_t idx_name_len,
                                  uint32_t collation_rule,
                                  const void *key, size_t key_len) {
    if (!vol || !idx_name_utf16le || idx_name_len == 0 || !key || key_len == 0) {
        return NTFS_ERR_INVAL;
    }
    if (vol->opts.read_only) {
        return NTFS_ERR_ROFS;
    }

    idx_ctx_t ctx;
    ntfs_err_t err = idx_ctx_open(vol, mft_no, idx_name_utf16le, idx_name_len, &ctx);
    if (err != NTFS_OK) {
        return err;
    }

    if (collation_rule != 0u) {
        ctx.collation_rule = collation_rule;
    }

    err = idx_delete_generic(&ctx, key, key_len, true);
    idx_ctx_close(&ctx);
    return err;
}
