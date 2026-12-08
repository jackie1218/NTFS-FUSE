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

static uint64_t index_vcn_unit(const ntfs_volume_t *vol) {
    if (!vol) {
        return 512u;
    }
    if (vol->boot.index_block_size >= vol->boot.bytes_per_cluster) {
        return (uint64_t)vol->boot.bytes_per_cluster;
    }
    return 512u;
}

uint64_t ntfs_index_vcn_to_offset(const ntfs_volume_t *vol, ntfs_vcn_t vcn) {
    if (vcn < 0) {
        return 0;
    }
    uint64_t unit = index_vcn_unit(vol);
    uint64_t off  = 0;
    if (!ntfs_mul_u64((uint64_t)vcn, unit, &off)) {
        return UINT64_MAX;
    }
    return off;
}

ntfs_vcn_t ntfs_index_offset_to_vcn(const ntfs_volume_t *vol, uint64_t byte_offset) {
    uint64_t unit = index_vcn_unit(vol);
    if (unit == 0) {
        return 0;
    }
    return (ntfs_vcn_t)(byte_offset / unit);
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
    free(ctx->frs);
    ctx->frs = NULL;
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

    err = ntfs_frs_find_attr(ctx->frs, ctx->frs_size, NTFS_AT_INDEX_ROOT,
                             idx_name, idx_name_len,
                             &ctx->root_attr_hdr, &ctx->root_attr_off);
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

    err = ntfs_index_root_parse(ctx->frs + val_off, val_len, &ctx->root);
    if (err != NTFS_OK) {
        idx_ctx_close(ctx);
        return err;
    }

    ctx->collation_rule = ctx->root.collation_rule;
    ctx->block_size     = ctx->root.index_block_size;

    if ((ctx->root.header.flags & NTFS_INDEX_LARGE) != 0u) {
        err = ntfs_attr_open(vol, mft_no, NTFS_AT_INDEX_ALLOCATION,
                             idx_name, idx_name_len, &ctx->alloc_attr);
        if (err == NTFS_OK) {
            ctx->has_alloc = true;
        }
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

    uint64_t byte_off = ntfs_index_vcn_to_offset(ctx->vol, vcn);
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

    uint64_t byte_off = ntfs_index_vcn_to_offset(ctx->vol, vcn);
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
    err = ntfs_frs_find_attr(ctx->frs, ctx->frs_size, NTFS_AT_INDEX_ROOT,
                             ctx->idx_name, ctx->idx_name_len,
                             &ctx->root_attr_hdr, &ctx->root_attr_off);
    if (err != NTFS_OK) {
        return err;
    }
    size_t val_off = ctx->root_attr_off + ctx->root_attr_hdr.value_offset;
    err = ntfs_index_root_parse(ctx->frs + val_off, ctx->root_attr_hdr.value_length,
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

/* Write a new $INDEX_ROOT value into the FRS. Returns NTFS_ERR_NOSPC if it doesn't fit. */
static ntfs_err_t idx_write_root_value(idx_ctx_t *ctx, const uint8_t *new_root,
                                       size_t new_root_len) {
    ntfs_mft_hdr_t mhdr;
    ntfs_err_t err = ntfs_mft_parse_hdr(ctx->frs, ctx->frs_size, &mhdr);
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
    memcpy(tmp_frs, ctx->frs, ctx->frs_size);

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

    err = ntfs_mft_write_record(ctx->vol, ctx->mft_no, tmp_frs);
    if (err != NTFS_OK) {
        free(tmp_frs);
        return err;
    }

    memcpy(ctx->frs, tmp_frs, ctx->frs_size);
    free(tmp_frs);

    /* Update cached root_attr_off & root_attr_hdr */
    err = ntfs_frs_find_attr(ctx->frs, ctx->frs_size, NTFS_AT_INDEX_ROOT,
                             ctx->idx_name, ctx->idx_name_len,
                             &ctx->root_attr_hdr, &ctx->root_attr_off);
    if (err != NTFS_OK) {
        return err;
    }
    size_t val_off = ctx->root_attr_off + ctx->root_attr_hdr.value_offset;
    return ntfs_index_root_parse(ctx->frs + val_off, ctx->root_attr_hdr.value_length,
                                 &ctx->root);
}

/* Insert a fresh non-resident $INDEX_ALLOCATION attribute into FRS (with 1 initial INDX block). */
static ntfs_err_t idx_create_alloc_and_bitmap(idx_ctx_t *ctx) {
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

    /* Build non-resident $INDEX_ALLOCATION attribute record */
    size_t name_bytes = (size_t)ctx->idx_name_len * 2u;
    size_t name_off   = 0x40u;
    size_t mp_off     = NTFS_ALIGN8(name_off + name_bytes);
    size_t attr_len   = NTFS_ALIGN8(mp_off + mp_len);

    uint8_t *ia_rec = (uint8_t *)calloc(1u, attr_len);
    if (!ia_rec) {
        free(mp_buf);
        (void)ntfs_free_clusters(ctx->vol->alloc, &rl);
        ntfs_runlist_free(&rl);
        return NTFS_ERR_NOMEM;
    }

    ntfs_mft_hdr_t mhdr;
    err = ntfs_mft_parse_hdr(ctx->frs, ctx->frs_size, &mhdr);
    if (err != NTFS_OK) {
        free(ia_rec);
        free(mp_buf);
        (void)ntfs_free_clusters(ctx->vol->alloc, &rl);
        ntfs_runlist_free(&rl);
        return err;
    }

    /* Check space for both $INDEX_ALLOCATION and 8-byte $BITMAP; spill if needed */
    size_t bm_attr_len = NTFS_ALIGN8(NTFS_ALIGN8(24u + name_bytes) + 8u);
    if ((size_t)mhdr.bytes_in_use + attr_len + bm_attr_len > (size_t)mhdr.bytes_allocated) {
        err = ntfs_mft_spill_to_extension(ctx->vol, ctx->mft_no, ctx->frs);
        if (err != NTFS_OK) {
            free(ia_rec);
            free(mp_buf);
            (void)ntfs_free_clusters(ctx->vol->alloc, &rl);
            ntfs_runlist_free(&rl);
            return err;
        }
        err = ntfs_mft_parse_hdr(ctx->frs, ctx->frs_size, &mhdr);
        if (err != NTFS_OK) {
            free(ia_rec);
            free(mp_buf);
            (void)ntfs_free_clusters(ctx->vol->alloc, &rl);
            ntfs_runlist_free(&rl);
            return err;
        }
    }

    if ((size_t)mhdr.bytes_in_use + attr_len + bm_attr_len > (size_t)mhdr.bytes_allocated) {
        free(ia_rec);
        free(mp_buf);
        (void)ntfs_free_clusters(ctx->vol->alloc, &rl);
        ntfs_runlist_free(&rl);
        return NTFS_ERR_NOSPC;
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
    ntfs_runlist_free(&rl);

    /* Find sorted insertion offset in FRS for type NTFS_AT_INDEX_ALLOCATION */
    ntfs_attr_iter_t it;
    err = ntfs_attr_iter_init(ctx->frs, ctx->frs_size, &it);
    if (err != NTFS_OK) {
        free(ia_rec);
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
        insert_off = aoff + ah.length;
    }

    size_t tail_len = (size_t)mhdr.bytes_in_use - insert_off;
    memmove(ctx->frs + insert_off + attr_len, ctx->frs + insert_off, tail_len);
    memcpy(ctx->frs + insert_off, ia_rec, attr_len);
    free(ia_rec);

    mhdr.bytes_in_use += (uint32_t)attr_len;
    err = ntfs_mft_write_hdr(ctx->frs, ctx->frs_size, &mhdr);
    if (err != NTFS_OK) {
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
        return err;
    }

    err = ntfs_mft_write_record(ctx->vol, ctx->mft_no, ctx->frs);
    if (err != NTFS_OK) {
        return err;
    }

    /* Open the newly created attributes */
    err = ntfs_attr_open(ctx->vol, ctx->mft_no, NTFS_AT_INDEX_ALLOCATION,
                         ctx->idx_name, ctx->idx_name_len, &ctx->alloc_attr);
    if (err != NTFS_OK) {
        return err;
    }
    ctx->has_alloc = true;

    err = ntfs_attr_open(ctx->vol, ctx->mft_no, NTFS_AT_BITMAP,
                         ctx->idx_name, ctx->idx_name_len, &ctx->bitmap_attr);
    if (err != NTFS_OK) {
        return err;
    }
    ctx->has_bitmap = true;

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
    size_t bm_size = (size_t)ctx->bitmap_attr.data_size;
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

    ntfs_vcn_t vcn = ntfs_index_offset_to_vcn(ctx->vol, byte_off);

    /* Ensure $INDEX_ALLOCATION covers [byte_off, byte_off + block_size) */
    if (end_off > ctx->alloc_attr.data_size) {
        uint8_t *blank = (uint8_t *)malloc(ctx->block_size);
        if (!blank) {
            bm[free_bit / 8u] &= (uint8_t)~(1u << (free_bit & 7u));
            (void)ntfs_attr_pwrite(&ctx->bitmap_attr, bm, bm_size, 0, &nw);
            free(bm);
            return NTFS_ERR_NOMEM;
        }
        idx_init_block_buf(blank, ctx->block_size, vcn);
        err = idx_write_block(ctx, vcn, blank);
        free(blank);
        if (err != NTFS_OK) {
            bm[free_bit / 8u] &= (uint8_t)~(1u << (free_bit & 7u));
            (void)ntfs_attr_pwrite(&ctx->bitmap_attr, bm, bm_size, 0, &nw);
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
    uint64_t byte_off = ntfs_index_vcn_to_offset(ctx->vol, vcn);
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
    memcpy(out->buf, ctx->frs + val_off, val_len);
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
    if (ntfs_mft_parse_hdr(ctx->frs, ctx->frs_size, &mhdr) != NTFS_OK) {
        return n->hdr.index_length;
    }
    size_t free_in_frs = (mhdr.bytes_allocated > mhdr.bytes_in_use)
                             ? (size_t)(mhdr.bytes_allocated - mhdr.bytes_in_use)
                             : 0u;
    return (size_t)n->hdr.index_length + free_in_frs;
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
            write_index_hdr(blk + 0x18u, &bhdr.header);

            /* Save original $INDEX_ROOT value for rollback if alloc/write fails */
            size_t orig_root_len = 0x10u + node->hdr.index_length;
            uint8_t *orig_root   = (uint8_t *)malloc(orig_root_len);
            if (!orig_root) {
                free(blk);
                return NTFS_ERR_NOMEM;
            }
            memcpy(orig_root, node->buf, orig_root_len);

            /* Write shrunk LARGE $INDEX_ROOT pointing to VCN 0 so FRS has room for $INDEX_ALLOCATION+$BITMAP */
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

            ntfs_err_t err = idx_write_root_value(ctx, new_root_buf, sizeof(new_root_buf));
            if (err != NTFS_OK) {
                free(orig_root);
                free(blk);
                return err;
            }

            err = idx_create_alloc_and_bitmap(ctx);
            if (err != NTFS_OK) {
                /* Roll back original $INDEX_ROOT so directory entries are not lost */
                (void)idx_write_root_value(ctx, orig_root, orig_root_len);
                free(orig_root);
                free(blk);
                return err;
            }

            err = idx_write_block(ctx, 0, blk);
            free(blk);
            if (err != NTFS_OK) {
                /* Roll back: restore original $INDEX_ROOT */
                (void)idx_write_root_value(ctx, orig_root, orig_root_len);
            }
            free(orig_root);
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

        ntfs_err_t err = idx_alloc_block(ctx, &new_vcn);
        if (err != NTFS_OK) {
            free(blk);
            return err;
        }

        idx_init_block_buf(blk, ctx->block_size, new_vcn);
        (void)ntfs_index_block_parse(blk, ctx->block_size, &bhdr);
        size_t blk_ent_off = 0x18u + bhdr.header.entries_offset;

        /* Copy old root entries into new_vcn */
        memcpy(blk + blk_ent_off, node->buf + old_ent_start, old_ent_len);
        bhdr.header.index_length = bhdr.header.entries_offset + (uint32_t)old_ent_len;
        write_index_hdr(blk + 0x18u, &bhdr.header);
        err = idx_write_block(ctx, new_vcn, blk);
        free(blk);
        if (err != NTFS_OK) {
            (void)idx_free_block(ctx, new_vcn);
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
            return err;
        }

        /* Now insert ent_bytes into new_vcn (with $INDEX_ROOT as its parent at level 0) */
        idx_path_frame_t new_path[2];
        new_path[0].is_root   = true;
        new_path[0].vcn       = 0;
        new_path[0].entry_off = 32u; /* Offset of END|NODE in root_val */
        new_path[1].is_root   = false;
        new_path[1].vcn       = new_vcn;
        new_path[1].entry_off = blk_ent_off + rel_ins;

        idx_node_t promoted;
        err = idx_load_block_node(ctx, new_vcn, &promoted);
        if (err != NTFS_OK) {
            return err;
        }
        err = idx_insert_at_level(ctx, new_path, 1u, &promoted,
                                  blk_ent_off + rel_ins, ent_bytes, ent_len);
        idx_node_free(&promoted);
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

    /* Find median entry straddling comb_len / 2 (must not be END entry) */
    size_t median_off = 0;
    ntfs_index_entry_t median_ent;
    memset(&median_ent, 0, sizeof(median_ent));
    {
        size_t pos       = 0;
        size_t prev_off  = 0;
        bool   have_prev = false;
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
            if (pos + e.length >= comb_len / 2u) {
                median_off = pos;
                median_ent = e;
                have_prev  = true;
                break;
            }
            prev_off   = pos;
            median_ent = e;
            have_prev  = true;
            pos += e.length;
        }
        if (!have_prev) {
            free(comb);
            return NTFS_ERR_CORRUPT;
        }
        if (median_off == 0 && prev_off > 0) {
            median_off = prev_off;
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
    lhdr.header.index_length = lhdr.header.entries_offset + (uint32_t)(median_off + left_end_len);
    write_index_hdr(left_buf + 0x18u, &lhdr.header);

    err = idx_write_block(ctx, left_vcn, left_buf);
    free(left_buf);
    if (err != NTFS_OK) {
        free(comb);
        return err;
    }

    /* Populate right block (original node->vcn): entries [median_off + median_ent.length .. comb_len) */
    size_t right_start = median_off + median_ent.length;
    size_t right_len   = comb_len - right_start;
    if (node->hdr.entries_offset + right_len > node->hdr.allocated_size) {
        free(comb);
        return NTFS_ERR_NOSPC;
    }
    memcpy(node->buf + ent_start, comb + right_start, right_len);
    node->hdr.index_length = node->hdr.entries_offset + (uint32_t)right_len;
    err = idx_save_node(ctx, node);
    if (err != NTFS_OK) {
        free(comb);
        return err;
    }

    /* Build promoted entry P from median_ent with NTFS_IE_NODE set and subnode_vcn = left_vcn */
    size_t prom_len = (median_ent.flags & NTFS_IE_NODE)
                          ? (size_t)median_ent.length
                          : (size_t)median_ent.length + 8u;
    uint8_t *prom = (uint8_t *)calloc(1u, prom_len);
    if (!prom) {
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
        free(prom);
        return err;
    }

    err = idx_insert_at_level(ctx, path, level - 1u, &parent,
                              path[level - 1u].entry_off, prom, prom_len);
    idx_node_free(&parent);
    free(prom);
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
    ntfs_err_t err = idx_free_block(ctx, empty_vcn);
    if (err != NTFS_OK) {
        return err;
    }
    if (level == 0) {
        return NTFS_OK;
    }

    idx_node_t parent;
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
    ntfs_index_entry_t pe;
    err = ntfs_index_entry_parse(parent.buf + pe_off, p_end - pe_off, &pe);
    if (err != NTFS_OK || (pe.flags & NTFS_IE_NODE) == 0u || pe.subnode_vcn != empty_vcn) {
        idx_node_free(&parent);
        return NTFS_OK;
    }

    /* Clear NTFS_IE_NODE on PE and shrink PE by 8 bytes */
    uint16_t new_len   = (uint16_t)(pe.length - 8u);
    uint16_t new_flags = (uint16_t)(pe.flags & ~NTFS_IE_NODE);
    ntfs_put_le16(parent.buf + pe_off + 0x08, new_len);
    ntfs_put_le16(parent.buf + pe_off + 0x0C, new_flags);

    size_t after_pe = pe_off + pe.length;
    memmove(parent.buf + pe_off + new_len, parent.buf + after_pe, p_end - after_pe);
    parent.hdr.index_length -= 8u;

    /* Check if parent itself is now empty (only END entry without NODE) */
    size_t first_off = parent.hdr_off + parent.hdr.entries_offset;
    ntfs_index_entry_t first_e;
    bool parent_empty = false;
    if (ntfs_index_entry_parse(parent.buf + first_off,
                               parent.hdr.index_length - parent.hdr.entries_offset,
                               &first_e) == NTFS_OK) {
        if ((first_e.flags & NTFS_IE_END) != 0u && (first_e.flags & NTFS_IE_NODE) == 0u) {
            parent_empty = true;
        }
    }

    if (parent_empty && !parent.is_root) {
        ntfs_vcn_t pvcn = parent.vcn;
        idx_node_free(&parent);
        return idx_reclaim_empty_block(ctx, path, level - 1u, pvcn);
    }

    if (parent_empty && parent.is_root) {
        /*
         * Demote empty root back to NTFS_INDEX_SMALL: remove $INDEX_ALLOCATION
         * and $BITMAP from FRS first, write FRS, then free their clusters so
         * future regrowth never creates duplicate attributes or leaks clusters.
         */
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

        parent.hdr.flags = NTFS_INDEX_SMALL;
        err = idx_save_node(ctx, &parent);
        idx_node_free(&parent);
        if (err == NTFS_OK) {
            ntfs_attr_hdr_t ah;
            size_t aoff = 0;
            bool modified_frs = false;
            while (ntfs_frs_find_attr(ctx->frs, ctx->frs_size, NTFS_AT_INDEX_ALLOCATION,
                                      ctx->idx_name, ctx->idx_name_len, &ah, &aoff) == NTFS_OK) {
                (void)ntfs_frs_delete_attr_at(ctx->frs, ctx->frs_size, aoff);
                modified_frs = true;
            }
            while (ntfs_frs_find_attr(ctx->frs, ctx->frs_size, NTFS_AT_BITMAP,
                                      ctx->idx_name, ctx->idx_name_len, &ah, &aoff) == NTFS_OK) {
                (void)ntfs_frs_delete_attr_at(ctx->frs, ctx->frs_size, aoff);
                modified_frs = true;
            }
            if (modified_frs) {
                err = ntfs_mft_write_record(ctx->vol, ctx->mft_no, ctx->frs);
            }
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
            }
        }
        ntfs_runlist_free(&ia_rl);
        ntfs_runlist_free(&bm_rl);
        return err;
    }

    err = idx_save_node(ctx, &parent);
    idx_node_free(&parent);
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
                idx_node_free(&leaf);
                idx_node_free(&node);
                return NTFS_ERR_CORRUPT;
            }
            /* Found last non-END entry at last_off in leaf */
            ntfs_index_entry_t pred;
            err = ntfs_index_entry_parse(leaf.buf + last_off, lend - last_off, &pred);
            if (err != NTFS_OK) {
                idx_node_free(&leaf);
                idx_node_free(&node);
                return err;
            }
            /* If pred is itself an internal entry, keep descending its subnode_vcn */
            if ((pred.flags & NTFS_IE_NODE) != 0u) {
                sub_path[sdepth].is_root   = false;
                sub_path[sdepth].vcn       = leaf.vcn;
                sub_path[sdepth].entry_off = last_off;
                cur_vcn = pred.subnode_vcn;
                sdepth++;
                idx_node_free(&leaf);
                goto pred_next;
            }
            /* Copy leaf predecessor entry and promote to internal entry with ent.subnode_vcn */
            size_t repl_len = (size_t)pred.length + 8u;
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

            /* Remove predecessor from leaf */
            size_t after_p = last_off + pred.length;
            memmove(leaf.buf + last_off, leaf.buf + after_p, lend - after_p);
            leaf.hdr.index_length -= pred.length;
            ntfs_vcn_t leaf_vcn = leaf.vcn;

            size_t lfirst = leaf.hdr_off + leaf.hdr.entries_offset;
            ntfs_index_entry_t lf_e;
            bool leaf_empty = (ntfs_index_entry_parse(leaf.buf + lfirst,
                                   leaf.hdr.index_length - leaf.hdr.entries_offset,
                                   &lf_e) == NTFS_OK &&
                               (lf_e.flags & NTFS_IE_END) != 0u &&
                               (lf_e.flags & NTFS_IE_NODE) == 0u);
            if (leaf_empty) {
                idx_node_free(&leaf);
                err = idx_reclaim_empty_block(ctx, sub_path, sdepth, leaf_vcn);
                if (err != NTFS_OK) {
                    free(repl);
                    idx_node_free(&node);
                    return err;
                }
            } else {
                err = idx_save_node(ctx, &leaf);
                idx_node_free(&leaf);
                if (err != NTFS_OK) {
                    free(repl);
                    idx_node_free(&node);
                    return err;
                }
            }

            /* Reload node (in case reclaim modified it) and replace ent with repl */
            bool was_root = node.is_root;
            ntfs_vcn_t nvcn = node.vcn;
            idx_node_free(&node);
            err = was_root ? idx_load_root_node(ctx, &node)
                           : idx_load_block_node(ctx, nvcn, &node);
            if (err != NTFS_OK) {
                free(repl);
                return err;
            }
            n_end = node.hdr_off + node.hdr.index_length;
            err = ntfs_index_entry_parse(node.buf + ent_off, n_end - ent_off, &ent);
            if (err != NTFS_OK) {
                free(repl);
                idx_node_free(&node);
                return err;
            }
            /* If recursive empty-block reclaim cleared ent's NODE flag, strip NODE from repl */
            if ((ent.flags & NTFS_IE_NODE) == 0u) {
                repl_len -= 8u;
                ntfs_put_le16(repl + 0x08, (uint16_t)repl_len);
                ntfs_put_le16(repl + 0x0C, 0u);
            } else {
                ntfs_put_sle64(repl + repl_len - 8u, ent.subnode_vcn);
            }
            /* Remove old ent, then insert repl via idx_insert_at_level (handles split-on-delete!) */
            size_t after_e = ent_off + ent.length;
            memmove(node.buf + ent_off, node.buf + after_e, n_end - after_e);
            node.hdr.index_length -= ent.length;
            err = idx_insert_at_level(ctx, path, depth - 1u, &node, ent_off, repl, repl_len);
            free(repl);
            idx_node_free(&node);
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
            idx_node_free(&leaf);
            idx_node_free(&node);
            return NTFS_ERR_CORRUPT;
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

        /* Delete S from leaf */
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
        if (leaf_empty) {
            idx_node_free(&leaf);
            err = idx_reclaim_empty_block(ctx, sub_path, sdepth, leaf_vcn);
            if (err != NTFS_OK) {
                free(repl);
                idx_node_free(&node);
                return err;
            }
        } else {
            err = idx_save_node(ctx, &leaf);
            idx_node_free(&leaf);
            if (err != NTFS_OK) {
                free(repl);
                idx_node_free(&node);
                return err;
            }
        }

        /* Reload node (reclaim may have shrunk next_ent, but ent_off is unchanged) */
        bool was_root   = node.is_root;
        ntfs_vcn_t nvcn = node.vcn;
        idx_node_free(&node);
        err = was_root ? idx_load_root_node(ctx, &node)
                       : idx_load_block_node(ctx, nvcn, &node);
        if (err != NTFS_OK) {
            free(repl);
            return err;
        }
        n_end = node.hdr_off + node.hdr.index_length;
        err = ntfs_index_entry_parse(node.buf + ent_off, n_end - ent_off, &ent);
        if (err != NTFS_OK) {
            free(repl);
            idx_node_free(&node);
            return err;
        }

        /* Remove old ent and insert repl (handles split-during-delete automatically!) */
        size_t after_e = ent_off + ent.length;
        memmove(node.buf + ent_off, node.buf + after_e, n_end - after_e);
        node.hdr.index_length -= ent.length;

        err = idx_insert_at_level(ctx, path, depth - 1u, &node, ent_off, repl, repl_len);
        free(repl);
        idx_node_free(&node);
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
    err = idx_search(&ctx, key_buf, key_len, eff_cs, NULL, NULL, &found_node, &found_off);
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

/* Recursive in-order traversal for ntfs_dir_enum */
typedef struct enum_state {
    idx_ctx_t       *ctx;
    uint64_t         start_cookie;
    uint64_t         ordinal;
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

        if ((ent.flags & NTFS_IE_NODE) != 0u) {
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
        if (st->ordinal > st->start_cookie) {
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

    err = idx_delete_generic(&ctx, key_buf, key_len, eff_cs);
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

    if (ent.key_length == fn_len) {
        ntfs_put_le64(node.buf + ent_off + 0x00, file_ref);
        memcpy(node.buf + ent_off + 16u, fn_buf, fn_len);
        err = idx_save_node(&ctx, &node);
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

    ntfs_err_t err = ntfs_mft_read_record(vol, dir_mft_no, frs);
    if (err != NTFS_OK) {
        free(frs);
        return err;
    }

    /* Free any existing $INDEX_ALLOCATION clusters before deleting attributes */
    ntfs_attr_handle_t old_ia;
    if (ntfs_attr_open(vol, dir_mft_no, NTFS_AT_INDEX_ALLOCATION,
                       NTFS_IDX_NAME_I30, 4u, &old_ia) == NTFS_OK) {
        if (old_ia.non_resident && vol->alloc) {
            (void)ntfs_free_clusters(vol->alloc, &old_ia.runlist);
        }
        ntfs_attr_close(&old_ia);
    }
    ntfs_attr_handle_t old_bm;
    if (ntfs_attr_open(vol, dir_mft_no, NTFS_AT_BITMAP,
                       NTFS_IDX_NAME_I30, 4u, &old_bm) == NTFS_OK) {
        if (old_bm.non_resident && vol->alloc) {
            (void)ntfs_free_clusters(vol->alloc, &old_bm.runlist);
        }
        ntfs_attr_close(&old_bm);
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
    ntfs_put_le32(empty_root + 0x08, vol->boot.index_block_size);
    empty_root[0x0C] = (uint8_t)vol->boot.clusters_per_index_block;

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
        free(frs);
        return err;
    }

    err = ntfs_mft_write_record(vol, dir_mft_no, frs);
    free(frs);
    if (err != NTFS_OK) {
        return err;
    }

    if (vol->indx_cache) {
        ntfs_indx_cache_invalidate_dir(vol->indx_cache, dir_mft_no);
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
