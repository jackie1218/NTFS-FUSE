#include "chkdsk.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const uint8_t k_sds_utf16le[8] = {'$', 0, 'S', 0, 'D', 0, 'S', 0};
static const uint8_t k_sdh_utf16le[8] = {'$', 0, 'S', 0, 'D', 0, 'H', 0};
static const uint8_t k_sii_utf16le[8] = {'$', 0, 'S', 0, 'I', 0, 'I', 0};

typedef struct sds_entry_rec {
    ntfs_sd_hdr_t hdr;
    uint8_t      *sd_bytes;
    uint32_t      sd_len;
} sds_entry_rec_t;

typedef struct sds_table {
    sds_entry_rec_t *entries;
    size_t           count;
    size_t           cap;
} sds_table_t;

static void sds_table_free(sds_table_t *t) {
    for (size_t i = 0; i < t->count; i++) {
        free(t->entries[i].sd_bytes);
    }
    free(t->entries);
    t->entries = NULL;
    t->count = 0;
    t->cap = 0;
}

static bool sds_table_has_id(const sds_table_t *t, uint32_t sec_id) {
    for (size_t i = 0; i < t->count; i++) {
        if (t->entries[i].hdr.security_id == sec_id) {
            return true;
        }
    }
    return false;
}

static ntfs_err_t sds_table_add(sds_table_t *t, const ntfs_sd_hdr_t *hdr,
                                const uint8_t *sd, uint32_t sd_len) {
    if (t->count == t->cap) {
        size_t new_cap = (t->cap == 0) ? 64u : t->cap * 2u;
        sds_entry_rec_t *tmp = (sds_entry_rec_t *)realloc(t->entries, new_cap * sizeof(*tmp));
        if (tmp == NULL) {
            return NTFS_ERR_NOMEM;
        }
        t->entries = tmp;
        t->cap = new_cap;
    }
    uint8_t *copy = (uint8_t *)malloc(sd_len);
    if (copy == NULL) {
        return NTFS_ERR_NOMEM;
    }
    memcpy(copy, sd, sd_len);
    t->entries[t->count].hdr = *hdr;
    t->entries[t->count].sd_bytes = copy;
    t->entries[t->count].sd_len = sd_len;
    t->count++;
    return NTFS_OK;
}

static void serialize_sd_hdr(const ntfs_sd_hdr_t *h, uint8_t out[20]) {
    ntfs_put_le32(out + 0, h->hash);
    ntfs_put_le32(out + 4, h->security_id);
    ntfs_put_le64(out + 8, h->offset);
    ntfs_put_le32(out + 16, h->length);
}

/* Parse a $SDS chunk up to valid_len (<= 256 KiB), returning invalid count and outputting valid entry count */
static size_t parse_sds_page(const uint8_t *page, size_t valid_len, uint64_t page_base_off,
                             sds_table_t *out_tbl, bool *out_dirty_tail,
                             size_t *out_tail_pos, size_t *out_used_end,
                             size_t *out_valid) {
    size_t bad = 0;
    size_t valid = 0;
    size_t pos = 0;
    size_t used_end = 0;
    if (out_tail_pos != NULL) {
        *out_tail_pos = valid_len;
    }

    while (pos + NTFS_SDS_HDR_SIZE <= valid_len) {
        uint32_t hash = ntfs_le32(page + pos + 0);
        uint32_t sec_id = ntfs_le32(page + pos + 4);
        uint64_t off = ntfs_le64(page + pos + 8);
        uint32_t len = ntfs_le32(page + pos + 16);

        /* Windows end-of-block sentinel: len == 0 && hash == 0 && sec_id == 0 */
        if (len == 0u && hash == 0u && sec_id == 0u) {
            if (out_tail_pos != NULL) {
                *out_tail_pos = pos;
            }
            for (size_t z = pos; z < valid_len; z++) {
                if (page[z] != 0u) {
                    *out_dirty_tail = true;
                    break;
                }
            }
            break;
        }

        /* Valid Windows tombstone/skip entry: sec_id == 0 && hash == 0 && in-bounds len */
        if (sec_id == 0u && hash == 0u && len >= NTFS_SDS_HDR_SIZE &&
            len <= 0x20000u && pos + len <= valid_len) {
            used_end = pos + len;
            pos = NTFS_ALIGN16(pos + len);
            continue;
        }

        if (len < 40u || len > 0x20000u || pos + len > valid_len ||
            off != page_base_off + pos || sec_id < NTFS_SEC_ID_FIRST_VALID) {
            bad++;
            if (len >= NTFS_SDS_HDR_SIZE && pos + len <= valid_len) {
                pos = NTFS_ALIGN16(pos + len);
                continue;
            }
            break;
        }

        uint32_t sd_len = len - NTFS_SDS_HDR_SIZE;
        const uint8_t *sd_ptr = page + pos + NTFS_SDS_HDR_SIZE;
        if (ntfs_sd_hash(sd_ptr, sd_len) != hash ||
            ntfs_sd_validate(sd_ptr, sd_len) != NTFS_OK) {
            bad++;
            pos = NTFS_ALIGN16(pos + len);
            continue;
        }

        valid++;
        used_end = pos + len;
        if (out_tbl != NULL && !sds_table_has_id(out_tbl, sec_id)) {
            ntfs_sd_hdr_t h;
            h.hash = hash;
            h.security_id = sec_id;
            h.offset = off;
            h.length = len;
            (void)sds_table_add(out_tbl, &h, sd_ptr, sd_len);
        }

        pos = NTFS_ALIGN16(pos + len);
    }

    if (out_used_end != NULL) {
        *out_used_end = used_end;
    }
    if (out_valid != NULL) {
        *out_valid = valid;
    }
    return bad;
}

static ntfs_err_t write_compacted_sds(ntfs_attr_handle_t *sds_attr, sds_table_t *tbl) {
    uint8_t *page = (uint8_t *)calloc(1, NTFS_SDS_CHUNK_SIZE);
    if (page == NULL) {
        return NTFS_ERR_NOMEM;
    }

    uint64_t pair_idx = 0;
    size_t pos = 0;
    ntfs_err_t err = NTFS_OK;

    for (size_t i = 0; i < tbl->count; i++) {
        uint32_t entry_len = NTFS_SDS_HDR_SIZE + tbl->entries[i].sd_len;
        size_t aligned_len = NTFS_ALIGN16(entry_len);
        /* Reserve >= 20-byte zero terminator at end of every 256 KiB chunk */
        if (pos + aligned_len + NTFS_SDS_HDR_SIZE > NTFS_SDS_CHUNK_SIZE) {
            uint64_t master_off = pair_idx * NTFS_SDS_MIRROR_STRIDE;
            uint64_t mirror_off = master_off + NTFS_SDS_CHUNK_SIZE;
            size_t w1 = 0, w2 = 0;
            if (ntfs_attr_pwrite(sds_attr, page, NTFS_SDS_CHUNK_SIZE, master_off, &w1) != NTFS_OK ||
                ntfs_attr_pwrite(sds_attr, page, NTFS_SDS_CHUNK_SIZE, mirror_off, &w2) != NTFS_OK) {
                err = NTFS_ERR_IO;
                break;
            }
            memset(page, 0, NTFS_SDS_CHUNK_SIZE);
            pair_idx++;
            pos = 0;
        }

        uint64_t new_off = pair_idx * NTFS_SDS_MIRROR_STRIDE + pos;
        tbl->entries[i].hdr.offset = new_off;
        tbl->entries[i].hdr.length = entry_len;
        serialize_sd_hdr(&tbl->entries[i].hdr, page + pos);
        memcpy(page + pos + NTFS_SDS_HDR_SIZE, tbl->entries[i].sd_bytes, tbl->entries[i].sd_len);
        pos += aligned_len;
    }

    if (err == NTFS_OK) {
        uint64_t master_off = pair_idx * NTFS_SDS_MIRROR_STRIDE;
        uint64_t mirror_off = master_off + NTFS_SDS_CHUNK_SIZE;
        size_t w1 = 0, w2 = 0;
        if (ntfs_attr_pwrite(sds_attr, page, NTFS_SDS_CHUNK_SIZE, master_off, &w1) != NTFS_OK) {
            err = NTFS_ERR_IO;
        } else if (pos > 0 &&
                   ntfs_attr_pwrite(sds_attr, page, pos, mirror_off, &w2) != NTFS_OK) {
            err = NTFS_ERR_IO;
        } else {
            uint64_t final_size = (pos > 0)
                                      ? (pair_idx * NTFS_SDS_MIRROR_STRIDE + NTFS_SDS_CHUNK_SIZE + pos)
                                      : (pair_idx * NTFS_SDS_MIRROR_STRIDE + NTFS_SDS_CHUNK_SIZE);
            err = ntfs_attr_truncate(sds_attr, final_size);
        }
    }

    free(page);
    return err;
}

/* ==========================================================================
 * $SII and $SDH Structural Verification & Clean Rebuild
 * ========================================================================== */

static bool count_view_node_entries(ntfs_volume_t *vol, ntfs_attr_handle_t *alloc_attr,
                                    bool has_alloc, uint32_t blk_sz,
                                    const uint8_t *entries, size_t len,
                                    uint32_t depth, size_t *out_count) {
    if (depth > NTFS_INDEX_MAX_DEPTH) {
        return false;
    }
    size_t pos = 0;
    bool saw_end = false;
    while (pos < len) {
        ntfs_index_entry_t ie;
        if (ntfs_index_entry_parse(entries + pos, len - pos, &ie) != NTFS_OK ||
            ie.length < 16u || (ie.length & 7u) != 0 || pos + ie.length > len) {
            return false;
        }
        if ((ie.flags & NTFS_IE_NODE) != 0) {
            if (!has_alloc || blk_sz < 512u || blk_sz > 65536u || (blk_sz & 511u) != 0u ||
                ie.subnode_vcn < 0) {
                return false;
            }
            uint64_t vcn_unit = (blk_sz >= vol->boot.bytes_per_cluster)
                                    ? (uint64_t)vol->boot.bytes_per_cluster
                                    : 512ULL;
            uint64_t blk_off = 0;
            uint64_t blk_end = 0;
            if (!ntfs_mul_u64((uint64_t)ie.subnode_vcn, vcn_unit, &blk_off) ||
                !ntfs_add_u64(blk_off, blk_sz, &blk_end) ||
                blk_end > alloc_attr->data_size) {
                return false;
            }
            uint8_t *blk = (uint8_t *)malloc(blk_sz);
            if (blk == NULL) {
                return false;
            }
            size_t got = 0;
            bool ok = (ntfs_attr_pread(alloc_attr, blk, blk_sz, blk_off, &got) == NTFS_OK &&
                       got == blk_sz && ntfs_le32(blk) == NTFS_INDX_MAGIC &&
                       ntfs_usa_unfixup(blk, blk_sz, NTFS_INDX_HDR_MIN_SIZE, NULL) == NTFS_OK);
            ntfs_index_block_hdr_t bh;
            if (ok) {
                ok = (ntfs_index_block_parse(blk, blk_sz, &bh) == NTFS_OK &&
                      bh.vcn == ie.subnode_vcn &&
                      bh.header.entries_offset >= 16u &&
                      bh.header.entries_offset <= bh.header.index_length &&
                      0x18u + bh.header.index_length <= blk_sz);
            }
            if (ok) {
                ok = count_view_node_entries(vol, alloc_attr, has_alloc, blk_sz,
                                             blk + 0x18u + bh.header.entries_offset,
                                             bh.header.index_length - bh.header.entries_offset,
                                             depth + 1u, out_count);
            }
            free(blk);
            if (!ok) {
                return false;
            }
        }
        if ((ie.flags & NTFS_IE_END) != 0) {
            saw_end = true;
            break;
        }
        (*out_count)++;
        pos += ie.length;
    }
    return saw_end;
}

static bool secure_ext_belongs_to_9(const uint8_t *efrs, size_t frs_size) {
    ntfs_mft_hdr_t ehdr;
    if (ntfs_mft_parse_hdr(efrs, frs_size, &ehdr) != NTFS_OK) {
        return false;
    }
    return ((ehdr.flags & NTFS_MFT_REC_IN_USE) != 0) &&
           (ehdr.base_mft_record != 0ULL) &&
           (NTFS_MFT_NO(ehdr.base_mft_record) == NTFS_MFT_SECURE);
}

static bool find_secure_index_root(chkdsk_ctx_t *ctx, const uint8_t *idx_name,
                                   uint8_t *frs_buf, ntfs_attr_hdr_t *out_hdr, size_t *out_off) {
    uint32_t frs_size = ctx->boot.mft_record_size;
    if (ntfs_mft_read_record(ctx->vol, NTFS_MFT_SECURE, frs_buf) == NTFS_OK &&
        ntfs_frs_find_attr(frs_buf, frs_size, NTFS_AT_INDEX_ROOT, idx_name, 4u,
                           out_hdr, out_off) == NTFS_OK && !out_hdr->non_resident) {
        return true;
    }
    ntfs_attr_handle_t al_h;
    if (ntfs_attr_open(ctx->vol, NTFS_MFT_SECURE, NTFS_AT_ATTRIBUTE_LIST, NULL, 0, &al_h) == NTFS_OK) {
        size_t al_len = (size_t)al_h.data_size;
        uint8_t *al_buf = (al_len > 0 && al_len <= 16u * 1024u * 1024u)
                              ? (uint8_t *)malloc(al_len)
                              : NULL;
        size_t got = 0;
        if (al_buf != NULL &&
            ntfs_attr_pread(&al_h, al_buf, al_len, 0, &got) == NTFS_OK && got == al_len) {
            size_t pos = 0;
            while (pos + 26u <= al_len) {
                uint32_t etype = ntfs_le32(al_buf + pos);
                uint16_t elen = ntfs_le16(al_buf + pos + 4u);
                uint8_t enlen = al_buf[pos + 6u];
                uint8_t enoff = al_buf[pos + 7u];
                if (elen < 26u || (elen & 7u) != 0 || pos + elen > al_len) {
                    break;
                }
                if (etype == NTFS_AT_INDEX_ROOT && enlen == 4u &&
                    (size_t)enoff + 8u <= (size_t)elen &&
                    memcmp(al_buf + pos + enoff, idx_name, 8u) == 0) {
                    ntfs_mft_no_t eno = NTFS_MFT_NO(ntfs_le64(al_buf + pos + 16u));
                    if (eno != NTFS_MFT_SECURE &&
                        ntfs_mft_read_record(ctx->vol, eno, frs_buf) == NTFS_OK &&
                        secure_ext_belongs_to_9(frs_buf, frs_size) &&
                        ntfs_frs_find_attr(frs_buf, frs_size, NTFS_AT_INDEX_ROOT, idx_name, 4u,
                                           out_hdr, out_off) == NTFS_OK &&
                        !out_hdr->non_resident) {
                        free(al_buf);
                        ntfs_attr_close(&al_h);
                        return true;
                    }
                }
                pos += elen;
            }
        }
        free(al_buf);
        ntfs_attr_close(&al_h);
    }
    return false;
}

static bool verify_secure_index_structure(chkdsk_ctx_t *ctx, const uint8_t *idx_name,
                                          uint32_t collation, size_t *out_count) {
    ntfs_volume_t *vol = ctx->vol;
    *out_count = 0;
    uint32_t frs_size = vol->boot.mft_record_size;
    uint8_t *frs = (uint8_t *)malloc(frs_size);
    if (frs == NULL) {
        return false;
    }

    ntfs_attr_hdr_t ir_hdr;
    size_t ir_off = 0;
    if (!find_secure_index_root(ctx, idx_name, frs, &ir_hdr, &ir_off)) {
        free(frs);
        return false;
    }

    const uint8_t *ir_val = frs + ir_off + ir_hdr.value_offset;
    ntfs_index_root_t ir;
    if (ntfs_index_root_parse(ir_val, ir_hdr.value_length, &ir) != NTFS_OK ||
        ir.collation_rule != collation ||
        ir.header.entries_offset < 16u ||
        ir.header.entries_offset > ir.header.index_length ||
        16u + ir.header.index_length > ir_hdr.value_length) {
        free(frs);
        return false;
    }

    ntfs_attr_handle_t alloc_attr;
    bool has_alloc = false;
    if ((ir.header.flags & NTFS_INDEX_LARGE) != 0) {
        if (ntfs_attr_open(vol, NTFS_MFT_SECURE, NTFS_AT_INDEX_ALLOCATION,
                           idx_name, 4u, &alloc_attr) != NTFS_OK) {
            free(frs);
            return false;
        }
        has_alloc = true;
    }

    bool ok = count_view_node_entries(vol, has_alloc ? &alloc_attr : NULL, has_alloc,
                                      ir.index_block_size,
                                      ir_val + 16u + ir.header.entries_offset,
                                      ir.header.index_length - ir.header.entries_offset,
                                      0u, out_count);
    if (has_alloc) {
        ntfs_attr_close(&alloc_attr);
    }
    free(frs);
    return ok;
}

static bool secure_al_name_gt_4(const uint8_t *ename, uint8_t enlen, const uint8_t *target4) {
    size_t n = (enlen < 4u) ? (size_t)enlen : 4u;
    for (size_t i = 0; i < n; i++) {
        uint16_t a = ntfs_le16(ename + i * 2u);
        uint16_t b = ntfs_le16(target4 + i * 2u);
        if (a != b) {
            return a > b;
        }
    }
    return enlen > 4u;
}

/* Build updated $ATTRIBUTE_LIST for $Secure replacing all attrs named `idx_name` with new $INDEX_ROOT */
static ntfs_err_t build_updated_secure_al(const uint8_t *old_al, size_t old_len,
                                          const uint8_t *idx_name, ntfs_mft_ref_t base_ref,
                                          uint16_t new_ir_inst,
                                          uint8_t **out_buf, size_t *out_len,
                                          ntfs_mft_no_t **out_dropped_exts,
                                          size_t *out_dropped_cnt) {
    uint8_t *new_al = (uint8_t *)malloc(old_len + 40u);
    if (new_al == NULL) {
        return NTFS_ERR_NOMEM;
    }
    ntfs_mft_no_t *dropped = NULL;
    size_t dropped_cnt = 0;
    size_t dropped_cap = 0;
    size_t npos = 0;
    bool inserted = false;
    size_t pos = 0;
    while (pos + 26u <= old_len) {
        uint32_t etype = ntfs_le32(old_al + pos);
        uint16_t elen = ntfs_le16(old_al + pos + 4u);
        uint8_t enlen = old_al[pos + 6u];
        uint8_t enoff = old_al[pos + 7u];
        if (elen < 26u || (elen & 7u) != 0 || pos + elen > old_len) {
            break;
        }
        bool is_target = (etype == NTFS_AT_INDEX_ROOT || etype == NTFS_AT_INDEX_ALLOCATION ||
                          etype == NTFS_AT_BITMAP) &&
                         enlen == 4u && (size_t)enoff + 8u <= (size_t)elen &&
                         memcmp(old_al + pos + enoff, idx_name, 8u) == 0;
        if (is_target) {
            ntfs_mft_no_t eno = NTFS_MFT_NO(ntfs_le64(old_al + pos + 16u));
            if (eno != NTFS_MFT_SECURE && out_dropped_exts != NULL) {
                bool dup = false;
                for (size_t i = 0; i < dropped_cnt; i++) {
                    if (dropped[i] == eno) {
                        dup = true;
                        break;
                    }
                }
                if (!dup) {
                    if (dropped_cnt == dropped_cap) {
                        size_t ncap = (dropped_cap == 0) ? 4u : dropped_cap * 2u;
                        ntfs_mft_no_t *nb = (ntfs_mft_no_t *)realloc(dropped, ncap * sizeof(*nb));
                        if (nb == NULL) {
                            free(dropped);
                            free(new_al);
                            return NTFS_ERR_NOMEM;
                        }
                        dropped = nb;
                        dropped_cap = ncap;
                    }
                    dropped[dropped_cnt++] = eno;
                }
            }
            pos += elen;
            continue;
        }
        if (!inserted &&
            (etype > NTFS_AT_INDEX_ROOT ||
             (etype == NTFS_AT_INDEX_ROOT &&
              (size_t)enoff + (size_t)enlen * 2u <= (size_t)elen &&
              secure_al_name_gt_4(old_al + pos + enoff, enlen, idx_name)))) {
            memset(new_al + npos, 0, 40u);
            ntfs_put_le32(new_al + npos + 0, NTFS_AT_INDEX_ROOT);
            ntfs_put_le16(new_al + npos + 4, 40u);
            new_al[npos + 6] = 4u;
            new_al[npos + 7] = 26u;
            ntfs_put_sle64(new_al + npos + 8, 0);
            ntfs_put_le64(new_al + npos + 16, base_ref);
            ntfs_put_le16(new_al + npos + 24, new_ir_inst);
            memcpy(new_al + npos + 26, idx_name, 8u);
            npos += 40u;
            inserted = true;
        }
        memcpy(new_al + npos, old_al + pos, elen);
        npos += elen;
        pos += elen;
    }
    if (!inserted) {
        memset(new_al + npos, 0, 40u);
        ntfs_put_le32(new_al + npos + 0, NTFS_AT_INDEX_ROOT);
        ntfs_put_le16(new_al + npos + 4, 40u);
        new_al[npos + 6] = 4u;
        new_al[npos + 7] = 26u;
        ntfs_put_sle64(new_al + npos + 8, 0);
        ntfs_put_le64(new_al + npos + 16, base_ref);
        ntfs_put_le16(new_al + npos + 24, new_ir_inst);
        memcpy(new_al + npos + 26, idx_name, 8u);
        npos += 40u;
    }
    *out_buf = new_al;
    *out_len = npos;
    if (out_dropped_exts != NULL) {
        *out_dropped_exts = dropped;
    } else {
        free(dropped);
    }
    if (out_dropped_cnt != NULL) {
        *out_dropped_cnt = dropped_cnt;
    }
    return NTFS_OK;
}

static bool stage3_splice_live_al(uint8_t *orig_frs, const uint8_t *live_frs, uint32_t frs_size) {
    ntfs_attr_hdr_t oh, lh;
    size_t ooff = 0, loff = 0;
    if (ntfs_frs_find_attr(orig_frs, frs_size, NTFS_AT_ATTRIBUTE_LIST, NULL, 0, &oh, &ooff) != NTFS_OK ||
        ntfs_frs_find_attr(live_frs, frs_size, NTFS_AT_ATTRIBUTE_LIST, NULL, 0, &lh, &loff) != NTFS_OK) {
        return false;
    }
    uint32_t used = ntfs_le32(orig_frs + 0x18u);
    int64_t delta = (int64_t)lh.length - (int64_t)oh.length;
    if (used > frs_size || ooff + oh.length > used ||
        (int64_t)used + delta > (int64_t)frs_size ||
        loff + lh.length > frs_size) {
        return false;
    }
    memmove(orig_frs + ooff + lh.length, orig_frs + ooff + oh.length, used - (ooff + oh.length));
    if (delta < 0) {
        memset(orig_frs + used + delta, 0, (size_t)(-delta));
    }
    memcpy(orig_frs + ooff, live_frs + loff, lh.length);
    ntfs_put_le16(orig_frs + ooff + 0x0Eu, oh.instance);
    ntfs_put_le32(orig_frs + 0x18u, (uint32_t)((int64_t)used + delta));
    return true;
}

static ntfs_err_t stage3_write_al_bytes(ntfs_volume_t *vol, const uint8_t *buf, size_t len) {
    ntfs_attr_handle_t al_h;
    ntfs_err_t err = ntfs_attr_open(vol, NTFS_MFT_SECURE, NTFS_AT_ATTRIBUTE_LIST, NULL, 0, &al_h);
    if (err != NTFS_OK) {
        return err;
    }
    size_t w = 0;
    err = ntfs_attr_pwrite(&al_h, buf, len, 0, &w);
    if (err == NTFS_OK && w != len) {
        err = NTFS_ERR_IO;
    }
    if (err == NTFS_OK && al_h.data_size > len) {
        err = ntfs_attr_truncate(&al_h, len);
    }
    ntfs_attr_close(&al_h);
    return err;
}

/* Rebuild $SII or $SDH B+ tree from scratch from verified $SDS table (handles $ATTRIBUTE_LIST) */
static ntfs_err_t rebuild_secure_index(chkdsk_ctx_t *ctx, const uint8_t *idx_name,
                                       uint32_t collation, const sds_table_t *tbl,
                                       bool is_sdh) {
    ntfs_volume_t *vol = ctx->vol;
    ntfs_runlist_t old_alloc_rl;
    ntfs_runlist_t old_bm_rl;
    ntfs_runlist_init(&old_alloc_rl);
    ntfs_runlist_init(&old_bm_rl);
    {
        ntfs_attr_handle_t h;
        if (ntfs_attr_open(vol, NTFS_MFT_SECURE, NTFS_AT_INDEX_ALLOCATION, idx_name, 4u, &h) == NTFS_OK) {
            if (h.non_resident) {
                (void)ntfs_runlist_merge(&old_alloc_rl, &h.runlist);
            }
            ntfs_attr_close(&h);
        }
        if (ntfs_attr_open(vol, NTFS_MFT_SECURE, NTFS_AT_BITMAP, idx_name, 4u, &h) == NTFS_OK) {
            if (h.non_resident) {
                (void)ntfs_runlist_merge(&old_bm_rl, &h.runlist);
            }
            ntfs_attr_close(&h);
        }
    }

    uint32_t frs_size = vol->boot.mft_record_size;
    uint8_t *frs = (uint8_t *)malloc(frs_size);
    if (frs == NULL) {
        ntfs_runlist_free(&old_alloc_rl);
        ntfs_runlist_free(&old_bm_rl);
        return NTFS_ERR_NOMEM;
    }

    ntfs_err_t err = ntfs_mft_read_record(vol, NTFS_MFT_SECURE, frs);
    if (err != NTFS_OK) {
        free(frs);
        ntfs_runlist_free(&old_alloc_rl);
        ntfs_runlist_free(&old_bm_rl);
        return err;
    }

    uint32_t idx_blk_sz = 4096u;
    uint8_t idx_cpib = (uint8_t)((idx_blk_sz >= vol->boot.bytes_per_cluster)
                                     ? (idx_blk_sz / vol->boot.bytes_per_cluster)
                                     : (idx_blk_sz / 512u));
    uint8_t root_val[48];
    memset(root_val, 0, sizeof(root_val));
    ntfs_put_le32(root_val + 0, 0u);
    ntfs_put_le32(root_val + 4, collation);
    ntfs_put_le32(root_val + 8, idx_blk_sz);
    root_val[12] = idx_cpib;
    ntfs_put_le32(root_val + 16, 16u);
    ntfs_put_le32(root_val + 20, 32u);
    ntfs_put_le32(root_val + 24, 32u);
    root_val[28] = NTFS_INDEX_SMALL;
    ntfs_put_le16(root_val + 32 + 8, 16u);
    ntfs_put_le16(root_val + 32 + 12, NTFS_IE_END);

    static const uint32_t k_types[3] = {
        NTFS_AT_INDEX_ROOT, NTFS_AT_INDEX_ALLOCATION, NTFS_AT_BITMAP
    };

    /* Pre-spill unmodified $Secure FRS BEFORE deleting old attrs so failure never leaves stripped FRS */
    size_t need_bytes = NTFS_ALIGN8(24u + 8u + sizeof(root_val));
    bool have_space = false;
    for (int sp = 0; sp <= 32; sp++) {
        ntfs_mft_hdr_t shdr;
        if (ntfs_mft_parse_hdr(frs, frs_size, &shdr) != NTFS_OK) {
            err = NTFS_ERR_CORRUPT;
            break;
        }
        size_t free_bytes = (shdr.bytes_allocated >= shdr.bytes_in_use)
                                ? (size_t)(shdr.bytes_allocated - shdr.bytes_in_use)
                                : 0u;
        size_t base_target_bytes = 0u;
        ntfs_attr_iter_t it;
        if (ntfs_attr_iter_init(frs, frs_size, &it) == NTFS_OK) {
            ntfs_attr_hdr_t iah;
            size_t ioff = 0;
            while (ntfs_attr_iter_next(&it, &iah, &ioff) == NTFS_OK) {
                if ((iah.type == NTFS_AT_INDEX_ROOT || iah.type == NTFS_AT_INDEX_ALLOCATION ||
                     iah.type == NTFS_AT_BITMAP) &&
                    iah.name_length == 4u &&
                    ntfs_range_ok(iah.name_offset, 8u, iah.length) &&
                    memcmp(frs + ioff + iah.name_offset, idx_name, 8u) == 0) {
                    base_target_bytes += iah.length;
                }
            }
        }
        ntfs_attr_hdr_t pre_al;
        size_t pre_al_off = 0;
        bool has_al = (ntfs_frs_find_attr(frs, frs_size, NTFS_AT_ATTRIBUTE_LIST,
                                          NULL, 0, &pre_al, &pre_al_off) == NTFS_OK);
        size_t al_headroom = (has_al && !pre_al.non_resident) ? 40u : 0u;
        bool nr_al_tight = (has_al && pre_al.non_resident && free_bytes < 24u);
        if (free_bytes + base_target_bytes >= need_bytes + al_headroom && !nr_al_tight) {
            have_space = true;
            break;
        }
        if (sp == 32) {
            err = NTFS_ERR_NOSPC;
            break;
        }
        err = ntfs_mft_spill_to_extension(vol, NTFS_MFT_SECURE, frs);
        if (err != NTFS_OK) {
            break;
        }
        if (NTFS_MFT_SECURE < ctx->total_mft_records) {
            ctx->frs_info[NTFS_MFT_SECURE].has_attr_list = true;
        }
    }

    uint8_t *orig_frs = NULL;
    if (have_space) {
        orig_frs = (uint8_t *)malloc(frs_size);
        if (orig_frs == NULL) {
            err = NTFS_ERR_NOMEM;
            have_space = false;
        } else {
            memcpy(orig_frs, frs, frs_size);
        }
    }

    if (have_space) {
        for (size_t t = 0; t < 3u; t++) {
            ntfs_attr_hdr_t ah;
            size_t aoff = 0;
            while (ntfs_frs_find_attr(frs, frs_size, k_types[t], idx_name, 4u, &ah, &aoff) == NTFS_OK) {
                if (ntfs_frs_delete_attr_at(frs, frs_size, aoff) != NTFS_OK) {
                    break;
                }
            }
        }
        err = ntfs_frs_insert_resident_attr(frs, frs_size, NTFS_AT_INDEX_ROOT,
                                            idx_name, 4u, 0u, root_val, sizeof(root_val));
    } else if (err == NTFS_OK) {
        err = NTFS_ERR_NOSPC;
    }

    bool has_nonres_al = false;
    bool orig_al_nr = false;
    uint8_t *orig_al_buf = NULL;
    size_t orig_al_len = 0;
    uint8_t *nonres_new_al = NULL;
    size_t nonres_new_len = 0;
    ntfs_mft_no_t *dropped_exts = NULL;
    size_t dropped_cnt = 0;

    if (err == NTFS_OK) {
        ntfs_attr_hdr_t ir_ah;
        size_t ir_off = 0;
        uint16_t new_ir_inst = 0;
        if (ntfs_frs_find_attr(frs, frs_size, NTFS_AT_INDEX_ROOT, idx_name, 4u, &ir_ah, &ir_off) == NTFS_OK) {
            new_ir_inst = ir_ah.instance;
        }
        ntfs_attr_hdr_t al_ah;
        size_t al_off = 0;
        if (ntfs_frs_find_attr(frs, frs_size, NTFS_AT_ATTRIBUTE_LIST, NULL, 0, &al_ah, &al_off) == NTFS_OK) {
            ntfs_mft_hdr_t bhdr;
            (void)ntfs_mft_parse_hdr(frs, frs_size, &bhdr);
            ntfs_mft_ref_t base_ref = NTFS_MAKE_MFT_REF(NTFS_MFT_SECURE, bhdr.sequence_number);
            if (!al_ah.non_resident) {
                uint8_t *new_al = NULL;
                size_t new_al_len = 0;
                err = build_updated_secure_al(frs + al_off + al_ah.value_offset, al_ah.value_length,
                                              idx_name, base_ref, new_ir_inst, &new_al, &new_al_len,
                                              &dropped_exts, &dropped_cnt);
                if (err == NTFS_OK) {
                    uint8_t *staged = (uint8_t *)malloc(frs_size);
                    if (staged == NULL) {
                        err = NTFS_ERR_NOMEM;
                    } else {
                        memcpy(staged, frs, frs_size);
                        err = ntfs_frs_delete_attr_at(staged, frs_size, al_off);
                        if (err == NTFS_OK) {
                            err = ntfs_frs_insert_resident_attr(staged, frs_size, NTFS_AT_ATTRIBUTE_LIST,
                                                                NULL, 0, 0, new_al, new_al_len);
                        }
                        if (err == NTFS_OK) {
                            memcpy(frs, staged, frs_size);
                        } else if (err == NTFS_ERR_NOSPC) {
                            /* Keep intact old resident $ATTRIBUTE_LIST in frs; promote after writing frs */
                            has_nonres_al = true;
                            nonres_new_al = new_al;
                            nonres_new_len = new_al_len;
                            new_al = NULL;
                            err = NTFS_OK;
                        }
                        free(staged);
                    }
                    free(new_al);
                }
            } else {
                orig_al_nr = true;
                ntfs_attr_handle_t al_h;
                err = ntfs_attr_open(vol, NTFS_MFT_SECURE, NTFS_AT_ATTRIBUTE_LIST, NULL, 0, &al_h);
                if (err == NTFS_OK) {
                    size_t old_len = (size_t)al_h.data_size;
                    uint8_t *old_al = (uint8_t *)malloc(old_len > 0 ? old_len : 1u);
                    size_t got = 0;
                    if (old_al == NULL) {
                        err = NTFS_ERR_NOMEM;
                    } else if (ntfs_attr_pread(&al_h, old_al, old_len, 0, &got) != NTFS_OK || got != old_len) {
                        err = NTFS_ERR_IO;
                        free(old_al);
                    } else {
                        orig_al_buf = old_al;
                        orig_al_len = old_len;
                        err = build_updated_secure_al(orig_al_buf, orig_al_len, idx_name, base_ref, new_ir_inst,
                                                      &nonres_new_al, &nonres_new_len,
                                                      &dropped_exts, &dropped_cnt);
                        if (err == NTFS_OK) {
                            has_nonres_al = true;
                        }
                    }
                    ntfs_attr_close(&al_h);
                }
            }
        }
    }

    bool base_written = false;
    if (err == NTFS_OK) {
        err = ntfs_mft_write_record(vol, NTFS_MFT_SECURE, frs);
        if (err == NTFS_OK) {
            base_written = true;
        }
    }

    if (err == NTFS_OK && has_nonres_al && nonres_new_al != NULL) {
        err = stage3_write_al_bytes(vol, nonres_new_al, nonres_new_len);
    }

    /* Roll back $Secure (MFT #9) + $ATTRIBUTE_LIST if post-write AL update failed */
    if (err != NTFS_OK && base_written && orig_frs != NULL) {
        if (orig_al_nr && orig_al_buf != NULL) {
            bool al_restored = (stage3_write_al_bytes(vol, orig_al_buf, orig_al_len) == NTFS_OK);
            bool restored_orig = false;
            if (al_restored) {
                uint8_t *live_frs = (uint8_t *)malloc(frs_size);
                if (live_frs != NULL) {
                    if (ntfs_mft_read_record(vol, NTFS_MFT_SECURE, live_frs) == NTFS_OK &&
                        stage3_splice_live_al(orig_frs, live_frs, frs_size) &&
                        ntfs_mft_write_record(vol, NTFS_MFT_SECURE, orig_frs) == NTFS_OK) {
                        restored_orig = true;
                    }
                    free(live_frs);
                }
            }
            if (!restored_orig && nonres_new_al != NULL) {
                ntfs_err_t re_err = stage3_write_al_bytes(vol, nonres_new_al, nonres_new_len);
                if (re_err != NTFS_OK && al_restored) {
                    (void)stage3_write_al_bytes(vol, orig_al_buf, orig_al_len);
                }
            }
        } else if (!orig_al_nr) {
            ntfs_runlist_t rb_al_rl;
            ntfs_runlist_init(&rb_al_rl);
            ntfs_attr_handle_t rb_h;
            if (ntfs_attr_open(vol, NTFS_MFT_SECURE, NTFS_AT_ATTRIBUTE_LIST, NULL, 0, &rb_h) == NTFS_OK) {
                if (rb_h.non_resident) {
                    (void)ntfs_runlist_merge(&rb_al_rl, &rb_h.runlist);
                }
                ntfs_attr_close(&rb_h);
            }
            if (ntfs_mft_write_record(vol, NTFS_MFT_SECURE, orig_frs) == NTFS_OK &&
                rb_al_rl.count > 0 && vol->alloc != NULL) {
                (void)ntfs_free_clusters(vol->alloc, &rb_al_rl);
            }
            ntfs_runlist_free(&rb_al_rl);
        }
    }
    free(orig_al_buf);
    free(nonres_new_al);
    free(orig_frs);

    /* Clean old idx_name attributes from $Secure extension FRSs recorded in old_al before freeing old clusters */
    if (err == NTFS_OK && dropped_cnt > 0 && dropped_exts != NULL) {
        for (size_t di = 0; di < dropped_cnt; di++) {
            ntfs_mft_no_t e = dropped_exts[di];
            if (ntfs_mft_read_record(vol, e, frs) != NTFS_OK || !secure_ext_belongs_to_9(frs, frs_size)) {
                continue;
            }
            bool emod = false;
            for (size_t t = 0; t < 3u; t++) {
                ntfs_attr_hdr_t ah;
                size_t aoff = 0;
                while (ntfs_frs_find_attr(frs, frs_size, k_types[t], idx_name, 4u, &ah, &aoff) == NTFS_OK) {
                    if (ntfs_frs_delete_attr_at(frs, frs_size, aoff) != NTFS_OK) {
                        break;
                    }
                    emod = true;
                }
            }
            if (emod) {
                ntfs_mft_hdr_t ehdr;
                if (ntfs_mft_parse_hdr(frs, frs_size, &ehdr) == NTFS_OK &&
                    ehdr.attrs_offset + 4u <= frs_size &&
                    ntfs_le32(frs + ehdr.attrs_offset) == NTFS_AT_END) {
                    (void)ntfs_mft_free_record(vol, e);
                    if (e < ctx->total_mft_records) {
                        ctx->frs_info[e].in_use = false;
                    }
                } else {
                    (void)ntfs_mft_write_record(vol, e, frs);
                }
            }
        }
    }
    free(dropped_exts);
    free(frs);

    if (err == NTFS_OK) {
        /* Re-insert every verified $SDS entry (free old clusters only after all inserts succeed) */
        for (size_t i = 0; i < tbl->count && err == NTFS_OK; i++) {
            const ntfs_sd_hdr_t *h = &tbl->entries[i].hdr;
            uint8_t hdr_bytes[20];
            serialize_sd_hdr(h, hdr_bytes);
            if (!is_sdh) {
                uint8_t key[4];
                ntfs_put_le32(key, h->security_id);
                err = ntfs_view_index_insert(vol, NTFS_MFT_SECURE, idx_name, 4u,
                                             collation, key, sizeof(key),
                                             hdr_bytes, sizeof(hdr_bytes));
            } else {
                uint8_t key[8];
                ntfs_put_le32(key + 0, h->hash);
                ntfs_put_le32(key + 4, h->security_id);
                err = ntfs_view_index_insert(vol, NTFS_MFT_SECURE, idx_name, 4u,
                                             collation, key, sizeof(key),
                                             hdr_bytes, sizeof(hdr_bytes));
            }
        }
        if (err == NTFS_OK && vol->alloc != NULL) {
            if (old_alloc_rl.count > 0) {
                (void)ntfs_free_clusters(vol->alloc, &old_alloc_rl);
            }
            if (old_bm_rl.count > 0) {
                (void)ntfs_free_clusters(vol->alloc, &old_bm_rl);
            }
        }
    }

    ntfs_runlist_free(&old_alloc_rl);
    ntfs_runlist_free(&old_bm_rl);
    return err;
}

static void sync_sii_and_sdh_indexes(chkdsk_ctx_t *ctx, const sds_table_t *tbl, bool force_rebuild) {
    size_t sii_cnt = 0;
    size_t sdh_cnt = 0;
    bool sii_need_rebuild = force_rebuild ||
                            !verify_secure_index_structure(ctx, k_sii_utf16le,
                                                           NTFS_COLLATION_NTOFS_ULONG, &sii_cnt) ||
                            (sii_cnt != tbl->count);
    bool sdh_need_rebuild = force_rebuild ||
                            !verify_secure_index_structure(ctx, k_sdh_utf16le,
                                                           NTFS_COLLATION_NTOFS_SECURITY_HASH, &sdh_cnt) ||
                            (sdh_cnt != tbl->count);

    /* Verify exact 1-to-1 entry match if structure & counts match */
    if (!sii_need_rebuild || !sdh_need_rebuild) {
        for (size_t i = 0; i < tbl->count; i++) {
            const ntfs_sd_hdr_t *h = &tbl->entries[i].hdr;
            uint8_t expected_data[20];
            serialize_sd_hdr(h, expected_data);
            uint8_t got_data[32];
            size_t got_len = 0;

            if (!sii_need_rebuild) {
                uint8_t sii_key[4];
                ntfs_put_le32(sii_key, h->security_id);
                if (ntfs_view_index_lookup(ctx->vol, NTFS_MFT_SECURE, k_sii_utf16le, 4u,
                                           NTFS_COLLATION_NTOFS_ULONG, sii_key, sizeof(sii_key),
                                           got_data, sizeof(got_data), &got_len) != NTFS_OK ||
                    got_len < 20u || memcmp(got_data, expected_data, 20u) != 0) {
                    sii_need_rebuild = true;
                }
            }
            if (!sdh_need_rebuild) {
                uint8_t sdh_key[8];
                ntfs_put_le32(sdh_key + 0, h->hash);
                ntfs_put_le32(sdh_key + 4, h->security_id);
                if (ntfs_view_index_lookup(ctx->vol, NTFS_MFT_SECURE, k_sdh_utf16le, 4u,
                                           NTFS_COLLATION_NTOFS_SECURITY_HASH, sdh_key, sizeof(sdh_key),
                                           got_data, sizeof(got_data), &got_len) != NTFS_OK ||
                    got_len < 20u || memcmp(got_data, expected_data, 20u) != 0) {
                    sdh_need_rebuild = true;
                }
            }
            if (sii_need_rebuild && sdh_need_rebuild) {
                break;
            }
        }
    }

    /* Rebuild $SDH before $SII to preserve natural NTFS (type, name) order in MFT #9 */
    if (sdh_need_rebuild) {
        bool fixed = false;
        if (ctx->opts.fix) {
            if (rebuild_secure_index(ctx, k_sdh_utf16le, NTFS_COLLATION_NTOFS_SECURITY_HASH,
                                     tbl, true) == NTFS_OK) {
                fixed = true;
                ctx->stat_sd_repaired++;
            }
        }
        if (!force_rebuild || !fixed) {
            chkdsk_add_finding(ctx, 3, CHKDSK_SEV_ERROR, fixed, NTFS_MFT_SECURE,
                               "$Secure:$SDH index mismatch or corruption (%s with %zu entries).",
                               fixed ? "rebuilt" : "needs rebuild", tbl->count);
        }
    }

    if (sii_need_rebuild) {
        bool fixed = false;
        if (ctx->opts.fix) {
            if (rebuild_secure_index(ctx, k_sii_utf16le, NTFS_COLLATION_NTOFS_ULONG,
                                     tbl, false) == NTFS_OK) {
                fixed = true;
                ctx->stat_sd_repaired++;
            }
        }
        if (!force_rebuild || !fixed) {
            chkdsk_add_finding(ctx, 3, CHKDSK_SEV_ERROR, fixed, NTFS_MFT_SECURE,
                               "$Secure:$SII index mismatch or corruption (%s with %zu entries).",
                               fixed ? "rebuilt" : "needs rebuild", tbl->count);
        }
    }
}

ntfs_err_t chkdsk_stage3(chkdsk_ctx_t *ctx) {
    chkdsk_report_stage(ctx, 3, "Examining security descriptors");

    ntfs_attr_handle_t sds_attr;
    ntfs_err_t err = ntfs_attr_open(ctx->vol, NTFS_MFT_SECURE, NTFS_AT_DATA,
                                    k_sds_utf16le, 4u, &sds_attr);
    if (err != NTFS_OK) {
        chkdsk_add_finding(ctx, 3, CHKDSK_SEV_ERROR, false, NTFS_MFT_SECURE,
                           "$Secure:$SDS stream is missing or unreadable: %s",
                           ntfs_strerror(err));
        return NTFS_OK;
    }

    uint8_t *master = (uint8_t *)malloc(NTFS_SDS_CHUNK_SIZE);
    uint8_t *mirror = (uint8_t *)malloc(NTFS_SDS_CHUNK_SIZE);
    if (master == NULL || mirror == NULL) {
        free(master);
        free(mirror);
        ntfs_attr_close(&sds_attr);
        return NTFS_ERR_NOMEM;
    }

    sds_table_t tbl;
    memset(&tbl, 0, sizeof(tbl));
    bool need_rewrite_sds = false;

    uint64_t num_pairs = (sds_attr.data_size + NTFS_SDS_MIRROR_STRIDE - 1ULL) / NTFS_SDS_MIRROR_STRIDE;
    if (num_pairs == 0 && sds_attr.data_size > 0) {
        num_pairs = 1;
    }

    for (uint64_t p = 0; p < num_pairs; p++) {
        uint64_t m_off = p * NTFS_SDS_MIRROR_STRIDE;
        uint64_t r_off = m_off + NTFS_SDS_CHUNK_SIZE;
        size_t m_len = (sds_attr.data_size > m_off)
                           ? ((sds_attr.data_size - m_off < NTFS_SDS_CHUNK_SIZE)
                                  ? (size_t)(sds_attr.data_size - m_off)
                                  : NTFS_SDS_CHUNK_SIZE)
                           : 0u;
        size_t r_len = (sds_attr.data_size > r_off)
                           ? ((sds_attr.data_size - r_off < NTFS_SDS_CHUNK_SIZE)
                                  ? (size_t)(sds_attr.data_size - r_off)
                                  : NTFS_SDS_CHUNK_SIZE)
                           : 0u;
        if (m_len == 0u && r_len == 0u) {
            break;
        }
        memset(master, 0, NTFS_SDS_CHUNK_SIZE);
        memset(mirror, 0, NTFS_SDS_CHUNK_SIZE);

        size_t got_m = 0, got_r = 0;
        bool m_ok = (m_len > 0u) &&
                    (ntfs_attr_pread(&sds_attr, master, m_len, m_off, &got_m) == NTFS_OK &&
                     got_m == m_len);
        bool r_ok = (r_len > 0u) &&
                    (ntfs_attr_pread(&sds_attr, mirror, r_len, r_off, &got_r) == NTFS_OK &&
                     got_r == r_len);

        bool m_tail_dirty = false;
        bool r_tail_dirty = false;
        size_t m_tail_pos = m_len;
        size_t r_tail_pos = r_len;
        size_t m_used_end = 0;
        size_t r_used_end = 0;
        size_t m_valid = 0;
        size_t r_valid = 0;
        size_t m_bad = m_ok ? parse_sds_page(master, m_len, m_off, NULL, &m_tail_dirty, &m_tail_pos, &m_used_end, &m_valid) : 999u;
        size_t r_bad = r_ok ? parse_sds_page(mirror, r_len, m_off, NULL, &r_tail_dirty, &r_tail_pos, &r_used_end, &r_valid) : 999u;
        (void)r_used_end;

        /*
         * On a healthy Windows/mkfs.ntfs final pair, data_size = p*0x80000 + 0x40000 + used_end,
         * so m_used_end <= r_len and sync_len == r_len (never flagging harmless slack or 16B alignment
         * padding past r_len). If a crash left master ahead of a truncated mirror (m_used_end > r_len),
         * sync_len extends to m_used_end so no valid SDs are dropped.
         */
        size_t sync_len = (m_ok && m_used_end > r_len) ? m_used_end : r_len;
        if (sync_len == 0u) {
            sync_len = m_len;
        }
        if (m_ok) {
            m_tail_dirty = false;
            for (size_t z = m_tail_pos; z < sync_len; z++) {
                if (master[z] != 0u) {
                    m_tail_dirty = true;
                    break;
                }
            }
        }

        bool choose_mirror = r_ok &&
                             (!m_ok || r_valid > m_valid ||
                              (r_valid == m_valid &&
                               (r_bad < m_bad || (r_bad == m_bad && m_tail_dirty && !r_tail_dirty))));

        const uint8_t *chosen = master;
        size_t chosen_len = m_len;
        if (choose_mirror) {
            chosen = mirror;
            chosen_len = r_len;
            bool fixed = false;
            if (ctx->opts.fix) {
                size_t w = 0;
                if (ntfs_attr_pwrite(&sds_attr, mirror, r_len, m_off, &w) == NTFS_OK &&
                    w == r_len) {
                    fixed = true;
                    ctx->stat_sd_repaired++;
                }
            }
            chkdsk_add_finding(ctx, 3, CHKDSK_SEV_ERROR, fixed, NTFS_MFT_SECURE,
                               "$Secure:$SDS master block %llu corrupt/truncated; restored from mirror copy.",
                               (unsigned long long)p);
        } else if (m_ok && (!r_ok || r_len < sync_len || memcmp(master, mirror, sync_len) != 0)) {
            bool fixed = false;
            if (ctx->opts.fix) {
                size_t w = 0;
                if (ntfs_attr_pwrite(&sds_attr, master, sync_len, r_off, &w) == NTFS_OK &&
                    w == sync_len) {
                    fixed = true;
                    ctx->stat_sd_repaired++;
                    if (sync_len > r_len) {
                        r_len = sync_len;
                    }
                }
            }
            chkdsk_add_finding(ctx, 3, CHKDSK_SEV_ERROR, fixed, NTFS_MFT_SECURE,
                               "Fixing mirror copy of the security descriptors data stream (block %llu).",
                               (unsigned long long)p);
        }

        size_t chosen_bad = (chosen == master) ? m_bad : r_bad;
        bool chosen_tail_dirty = (chosen == master) ? m_tail_dirty : r_tail_dirty;
        size_t chosen_tail_pos = (chosen == master) ? m_tail_pos : r_tail_pos;
        if (chosen_bad > 0) {
            need_rewrite_sds = true;
        } else if (chosen_tail_dirty && chosen_tail_pos < sync_len) {
            /* Zero trailing slack in-place without shifting offsets or forcing $SII/$SDH rebuild */
            size_t m_zlen = (chosen_tail_pos < m_len) ? (m_len - chosen_tail_pos) : 0u;
            size_t r_zlen = (chosen_tail_pos < r_len) ? (r_len - chosen_tail_pos) : 0u;
            size_t max_zlen = (m_zlen > r_zlen) ? m_zlen : r_zlen;
            bool fixed = false;
            if (ctx->opts.fix && max_zlen > 0u) {
                uint8_t *zeros = (uint8_t *)calloc(1, max_zlen);
                if (zeros != NULL) {
                    size_t w1 = 0, w2 = 0;
                    bool ok1 = (m_zlen == 0u) ||
                               (ntfs_attr_pwrite(&sds_attr, zeros, m_zlen, m_off + chosen_tail_pos, &w1) == NTFS_OK &&
                                w1 == m_zlen);
                    bool ok2 = (r_zlen == 0u) ||
                               (ntfs_attr_pwrite(&sds_attr, zeros, r_zlen, r_off + chosen_tail_pos, &w2) == NTFS_OK &&
                                w2 == r_zlen);
                    if (ok1 && ok2) {
                        fixed = true;
                        ctx->stat_sd_repaired++;
                    }
                    free(zeros);
                }
            }
            chkdsk_add_finding(ctx, 3, CHKDSK_SEV_MINOR, fixed, NTFS_MFT_SECURE,
                               "Zeroed trailing slack in $Secure:$SDS block %llu.",
                               (unsigned long long)p);
        }
        bool tmp_tail = false;
        (void)parse_sds_page(chosen, chosen_len, m_off, &tbl, &tmp_tail, NULL, NULL, NULL);
    }

    free(master);
    free(mirror);

    /* Check per-file security_id references & synthesize defaults only for truly undefined IDs */
    uint8_t def_sd[256];
    size_t def_sd_len = 0;
    bool have_def_sd = (ntfs_sd_build_default(false, def_sd, sizeof(def_sd), &def_sd_len) == NTFS_OK);

    for (size_t i = 0; i < ctx->secid_ref_count; i++) {
        uint32_t sid = ctx->secid_refs[i].security_id;
        if (sid == 0u || sid < NTFS_SEC_ID_FIRST_VALID) {
            continue;
        }
        if (!sds_table_has_id(&tbl, sid)) {
            /* Safety guard: try live $SII+$SDS lookup before ever synthesizing def_sd */
            size_t fb_cap = 0x20000u - NTFS_SDS_HDR_SIZE;
            uint8_t *fb_sd = (uint8_t *)malloc(fb_cap);
            size_t fb_len = 0;
            uint8_t sii_key[4];
            uint8_t sii_hdr[32];
            size_t sii_len = 0;
            ntfs_put_le32(sii_key, sid);
            if (fb_sd != NULL &&
                ntfs_view_index_lookup(ctx->vol, NTFS_MFT_SECURE, k_sii_utf16le, 4u,
                                       NTFS_COLLATION_NTOFS_ULONG, sii_key, sizeof(sii_key),
                                       sii_hdr, sizeof(sii_hdr), &sii_len) == NTFS_OK &&
                sii_len >= 20u &&
                ntfs_secure_lookup(ctx->vol, sid, fb_sd, fb_cap, &fb_len) == NTFS_OK &&
                fb_len > 0 && fb_len <= fb_cap &&
                ntfs_sd_validate(fb_sd, (uint32_t)fb_len) == NTFS_OK) {
                ntfs_sd_hdr_t fh;
                fh.hash = ntfs_sd_hash(fb_sd, (uint32_t)fb_len);
                fh.security_id = sid;
                fh.offset = ntfs_le64(sii_hdr + 8u);
                fh.length = NTFS_SDS_HDR_SIZE + (uint32_t)fb_len;
                (void)sds_table_add(&tbl, &fh, fb_sd, (uint32_t)fb_len);
                free(fb_sd);
                continue;
            }
            free(fb_sd);

            bool fixed = false;
            if (ctx->opts.fix && have_def_sd) {
                ntfs_sd_hdr_t h;
                h.hash = ntfs_sd_hash(def_sd, (uint32_t)def_sd_len);
                h.security_id = sid;
                h.offset = 0;
                h.length = NTFS_SDS_HDR_SIZE + (uint32_t)def_sd_len;
                if (sds_table_add(&tbl, &h, def_sd, (uint32_t)def_sd_len) == NTFS_OK) {
                    need_rewrite_sds = true;
                    fixed = true;
                    ctx->stat_sd_repaired++;
                }
            }
            chkdsk_add_finding(ctx, 3, CHKDSK_SEV_ERROR, fixed, NTFS_MFT_SECURE,
                               "Creating default security descriptor for undefined security ID %u.",
                               (unsigned)sid);
        }
    }

    /* /sdcleanup: garbage-collect unreferenced security descriptors and compact $SDS */
    if (ctx->opts.sdcleanup) {
        size_t kept = 0;
        for (size_t i = 0; i < tbl.count; i++) {
            uint32_t sid = tbl.entries[i].hdr.security_id;
            if (chkdsk_secid_get_ref(ctx, sid) == 0ULL) {
                free(tbl.entries[i].sd_bytes);
                ctx->stat_sd_cleaned++;
                need_rewrite_sds = true;
            } else {
                if (kept != i) {
                    tbl.entries[kept] = tbl.entries[i];
                }
                kept++;
            }
        }
        tbl.count = kept;
        if (ctx->stat_sd_cleaned > 0) {
            chkdsk_add_finding(ctx, 3, CHKDSK_SEV_MINOR, ctx->opts.fix, NTFS_MFT_SECURE,
                               "Cleaned up %llu unused security descriptor(s) (/sdcleanup).",
                               (unsigned long long)ctx->stat_sd_cleaned);
        }
    }

    bool sds_write_ok = true;
    if (need_rewrite_sds && ctx->opts.fix) {
        if (ctx->vol->alloc == NULL) {
            (void)ntfs_alloc_init(ctx->vol, ctx->vol->opts.mft_zone_tier, &ctx->vol->alloc);
        }
        ntfs_err_t werr = write_compacted_sds(&sds_attr, &tbl);
        if (werr == NTFS_OK) {
            ctx->stat_sd_repaired++;
        } else {
            sds_write_ok = false;
            chkdsk_add_finding(ctx, 3, CHKDSK_SEV_ERROR, false, NTFS_MFT_SECURE,
                               "Failed to rewrite/compact $Secure:$SDS: %s", ntfs_strerror(werr));
        }
    }

    ntfs_attr_close(&sds_attr);

    /* Verify and cleanly rebuild $SII and $SDH indexes only if $SDS commit succeeded */
    if (sds_write_ok) {
        sync_sii_and_sdh_indexes(ctx, &tbl, need_rewrite_sds);
    }

    sds_table_free(&tbl);
    chkdsk_report_progress(ctx, "  Security descriptor verification completed.");
    return NTFS_OK;
}
