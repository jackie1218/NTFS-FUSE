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

/* Parse a 256 KiB $SDS page, returning invalid count and outputting valid entry count */
static size_t parse_sds_page(const uint8_t *page, uint64_t page_base_off,
                             sds_table_t *out_tbl, bool *out_dirty_tail,
                             size_t *out_valid) {
    size_t bad = 0;
    size_t valid = 0;
    size_t pos = 0;

    while (pos + NTFS_SDS_HDR_SIZE <= NTFS_SDS_CHUNK_SIZE) {
        uint32_t hash = ntfs_le32(page + pos + 0);
        uint32_t sec_id = ntfs_le32(page + pos + 4);
        uint64_t off = ntfs_le64(page + pos + 8);
        uint32_t len = ntfs_le32(page + pos + 16);

        if (len == 0u && hash == 0u && sec_id == 0u && off == 0ULL) {
            for (size_t z = pos; z < NTFS_SDS_CHUNK_SIZE; z++) {
                if (page[z] != 0u) {
                    *out_dirty_tail = true;
                    break;
                }
            }
            break;
        }

        if (len < 40u || pos + len > NTFS_SDS_CHUNK_SIZE ||
            off != page_base_off + pos || sec_id < NTFS_SEC_ID_FIRST_VALID) {
            bad++;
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
        if (pos + aligned_len > NTFS_SDS_CHUNK_SIZE) {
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
        if (ntfs_attr_pwrite(sds_attr, page, NTFS_SDS_CHUNK_SIZE, master_off, &w1) != NTFS_OK ||
            ntfs_attr_pwrite(sds_attr, page, NTFS_SDS_CHUNK_SIZE, mirror_off, &w2) != NTFS_OK) {
            err = NTFS_ERR_IO;
        } else {
            uint64_t final_size = (pair_idx + 1ULL) * NTFS_SDS_MIRROR_STRIDE;
            (void)ntfs_attr_truncate(sds_attr, final_size);
        }
    }

    free(page);
    return err;
}

/* ==========================================================================
 * $SII and $SDH Structural Verification & Clean Rebuild
 * ========================================================================== */

static bool count_view_node_entries(ntfs_volume_t *vol, ntfs_attr_handle_t *alloc_attr,
                                    bool has_alloc, const uint8_t *entries, size_t len,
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
            if (!has_alloc) {
                return false;
            }
            uint32_t blk_sz = vol->boot.index_block_size;
            uint64_t blk_off = ntfs_index_vcn_to_offset(vol, ie.subnode_vcn);
            uint64_t blk_end = 0;
            if (blk_off == UINT64_MAX || !ntfs_add_u64(blk_off, blk_sz, &blk_end) ||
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
                ok = count_view_node_entries(vol, alloc_attr, has_alloc,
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

static bool verify_secure_index_structure(ntfs_volume_t *vol, const uint8_t *idx_name,
                                          uint32_t collation, size_t *out_count) {
    *out_count = 0;
    uint32_t frs_size = vol->boot.mft_record_size;
    uint8_t *frs = (uint8_t *)malloc(frs_size);
    if (frs == NULL) {
        return false;
    }
    if (ntfs_mft_read_record(vol, NTFS_MFT_SECURE, frs) != NTFS_OK) {
        free(frs);
        return false;
    }

    ntfs_attr_hdr_t ir_hdr;
    size_t ir_off = 0;
    if (ntfs_frs_find_attr(frs, frs_size, NTFS_AT_INDEX_ROOT, idx_name, 4u, &ir_hdr, &ir_off) != NTFS_OK ||
        ir_hdr.non_resident) {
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
                                      ir_val + 16u + ir.header.entries_offset,
                                      ir.header.index_length - ir.header.entries_offset,
                                      0u, out_count);
    if (has_alloc) {
        ntfs_attr_close(&alloc_attr);
    }
    free(frs);
    return ok;
}

/* Rebuild $SII or $SDH B+ tree from scratch from verified $SDS table */
static ntfs_err_t rebuild_secure_index(ntfs_volume_t *vol, const uint8_t *idx_name,
                                       uint32_t collation, const sds_table_t *tbl,
                                       bool is_sdh) {
    /* Capture old $INDEX_ALLOCATION / $BITMAP runlists to free AFTER base FRS update succeeds */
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

    /* Remove old $INDEX_ROOT, $INDEX_ALLOCATION, $BITMAP for idx_name */
    static const uint32_t k_types[3] = {
        NTFS_AT_INDEX_ROOT, NTFS_AT_INDEX_ALLOCATION, NTFS_AT_BITMAP
    };
    for (size_t t = 0; t < 3u; t++) {
        ntfs_attr_hdr_t ah;
        size_t aoff = 0;
        while (ntfs_frs_find_attr(frs, frs_size, k_types[t], idx_name, 4u, &ah, &aoff) == NTFS_OK) {
            if (ntfs_frs_delete_attr_at(frs, frs_size, aoff) != NTFS_OK) {
                break;
            }
        }
    }

    /* Build fresh empty small $INDEX_ROOT (48 bytes = 16B root hdr + 16B node hdr + 16B END entry) */
    uint8_t root_val[48];
    memset(root_val, 0, sizeof(root_val));
    ntfs_put_le32(root_val + 0, 0u); /* attr_type = 0 for view indexes */
    ntfs_put_le32(root_val + 4, collation);
    ntfs_put_le32(root_val + 8, vol->boot.index_block_size);
    root_val[12] = (uint8_t)vol->boot.clusters_per_index_block;
    ntfs_put_le32(root_val + 16, 16u); /* entries_offset */
    ntfs_put_le32(root_val + 20, 32u); /* index_length */
    ntfs_put_le32(root_val + 24, 32u); /* allocated_size */
    root_val[28] = NTFS_INDEX_SMALL;
    ntfs_put_le16(root_val + 32 + 8, 16u); /* END entry length */
    ntfs_put_le16(root_val + 32 + 12, NTFS_IE_END);

    err = ntfs_frs_insert_resident_attr(frs, frs_size, NTFS_AT_INDEX_ROOT,
                                        idx_name, 4u, 0u, root_val, sizeof(root_val));
    if (err == NTFS_OK) {
        err = ntfs_mft_write_record(vol, NTFS_MFT_SECURE, frs);
    }
    free(frs);

    if (err == NTFS_OK) {
        if (vol->alloc != NULL) {
            if (old_alloc_rl.count > 0) {
                (void)ntfs_free_clusters(vol->alloc, &old_alloc_rl);
            }
            if (old_bm_rl.count > 0) {
                (void)ntfs_free_clusters(vol->alloc, &old_bm_rl);
            }
        }
        /* Re-insert every verified $SDS entry */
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
                uint8_t sdh_data[24];
                memcpy(sdh_data, hdr_bytes, 20u);
                sdh_data[20] = 'I';
                sdh_data[21] = 'I';
                sdh_data[22] = 0u;
                sdh_data[23] = 0u;
                err = ntfs_view_index_insert(vol, NTFS_MFT_SECURE, idx_name, 4u,
                                             collation, key, sizeof(key),
                                             sdh_data, sizeof(sdh_data));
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
                            !verify_secure_index_structure(ctx->vol, k_sii_utf16le,
                                                           NTFS_COLLATION_NTOFS_ULONG, &sii_cnt) ||
                            (sii_cnt != tbl->count);
    bool sdh_need_rebuild = force_rebuild ||
                            !verify_secure_index_structure(ctx->vol, k_sdh_utf16le,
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

    if (sii_need_rebuild) {
        bool fixed = false;
        if (ctx->opts.fix) {
            if (rebuild_secure_index(ctx->vol, k_sii_utf16le, NTFS_COLLATION_NTOFS_ULONG,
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

    if (sdh_need_rebuild) {
        bool fixed = false;
        if (ctx->opts.fix) {
            if (rebuild_secure_index(ctx->vol, k_sdh_utf16le, NTFS_COLLATION_NTOFS_SECURITY_HASH,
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
        memset(master, 0, NTFS_SDS_CHUNK_SIZE);
        memset(mirror, 0, NTFS_SDS_CHUNK_SIZE);

        size_t got_m = 0, got_r = 0;
        bool m_ok = (ntfs_attr_pread(&sds_attr, master, NTFS_SDS_CHUNK_SIZE, m_off, &got_m) == NTFS_OK);
        bool r_ok = (r_off < sds_attr.data_size) &&
                    (ntfs_attr_pread(&sds_attr, mirror, NTFS_SDS_CHUNK_SIZE, r_off, &got_r) == NTFS_OK);

        bool m_tail_dirty = false;
        bool r_tail_dirty = false;
        size_t m_valid = 0;
        size_t r_valid = 0;
        size_t m_bad = m_ok ? parse_sds_page(master, m_off, NULL, &m_tail_dirty, &m_valid) : 999u;
        size_t r_bad = r_ok ? parse_sds_page(mirror, m_off, NULL, &r_tail_dirty, &r_valid) : 999u;

        bool choose_mirror = r_ok &&
                             (m_bad > r_bad ||
                              (m_bad == r_bad &&
                               ((m_tail_dirty && !r_tail_dirty) || r_valid > m_valid)));

        const uint8_t *chosen = master;
        if (choose_mirror) {
            chosen = mirror;
            bool fixed = false;
            if (ctx->opts.fix) {
                size_t w = 0;
                if (ntfs_attr_pwrite(&sds_attr, mirror, NTFS_SDS_CHUNK_SIZE, m_off, &w) == NTFS_OK) {
                    fixed = true;
                    ctx->stat_sd_repaired++;
                }
            }
            chkdsk_add_finding(ctx, 3, CHKDSK_SEV_ERROR, fixed, NTFS_MFT_SECURE,
                               "$Secure:$SDS master block %llu corrupt/truncated; restored from mirror copy.",
                               (unsigned long long)p);
        } else if (m_ok && (!r_ok || memcmp(master, mirror, NTFS_SDS_CHUNK_SIZE) != 0)) {
            bool fixed = false;
            if (ctx->opts.fix) {
                size_t w = 0;
                if (ntfs_attr_pwrite(&sds_attr, master, NTFS_SDS_CHUNK_SIZE, r_off, &w) == NTFS_OK) {
                    fixed = true;
                    ctx->stat_sd_repaired++;
                }
            }
            chkdsk_add_finding(ctx, 3, CHKDSK_SEV_ERROR, fixed, NTFS_MFT_SECURE,
                               "Fixing mirror copy of the security descriptors data stream (block %llu).",
                               (unsigned long long)p);
        }

        size_t chosen_bad = (chosen == master) ? m_bad : r_bad;
        bool chosen_tail_dirty = (chosen == master) ? m_tail_dirty : r_tail_dirty;
        if (chosen_bad > 0 || chosen_tail_dirty) {
            need_rewrite_sds = true;
        }
        bool tmp_tail = false;
        (void)parse_sds_page(chosen, m_off, &tbl, &tmp_tail, NULL);
    }

    free(master);
    free(mirror);

    /* Check per-file security_id references & synthesize defaults for undefined IDs */
    uint8_t def_sd[256];
    size_t def_sd_len = 0;
    bool have_def_sd = (ntfs_sd_build_default(false, def_sd, sizeof(def_sd), &def_sd_len) == NTFS_OK);

    for (size_t i = 0; i < ctx->secid_ref_count; i++) {
        uint32_t sid = ctx->secid_refs[i].security_id;
        if (sid == 0u || sid < NTFS_SEC_ID_FIRST_VALID) {
            continue;
        }
        if (!sds_table_has_id(&tbl, sid)) {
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

    if (need_rewrite_sds && ctx->opts.fix) {
        if (ctx->vol->alloc == NULL) {
            (void)ntfs_alloc_init(ctx->vol, ctx->vol->opts.mft_zone_tier, &ctx->vol->alloc);
        }
        if (write_compacted_sds(&sds_attr, &tbl) == NTFS_OK) {
            ctx->stat_sd_repaired++;
        }
    }

    ntfs_attr_close(&sds_attr);

    /* Verify and cleanly rebuild $SII and $SDH indexes against verified $SDS entries */
    sync_sii_and_sdh_indexes(ctx, &tbl, need_rewrite_sds);

    sds_table_free(&tbl);
    chkdsk_report_progress(ctx, "  Security descriptor verification completed.");
    return NTFS_OK;
}
