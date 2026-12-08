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

/* Parse a 256 KiB $SDS page and return number of invalid entries encountered */
static size_t parse_sds_page(const uint8_t *page, uint64_t page_base_off,
                             sds_table_t *out_tbl, bool *out_dirty_tail) {
    size_t bad = 0;
    size_t pos = 0;

    while (pos + NTFS_SDS_HDR_SIZE <= NTFS_SDS_CHUNK_SIZE) {
        uint32_t hash = ntfs_le32(page + pos + 0);
        uint32_t sec_id = ntfs_le32(page + pos + 4);
        uint64_t off = ntfs_le64(page + pos + 8);
        uint32_t len = ntfs_le32(page + pos + 16);

        if (len == 0u && hash == 0u && sec_id == 0u && off == 0ULL) {
            /* End of entries in this 256 KiB page; verify remaining tail is zero */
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
            /* Flush current master + mirror pair */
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

static void sync_sii_and_sdh_indexes(chkdsk_ctx_t *ctx, const sds_table_t *tbl) {
    for (size_t i = 0; i < tbl->count; i++) {
        const ntfs_sd_hdr_t *h = &tbl->entries[i].hdr;
        uint8_t expected_data[20];
        serialize_sd_hdr(h, expected_data);

        /* Verify $SII (collation 0x10, 4-byte key = security_id) */
        uint8_t sii_key[4];
        ntfs_put_le32(sii_key, h->security_id);
        uint8_t got_data[32];
        size_t got_len = 0;
        ntfs_err_t err = ntfs_view_index_lookup(ctx->vol, NTFS_MFT_SECURE,
                                                k_sii_utf16le, 4u,
                                                NTFS_COLLATION_NTOFS_ULONG,
                                                sii_key, sizeof(sii_key),
                                                got_data, sizeof(got_data), &got_len);
        if (err != NTFS_OK || got_len < 20u || memcmp(got_data, expected_data, 20u) != 0) {
            bool fixed = false;
            if (ctx->opts.fix) {
                (void)ntfs_view_index_delete(ctx->vol, NTFS_MFT_SECURE, k_sii_utf16le, 4u,
                                             NTFS_COLLATION_NTOFS_ULONG, sii_key, sizeof(sii_key));
                if (ntfs_view_index_insert(ctx->vol, NTFS_MFT_SECURE, k_sii_utf16le, 4u,
                                           NTFS_COLLATION_NTOFS_ULONG, sii_key, sizeof(sii_key),
                                           expected_data, sizeof(expected_data)) == NTFS_OK) {
                    fixed = true;
                    ctx->stat_sd_repaired++;
                }
            }
            chkdsk_add_finding(ctx, 3, CHKDSK_SEV_ERROR, fixed, NTFS_MFT_SECURE,
                               "$Secure:$SII entry for security_id %u missing or mismatched.",
                               (unsigned)h->security_id);
        }

        /* Verify $SDH (collation 0x12, 8-byte key = (hash, security_id), 24-byte data = 20B hdr + "II\0\0") */
        uint8_t sdh_key[8];
        ntfs_put_le32(sdh_key + 0, h->hash);
        ntfs_put_le32(sdh_key + 4, h->security_id);
        uint8_t sdh_data[24];
        memcpy(sdh_data, expected_data, 20u);
        sdh_data[20] = 'I';
        sdh_data[21] = 'I';
        sdh_data[22] = 0u;
        sdh_data[23] = 0u;
        got_len = 0;
        err = ntfs_view_index_lookup(ctx->vol, NTFS_MFT_SECURE,
                                     k_sdh_utf16le, 4u,
                                     NTFS_COLLATION_NTOFS_SECURITY_HASH,
                                     sdh_key, sizeof(sdh_key),
                                     got_data, sizeof(got_data), &got_len);
        if (err != NTFS_OK || got_len < 20u || memcmp(got_data, expected_data, 20u) != 0) {
            bool fixed = false;
            if (ctx->opts.fix) {
                (void)ntfs_view_index_delete(ctx->vol, NTFS_MFT_SECURE, k_sdh_utf16le, 4u,
                                             NTFS_COLLATION_NTOFS_SECURITY_HASH, sdh_key, sizeof(sdh_key));
                if (ntfs_view_index_insert(ctx->vol, NTFS_MFT_SECURE, k_sdh_utf16le, 4u,
                                           NTFS_COLLATION_NTOFS_SECURITY_HASH, sdh_key, sizeof(sdh_key),
                                           sdh_data, sizeof(sdh_data)) == NTFS_OK) {
                    fixed = true;
                    ctx->stat_sd_repaired++;
                }
            }
            chkdsk_add_finding(ctx, 3, CHKDSK_SEV_ERROR, fixed, NTFS_MFT_SECURE,
                               "$Secure:$SDH entry for security_id %u missing or mismatched.",
                               (unsigned)h->security_id);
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
        size_t m_bad = m_ok ? parse_sds_page(master, m_off, NULL, &m_tail_dirty) : 999u;
        size_t r_bad = r_ok ? parse_sds_page(mirror, m_off, NULL, &r_tail_dirty) : 999u;

        const uint8_t *chosen = master;
        if (m_bad > r_bad && r_ok) {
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
                               "$Secure:$SDS master block %llu corrupt; restored from mirror copy.",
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
        (void)parse_sds_page(chosen, m_off, &tbl, &tmp_tail);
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
                if (ctx->opts.fix) {
                    uint8_t sii_key[4];
                    ntfs_put_le32(sii_key, sid);
                    (void)ntfs_view_index_delete(ctx->vol, NTFS_MFT_SECURE,
                                                 k_sii_utf16le, 4u,
                                                 NTFS_COLLATION_NTOFS_ULONG,
                                                 sii_key, sizeof(sii_key));
                    uint8_t sdh_key[8];
                    ntfs_put_le32(sdh_key + 0, tbl.entries[i].hdr.hash);
                    ntfs_put_le32(sdh_key + 4, sid);
                    (void)ntfs_view_index_delete(ctx->vol, NTFS_MFT_SECURE,
                                                 k_sdh_utf16le, 4u,
                                                 NTFS_COLLATION_NTOFS_SECURITY_HASH,
                                                 sdh_key, sizeof(sdh_key));
                }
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

    /* Verify and repair $SII and $SDH indexes against verified $SDS entries */
    sync_sii_and_sdh_indexes(ctx, &tbl);

    sds_table_free(&tbl);
    chkdsk_report_progress(ctx, "  Security descriptor verification completed.");
    return NTFS_OK;
}
