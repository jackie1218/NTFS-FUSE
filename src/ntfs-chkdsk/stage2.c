#include "chkdsk.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const uint8_t k_i30_utf16le[8] = {'$', 0, 'I', 0, '3', 0, '0', 0};

typedef struct rebuild_list {
    ntfs_dir_rebuild_item_t *items;
    size_t                   count;
    size_t                   cap;
} rebuild_list_t;

static void rebuild_list_free(rebuild_list_t *rl) {
    free(rl->items);
    rl->items = NULL;
    rl->count = 0;
    rl->cap = 0;
}

static void rebuild_list_add(rebuild_list_t *rl, ntfs_mft_ref_t ref, const ntfs_file_name_t *fn) {
    if (rl->count == rl->cap) {
        size_t new_cap = (rl->cap == 0) ? 32u : rl->cap * 2u;
        ntfs_dir_rebuild_item_t *tmp = (ntfs_dir_rebuild_item_t *)realloc(
            rl->items, new_cap * sizeof(*tmp));
        if (tmp == NULL) {
            return;
        }
        rl->items = tmp;
        rl->cap = new_cap;
    }
    rl->items[rl->count].file_ref = ref;
    rl->items[rl->count].fn = *fn;
    rl->count++;
}

typedef struct vcn_set {
    ntfs_vcn_t *vcns;
    size_t      count;
    size_t      cap;
} vcn_set_t;

static bool vcn_set_contains(const vcn_set_t *s, ntfs_vcn_t v) {
    for (size_t i = 0; i < s->count; i++) {
        if (s->vcns[i] == v) {
            return true;
        }
    }
    return false;
}

static bool vcn_set_add(vcn_set_t *s, ntfs_vcn_t v) {
    if (vcn_set_contains(s, v)) {
        return false;
    }
    if (s->count == s->cap) {
        size_t new_cap = (s->cap == 0) ? 32u : s->cap * 2u;
        ntfs_vcn_t *tmp = (ntfs_vcn_t *)realloc(s->vcns, new_cap * sizeof(*tmp));
        if (tmp == NULL) {
            return false;
        }
        s->vcns = tmp;
        s->cap = new_cap;
    }
    s->vcns[s->count++] = v;
    return true;
}

/* ==========================================================================
 * Extension-Aware $FILE_NAME Collector (scans base FRS + all extension FRSs)
 * ========================================================================== */
typedef struct fn_list {
    ntfs_file_name_t *fns;
    size_t            count;
    size_t            cap;
} fn_list_t;

static void fn_list_free(fn_list_t *fl) {
    free(fl->fns);
    fl->fns = NULL;
    fl->count = 0;
    fl->cap = 0;
}

static void fn_list_add(fn_list_t *fl, const ntfs_file_name_t *fn) {
    if (fl->count == fl->cap) {
        size_t new_cap = (fl->cap == 0) ? 8u : fl->cap * 2u;
        ntfs_file_name_t *tmp = (ntfs_file_name_t *)realloc(fl->fns, new_cap * sizeof(*tmp));
        if (tmp == NULL) {
            return;
        }
        fl->fns = tmp;
        fl->cap = new_cap;
    }
    fl->fns[fl->count++] = *fn;
}

static void collect_fns_from_single_frs(const uint8_t *frs, size_t frs_size, fn_list_t *out) {
    ntfs_attr_iter_t it;
    if (ntfs_attr_iter_init(frs, frs_size, &it) != NTFS_OK) {
        return;
    }
    ntfs_attr_hdr_t ah;
    size_t aoff = 0;
    while (ntfs_attr_iter_next(&it, &ah, &aoff) == NTFS_OK) {
        if (ah.type == NTFS_AT_FILE_NAME && !ah.non_resident) {
            ntfs_file_name_t fn;
            if (ntfs_file_name_parse(frs + aoff + ah.value_offset, ah.value_length, &fn) == NTFS_OK) {
                fn_list_add(out, &fn);
            }
        }
    }
}

static bool ext_frs_belongs_to_base(const uint8_t *efrs, size_t frs_size, ntfs_mft_no_t base_no) {
    ntfs_mft_hdr_t ehdr;
    if (ntfs_mft_parse_hdr(efrs, frs_size, &ehdr) != NTFS_OK) {
        return false;
    }
    return ((ehdr.flags & NTFS_MFT_REC_IN_USE) != 0) &&
           (ehdr.base_mft_record != 0ULL) &&
           (NTFS_MFT_NO(ehdr.base_mft_record) == base_no);
}

/* Collect all unique live extension FRS numbers referenced by base_no's on-disk $ATTRIBUTE_LIST */
static size_t collect_live_ext_frs_from_al(ntfs_volume_t *vol, ntfs_mft_no_t base_no,
                                           ntfs_mft_no_t **out_exts) {
    *out_exts = NULL;
    ntfs_attr_handle_t al_h;
    if (ntfs_attr_open(vol, base_no, NTFS_AT_ATTRIBUTE_LIST, NULL, 0, &al_h) != NTFS_OK) {
        return 0;
    }
    size_t count = 0;
    size_t cap = 0;
    if (al_h.data_size > 0 && al_h.data_size <= 4u * 1024u * 1024u) {
        size_t al_len = (size_t)al_h.data_size;
        uint8_t *al_buf = (uint8_t *)malloc(al_len);
        size_t got = 0;
        if (al_buf != NULL && ntfs_attr_pread(&al_h, al_buf, al_len, 0, &got) == NTFS_OK && got == al_len) {
            size_t pos = 0;
            while (pos + 26u <= al_len) {
                uint16_t elen = ntfs_le16(al_buf + pos + 4u);
                if (elen < 26u || (elen & 7u) != 0 || pos + elen > al_len) {
                    break;
                }
                ntfs_mft_ref_t ref = ntfs_le64(al_buf + pos + 16u);
                ntfs_mft_no_t child_no = NTFS_MFT_NO(ref);
                if (child_no != base_no) {
                    bool dup = false;
                    for (size_t k = 0; k < count; k++) {
                        if ((*out_exts)[k] == child_no) {
                            dup = true;
                            break;
                        }
                    }
                    if (!dup) {
                        if (count == cap) {
                            size_t ncap = (cap == 0) ? 8u : cap * 2u;
                            ntfs_mft_no_t *tmp = (ntfs_mft_no_t *)realloc(*out_exts, ncap * sizeof(*tmp));
                            if (tmp == NULL) {
                                break;
                            }
                            *out_exts = tmp;
                            cap = ncap;
                        }
                        (*out_exts)[count++] = child_no;
                    }
                }
                pos += elen;
            }
        }
        free(al_buf);
    }
    ntfs_attr_close(&al_h);
    return count;
}

static void collect_all_fns(chkdsk_ctx_t *ctx, ntfs_mft_no_t base_no, fn_list_t *out) {
    memset(out, 0, sizeof(*out));
    uint32_t frs_size = ctx->boot.mft_record_size;
    uint8_t *frs = (uint8_t *)malloc(frs_size);
    if (frs == NULL) {
        return;
    }
    if (ntfs_mft_read_record(ctx->vol, base_no, frs) == NTFS_OK) {
        collect_fns_from_single_frs(frs, frs_size, out);
    }
    ntfs_mft_no_t *exts = NULL;
    size_t ext_cnt = collect_live_ext_frs_from_al(ctx->vol, base_no, &exts);
    for (size_t k = 0; k < ext_cnt; k++) {
        if (ntfs_mft_read_record(ctx->vol, exts[k], frs) == NTFS_OK &&
            ext_frs_belongs_to_base(frs, frs_size, base_no)) {
            collect_fns_from_single_frs(frs, frs_size, out);
        }
    }
    free(exts);
    free(frs);
}

/* Build complete rebuild list for directory `dir_no` from all in-use base FRSs (incl. system & extensions) */
static void collect_complete_dir_items(chkdsk_ctx_t *ctx, ntfs_mft_no_t dir_no, rebuild_list_t *out) {
    for (ntfs_mft_no_t i = 0; i < ctx->total_mft_records; i++) {
        const chkdsk_frs_info_t *info = &ctx->frs_info[i];
        if (!info->in_use || !info->is_base) {
            continue;
        }
        fn_list_t fns;
        collect_all_fns(ctx, i, &fns);
        ntfs_mft_ref_t ref = NTFS_MAKE_MFT_REF(i, info->seq_no);
        for (size_t k = 0; k < fns.count; k++) {
            if (NTFS_MFT_NO(fns.fns[k].parent_dir) == dir_no) {
                /* Skip root "." self-entry if dir_no == 5 && i == 5 */
                if (i == NTFS_MFT_ROOT && dir_no == NTFS_MFT_ROOT) {
                    continue;
                }
                rebuild_list_add(out, ref, &fns.fns[k]);
            }
        }
        fn_list_free(&fns);
    }
}

/* Validate an index node (root or INDX block) with $I30:$BITMAP and cross-node key bounds */
static void verify_index_node(chkdsk_ctx_t *ctx, ntfs_mft_no_t dir_no,
                              ntfs_attr_handle_t *alloc_attr, bool has_alloc,
                              const uint8_t *idx_bm, size_t idx_bm_len,
                              const uint8_t *entries_base, size_t entries_len,
                              uint32_t depth, int *expected_leaf_depth,
                              const ntfs_file_name_t *min_key, const ntfs_file_name_t *max_key,
                              vcn_set_t *visited, bool *out_corrupt) {
    if (depth > NTFS_INDEX_MAX_DEPTH) {
        *out_corrupt = true;
        return;
    }

    size_t pos = 0;
    bool has_prev = false;
    ntfs_file_name_t prev_fn;
    memset(&prev_fn, 0, sizeof(prev_fn));
    bool saw_end = false;

    while (pos < entries_len) {
        ntfs_index_entry_t ie;
        if (ntfs_index_entry_parse(entries_base + pos, entries_len - pos, &ie) != NTFS_OK) {
            *out_corrupt = true;
            break;
        }
        if (ie.length < 16u || (ie.length & 7u) != 0 || pos + ie.length > entries_len) {
            *out_corrupt = true;
            break;
        }

        bool is_end = ((ie.flags & NTFS_IE_END) != 0);
        ntfs_file_name_t fn;
        bool fn_valid = false;
        if (!is_end) {
            if (ie.key == NULL || ntfs_file_name_parse(ie.key, ie.key_length, &fn) != NTFS_OK) {
                *out_corrupt = true;
            } else {
                fn_valid = true;
                if (has_prev) {
                    int cmp = ntfs_collate_filename(&ctx->vol->upcase,
                                                    prev_fn.name_utf16le, prev_fn.name_len,
                                                    fn.name_utf16le, fn.name_len);
                    if (cmp >= 0) {
                        *out_corrupt = true;
                    }
                }
                if (min_key != NULL) {
                    int cmp = ntfs_collate_filename(&ctx->vol->upcase,
                                                    min_key->name_utf16le, min_key->name_len,
                                                    fn.name_utf16le, fn.name_len);
                    if (cmp >= 0) {
                        *out_corrupt = true;
                    }
                }
                if (max_key != NULL) {
                    int cmp = ntfs_collate_filename(&ctx->vol->upcase,
                                                    fn.name_utf16le, fn.name_len,
                                                    max_key->name_utf16le, max_key->name_len);
                    if (cmp >= 0) {
                        *out_corrupt = true;
                    }
                }
            }
        }

        if ((ie.flags & NTFS_IE_NODE) != 0) {
            if (!has_alloc) {
                *out_corrupt = true;
            } else if (!vcn_set_add(visited, ie.subnode_vcn)) {
                *out_corrupt = true;
            } else {
                uint32_t blk_sz = ctx->boot.index_block_size;
                uint64_t blk_off = ntfs_index_vcn_to_offset(ctx->vol, ie.subnode_vcn);
                uint64_t blk_end = 0;

                /* Verify $I30:$BITMAP has this block's bit set */
                bool bm_bit_ok = true;
                if (idx_bm != NULL && blk_off != UINT64_MAX) {
                    uint64_t blk_idx = blk_off / blk_sz;
                    size_t byte_i = (size_t)(blk_idx >> 3);
                    if (byte_i >= idx_bm_len ||
                        (((unsigned)idx_bm[byte_i] >> (blk_idx & 7u)) & 1u) == 0u) {
                        bm_bit_ok = false;
                    }
                }

                if (!bm_bit_ok || blk_off == UINT64_MAX ||
                    !ntfs_add_u64(blk_off, blk_sz, &blk_end) ||
                    blk_end > alloc_attr->data_size) {
                    *out_corrupt = true;
                } else {
                    uint8_t *blk = (uint8_t *)malloc(blk_sz);
                    if (blk != NULL) {
                        size_t got = 0;
                        if (ntfs_attr_pread(alloc_attr, blk, blk_sz, blk_off, &got) != NTFS_OK ||
                            got != blk_sz ||
                            ntfs_le32(blk) != NTFS_INDX_MAGIC ||
                            ntfs_usa_unfixup(blk, blk_sz, NTFS_INDX_HDR_MIN_SIZE, NULL) != NTFS_OK) {
                            *out_corrupt = true;
                        } else {
                            ntfs_index_block_hdr_t bh;
                            if (ntfs_index_block_parse(blk, blk_sz, &bh) != NTFS_OK ||
                                bh.vcn != ie.subnode_vcn ||
                                bh.header.entries_offset < 16u ||
                                bh.header.entries_offset > bh.header.index_length ||
                                0x18u + bh.header.index_length > blk_sz) {
                                *out_corrupt = true;
                            } else {
                                const ntfs_file_name_t *child_min = has_prev ? &prev_fn : min_key;
                                const ntfs_file_name_t *child_max = (!is_end && fn_valid) ? &fn : max_key;
                                verify_index_node(ctx, dir_no, alloc_attr, has_alloc,
                                                  idx_bm, idx_bm_len,
                                                  blk + 0x18u + bh.header.entries_offset,
                                                  bh.header.index_length - bh.header.entries_offset,
                                                  depth + 1u, expected_leaf_depth,
                                                  child_min, child_max,
                                                  visited, out_corrupt);
                            }
                        }
                        free(blk);
                    }
                }
            }
        } else {
            if (*expected_leaf_depth < 0) {
                *expected_leaf_depth = (int)depth;
            } else if (*expected_leaf_depth != (int)depth) {
                *out_corrupt = true;
            }
        }

        if (is_end) {
            saw_end = true;
            break;
        }
        if (fn_valid) {
            prev_fn = fn;
            has_prev = true;
        }
        pos += ie.length;
    }

    if (!saw_end) {
        *out_corrupt = true;
    }
}

/* Locate $INDEX_ROOT ($I30) in base FRS or any extension FRS of dir_no */
static bool find_dir_index_root(chkdsk_ctx_t *ctx, ntfs_mft_no_t dir_no,
                                uint8_t *frs_buf, ntfs_attr_hdr_t *out_hdr, size_t *out_off) {
    uint32_t frs_size = ctx->boot.mft_record_size;
    if (ntfs_mft_read_record(ctx->vol, dir_no, frs_buf) == NTFS_OK &&
        ntfs_frs_find_attr(frs_buf, frs_size, NTFS_AT_INDEX_ROOT, k_i30_utf16le, 4u,
                           out_hdr, out_off) == NTFS_OK && !out_hdr->non_resident) {
        return true;
    }
    ntfs_mft_no_t *exts = NULL;
    size_t ext_cnt = collect_live_ext_frs_from_al(ctx->vol, dir_no, &exts);
    bool found = false;
    for (size_t k = 0; k < ext_cnt; k++) {
        if (ntfs_mft_read_record(ctx->vol, exts[k], frs_buf) == NTFS_OK &&
            ext_frs_belongs_to_base(frs_buf, frs_size, dir_no) &&
            ntfs_frs_find_attr(frs_buf, frs_size, NTFS_AT_INDEX_ROOT, k_i30_utf16le, 4u,
                               out_hdr, out_off) == NTFS_OK && !out_hdr->non_resident) {
            found = true;
            break;
        }
    }
    free(exts);
    return found;
}

static void rebuild_corrupt_directory(chkdsk_ctx_t *ctx, ntfs_mft_no_t dir_no, const char *reason) {
    rebuild_list_t items;
    memset(&items, 0, sizeof(items));
    collect_complete_dir_items(ctx, dir_no, &items);

    bool fixed = false;
    if (ctx->opts.fix) {
        if (ntfs_dir_rebuild(ctx->vol, dir_no, items.items, items.count) == NTFS_OK) {
            fixed = true;
            /* Grow frs_info/mft_bitmap if rebuild expanded $MFT, then resync dir_no's extensions */
            if (ctx->vol->mft_record_count > ctx->total_mft_records) {
                uint64_t new_n = ctx->vol->mft_record_count;
                chkdsk_frs_info_t *nf = (chkdsk_frs_info_t *)realloc(
                    ctx->frs_info, (size_t)new_n * sizeof(chkdsk_frs_info_t));
                if (nf != NULL) {
                    memset(nf + ctx->total_mft_records, 0,
                           (size_t)(new_n - ctx->total_mft_records) * sizeof(chkdsk_frs_info_t));
                    ctx->frs_info = nf;
                    ctx->total_mft_records = new_n;
                }
                (void)chkdsk_bitmap_grow(&ctx->mft_bitmap, new_n);
            }
            for (ntfs_mft_no_t e = 0; e < ctx->total_mft_records; e++) {
                if (ctx->frs_info[e].in_use && !ctx->frs_info[e].is_base &&
                    ctx->frs_info[e].base_frs == dir_no) {
                    ctx->frs_info[e].in_use = false;
                    ctx->frs_info[e].base_frs = 0;
                }
            }
            ntfs_mft_no_t *exts = NULL;
            size_t ext_cnt = collect_live_ext_frs_from_al(ctx->vol, dir_no, &exts);
            if (ext_cnt > 0 && dir_no < ctx->total_mft_records) {
                ctx->frs_info[dir_no].has_attr_list = true;
            }
            for (size_t k = 0; k < ext_cnt; k++) {
                ntfs_mft_no_t e = exts[k];
                if (e < ctx->total_mft_records) {
                    ctx->frs_info[e].in_use = true;
                    ctx->frs_info[e].is_base = false;
                    ctx->frs_info[e].base_frs = dir_no;
                    ctx->frs_info[e].claimed_ext = true;
                    chkdsk_bitmap_set(&ctx->mft_bitmap, e);
                }
            }
            free(exts);
        }
    }
    chkdsk_add_finding(ctx, 2, CHKDSK_SEV_ERROR, fixed, dir_no,
                       "%s in directory FRS %llu (%s with %zu entries).",
                       reason, (unsigned long long)dir_no,
                       fixed ? "rebuilt" : "needs rebuild", items.count);
    rebuild_list_free(&items);
}

static void verify_directory_btree(chkdsk_ctx_t *ctx, ntfs_mft_no_t dir_no) {
    uint32_t frs_size = ctx->boot.mft_record_size;
    uint8_t *frs = (uint8_t *)malloc(frs_size);
    if (frs == NULL) {
        return;
    }

    ntfs_attr_hdr_t ir_hdr;
    size_t ir_off = 0;
    bool corrupt = false;

    if (!find_dir_index_root(ctx, dir_no, frs, &ir_hdr, &ir_off)) {
        corrupt = true;
    } else {
        const uint8_t *ir_val = frs + ir_off + ir_hdr.value_offset;
        ntfs_index_root_t ir;
        if (ntfs_index_root_parse(ir_val, ir_hdr.value_length, &ir) != NTFS_OK ||
            ir.attr_type != NTFS_AT_FILE_NAME ||
            ir.collation_rule != NTFS_COLLATION_FILENAME ||
            ir.index_block_size != ctx->boot.index_block_size ||
            ir.header.entries_offset < 16u ||
            ir.header.entries_offset > ir.header.index_length ||
            16u + ir.header.index_length > ir_hdr.value_length) {
            corrupt = true;
        } else {
            ntfs_attr_handle_t alloc_attr;
            bool has_alloc = false;
            uint8_t *idx_bm = NULL;
            size_t idx_bm_len = 0;

            if ((ir.header.flags & NTFS_INDEX_LARGE) != 0) {
                if (ntfs_attr_open(ctx->vol, dir_no, NTFS_AT_INDEX_ALLOCATION,
                                   k_i30_utf16le, 4u, &alloc_attr) == NTFS_OK) {
                    has_alloc = true;
                    if ((alloc_attr.data_size % ctx->boot.index_block_size) != 0) {
                        corrupt = true;
                    }
                } else {
                    corrupt = true;
                }

                ntfs_attr_handle_t bm_attr;
                if (ntfs_attr_open(ctx->vol, dir_no, NTFS_AT_BITMAP,
                                   k_i30_utf16le, 4u, &bm_attr) == NTFS_OK) {
                    if (bm_attr.data_size > 0 && bm_attr.data_size <= 4u * 1024u * 1024u) {
                        idx_bm_len = (size_t)bm_attr.data_size;
                        idx_bm = (uint8_t *)malloc(idx_bm_len);
                        size_t got = 0;
                        if (idx_bm == NULL ||
                            ntfs_attr_pread(&bm_attr, idx_bm, idx_bm_len, 0, &got) != NTFS_OK ||
                            got != idx_bm_len) {
                            free(idx_bm);
                            idx_bm = NULL;
                            idx_bm_len = 0;
                            corrupt = true;
                        }
                    } else {
                        corrupt = true;
                    }
                    ntfs_attr_close(&bm_attr);
                } else {
                    corrupt = true;
                }
            }

            vcn_set_t visited;
            memset(&visited, 0, sizeof(visited));
            int expected_depth = -1;

            verify_index_node(ctx, dir_no, has_alloc ? &alloc_attr : NULL, has_alloc,
                              idx_bm, idx_bm_len,
                              ir_val + 16u + ir.header.entries_offset,
                              ir.header.index_length - ir.header.entries_offset,
                              0u, &expected_depth, NULL, NULL,
                              &visited, &corrupt);

            free(visited.vcns);
            free(idx_bm);
            if (has_alloc) {
                ntfs_attr_close(&alloc_attr);
            }
        }
    }

    free(frs);

    if (corrupt) {
        rebuild_corrupt_directory(ctx, dir_no, "Corrupt or mis-ordered $I30 index");
    }
}

/* ==========================================================================
 * Bi-directional $I30 <-> $FILE_NAME Checking
 * ========================================================================== */

typedef struct dir_check_item {
    ntfs_mft_ref_t   ref;
    ntfs_file_name_t fn;
} dir_check_item_t;

typedef struct dir_check_list {
    dir_check_item_t *items;
    size_t            count;
    size_t            cap;
} dir_check_list_t;

static bool collect_dir_entries_cb(ntfs_mft_ref_t ref, const ntfs_file_name_t *fn,
                                   uint64_t cookie, void *ctx_ptr) {
    NTFS_UNUSED(cookie);
    dir_check_list_t *list = (dir_check_list_t *)ctx_ptr;
    if (list->count == list->cap) {
        size_t new_cap = (list->cap == 0) ? 32u : list->cap * 2u;
        dir_check_item_t *tmp = (dir_check_item_t *)realloc(list->items, new_cap * sizeof(*tmp));
        if (tmp == NULL) {
            return false;
        }
        list->items = tmp;
        list->cap = new_cap;
    }
    list->items[list->count].ref = ref;
    list->items[list->count].fn = *fn;
    list->count++;
    return true;
}

static bool frs_has_matching_fn(chkdsk_ctx_t *ctx, ntfs_mft_no_t child_no,
                                ntfs_mft_no_t expected_parent,
                                const ntfs_file_name_t *target_fn) {
    fn_list_t fns;
    collect_all_fns(ctx, child_no, &fns);
    bool matched = false;
    for (size_t i = 0; i < fns.count; i++) {
        if (NTFS_MFT_NO(fns.fns[i].parent_dir) == expected_parent &&
            fns.fns[i].name_len == target_fn->name_len &&
            memcmp(fns.fns[i].name_utf16le, target_fn->name_utf16le, (size_t)fns.fns[i].name_len * 2u) == 0) {
            matched = true;
            break;
        }
    }
    fn_list_free(&fns);
    return matched;
}

static void check_directory_entries(chkdsk_ctx_t *ctx, ntfs_mft_no_t dir_no) {
    dir_check_list_t list;
    memset(&list, 0, sizeof(list));
    if (ntfs_dir_enum(ctx->vol, dir_no, 0, collect_dir_entries_cb, &list) != NTFS_OK) {
        free(list.items);
        /* Enum failed (e.g. corrupt INDX block/bitmap); rebuild directory from MFT $FILE_NAMEs */
        rebuild_corrupt_directory(ctx, dir_no, "Unreadable $I30 index during enumeration");
        memset(&list, 0, sizeof(list));
        if (!ctx->opts.fix || ntfs_dir_enum(ctx->vol, dir_no, 0, collect_dir_entries_cb, &list) != NTFS_OK) {
            free(list.items);
            return;
        }
    }

    for (size_t i = 0; i < list.count; i++) {
        ntfs_mft_ref_t ref = list.items[i].ref;
        ntfs_mft_no_t child_no = NTFS_MFT_NO(ref);
        uint16_t child_seq = NTFS_MFT_SEQ(ref);
        const ntfs_file_name_t *fn = &list.items[i].fn;

        bool stale = false;
        if (child_no >= ctx->total_mft_records ||
            !ctx->frs_info[child_no].in_use ||
            !ctx->frs_info[child_no].is_base ||
            ctx->frs_info[child_no].seq_no != child_seq) {
            stale = true;
        } else if (!frs_has_matching_fn(ctx, child_no, dir_no, fn)) {
            stale = true;
        }

        if (stale) {
            bool fixed = false;
            if (ctx->opts.fix) {
                if (ntfs_dir_delete(ctx->vol, dir_no, fn->name_utf16le, fn->name_len, true) == NTFS_OK ||
                    (fn->name_type != NTFS_FN_POSIX &&
                     ntfs_dir_delete(ctx->vol, dir_no, fn->name_utf16le, fn->name_len, false) == NTFS_OK)) {
                    fixed = true;
                }
            }
            chkdsk_add_finding(ctx, 2, CHKDSK_SEV_ERROR, fixed, dir_no,
                               "Deleting stale $I30 index entry in directory FRS %llu pointing to FRS %llu.",
                               (unsigned long long)dir_no, (unsigned long long)child_no);
            continue;
        }

        ctx->frs_info[child_no].indexed = true;

        /* Duplicated info sync (skipped under /I) */
        if (!ctx->opts.quick_index && !ctx->frs_info[child_no].is_dir && child_no >= NTFS_FIRST_USER_MFT) {
            const chkdsk_frs_info_t *ci = &ctx->frs_info[child_no];
            bool alloc_ok = !ci->non_resident_data ||
                            (fn->allocated_size == ci->alloc_size) ||
                            (ci->has_compressed_size && fn->allocated_size == ci->compressed_size);
            if (fn->data_size != ci->data_size || !alloc_ok) {
                bool fixed = false;
                if (ctx->opts.fix) {
                    ntfs_file_name_t updated = *fn;
                    updated.data_size = ci->data_size;
                    updated.allocated_size = ci->has_compressed_size ? ci->compressed_size : ci->alloc_size;
                    updated.file_attributes = ci->file_attrs |
                                              (fn->file_attributes & (NTFS_FA_DUP_FILE_NAME_INDEX | NTFS_FA_DUP_VIEW_INDEX));
                    if (ntfs_dir_update_fn(ctx->vol, dir_no, ref, &updated) == NTFS_OK) {
                        fixed = true;
                    }
                }
                chkdsk_add_finding(ctx, 2, CHKDSK_SEV_MINOR, fixed, child_no,
                                   "Duplicated size mismatch in $I30 for FRS %llu.",
                                   (unsigned long long)child_no);
            }
        }
    }

    free(list.items);
}

/* ==========================================================================
 * Helper: Read primary $FILE_NAME of an FRS (extension-aware)
 * ========================================================================== */
static bool get_primary_fn(chkdsk_ctx_t *ctx, ntfs_mft_no_t mft_no,
                           ntfs_file_name_t *out_fn, uint16_t *out_non_dos_links) {
    fn_list_t fns;
    collect_all_fns(ctx, mft_no, &fns);

    bool found = false;
    uint16_t links = 0;
    for (size_t i = 0; i < fns.count; i++) {
        if (fns.fns[i].name_type != NTFS_FN_DOS) {
            links++;
        }
        if (!found || fns.fns[i].name_type == NTFS_FN_WIN32 || fns.fns[i].name_type == NTFS_FN_WIN32_AND_DOS) {
            *out_fn = fns.fns[i];
            found = true;
        }
    }

    if (out_non_dos_links != NULL) {
        *out_non_dos_links = links;
    }
    fn_list_free(&fns);
    return found;
}

/* Delete ALL $FILE_NAME aliases of `child_no` pointing to `parent_no` from `parent_no`'s $I30 */
static void delete_all_fn_from_parent(chkdsk_ctx_t *ctx, ntfs_mft_no_t parent_no,
                                      ntfs_mft_no_t child_no) {
    fn_list_t fns;
    collect_all_fns(ctx, child_no, &fns);
    for (size_t i = 0; i < fns.count; i++) {
        if (NTFS_MFT_NO(fns.fns[i].parent_dir) == parent_no) {
            if (ntfs_dir_delete(ctx->vol, parent_no, fns.fns[i].name_utf16le, fns.fns[i].name_len, true) != NTFS_OK &&
                fns.fns[i].name_type != NTFS_FN_POSIX) {
                (void)ntfs_dir_delete(ctx->vol, parent_no, fns.fns[i].name_utf16le, fns.fns[i].name_len, false);
            }
        }
    }
    fn_list_free(&fns);
}

/* ==========================================================================
 * Directory Cycle Detection & Breaking (3-color DFS/path walk)
 * ========================================================================== */
static void detect_and_break_cycles(chkdsk_ctx_t *ctx) {
    if (ctx->opts.skip_cycles) {
        chkdsk_add_finding(ctx, 2, CHKDSK_SEV_INFO, false, 0,
                           "WARNING: /C specified; skipping directory cycle detection.");
        return;
    }

    uint64_t n = ctx->total_mft_records;
    uint8_t *color = (uint8_t *)calloc((size_t)n, 1); /* 0=unvisited, 1=visiting, 2=rooted */
    ntfs_mft_no_t *parent = (ntfs_mft_no_t *)calloc((size_t)n, sizeof(ntfs_mft_no_t));
    if (color == NULL || parent == NULL) {
        free(color);
        free(parent);
        return;
    }

    for (ntfs_mft_no_t i = 0; i < n; i++) {
        if (!ctx->frs_info[i].in_use || !ctx->frs_info[i].is_base || !ctx->frs_info[i].is_dir) {
            continue;
        }
        if (i == NTFS_MFT_ROOT) {
            parent[i] = NTFS_MFT_ROOT;
            color[i] = 2u;
            continue;
        }
        ntfs_file_name_t fn;
        if (get_primary_fn(ctx, i, &fn, NULL)) {
            parent[i] = NTFS_MFT_NO(fn.parent_dir);
        } else {
            parent[i] = NTFS_MFT_ROOT;
        }
    }

    ntfs_mft_no_t *path = (ntfs_mft_no_t *)malloc((size_t)n * sizeof(ntfs_mft_no_t));
    if (path == NULL) {
        free(color);
        free(parent);
        return;
    }

    for (ntfs_mft_no_t start = 0; start < n; start++) {
        if (!ctx->frs_info[start].in_use || !ctx->frs_info[start].is_base ||
            !ctx->frs_info[start].is_dir || color[start] != 0u) {
            continue;
        }

        size_t plen = 0;
        ntfs_mft_no_t cur = start;
        bool handled_self_loop = false;
        while (cur < n && ctx->frs_info[cur].in_use && ctx->frs_info[cur].is_base &&
               ctx->frs_info[cur].is_dir && color[cur] == 0u) {
            color[cur] = 1u;
            path[plen++] = cur;
            ntfs_mft_no_t p = parent[cur];
            if (p == cur) {
                bool fixed = false;
                if (ctx->opts.fix) {
                    delete_all_fn_from_parent(ctx, p, cur);
                    fixed = true;
                }
                ctx->frs_info[cur].indexed = false;
                ctx->frs_info[cur].force_found_xxx = true;
                ctx->stat_cycles_broken++;
                chkdsk_add_finding(ctx, 2, CHKDSK_SEV_ERROR, fixed, cur,
                                   "Directory self-cycle detected on FRS %llu; broken for orphan recovery.",
                                   (unsigned long long)cur);
                handled_self_loop = true;
                break;
            }
            cur = p;
        }

        if (!handled_self_loop && cur < n && color[cur] == 1u) {
            ntfs_mft_no_t p = parent[cur];
            bool fixed = false;
            if (ctx->opts.fix) {
                delete_all_fn_from_parent(ctx, p, cur);
                fixed = true;
            }
            ctx->frs_info[cur].indexed = false;
            ctx->frs_info[cur].force_found_xxx = true;
            ctx->stat_cycles_broken++;
            chkdsk_add_finding(ctx, 2, CHKDSK_SEV_ERROR, fixed, cur,
                               "Directory cycle detected involving FRS %llu -> FRS %llu; broken to preserve subtree.",
                               (unsigned long long)cur, (unsigned long long)p);
        }

        for (size_t k = 0; k < plen; k++) {
            color[path[k]] = 2u;
        }
    }

    free(path);
    free(color);
    free(parent);
}

/* ==========================================================================
 * Two-Phase Orphan Recovery (Phase 2a: Original Parent, Phase 2b: \found.XXX)
 * ========================================================================== */

static ntfs_err_t ensure_found_dir(chkdsk_ctx_t *ctx, ntfs_mft_no_t *found_mft_no,
                                   uint16_t *found_seq, char *found_name_out,
                                   size_t found_name_cap) {
    if (*found_mft_no != 0) {
        return NTFS_OK;
    }

    if (ctx->vol->alloc == NULL) {
        (void)ntfs_alloc_init(ctx->vol, ctx->vol->opts.mft_zone_tier, &ctx->vol->alloc);
    }

    for (unsigned idx = 0; idx < 1000u; idx++) {
        char name[32];
        snprintf(name, sizeof(name), "found.%03u", idx);
        uint8_t u16[64];
        size_t u16_chars = 0;
        if (ntfs_utf8_to_utf16le(name, strlen(name), u16, 32u, &u16_chars) != NTFS_OK) {
            continue;
        }
        ntfs_mft_ref_t existing_ref = 0;
        if (ntfs_dir_lookup(ctx->vol, NTFS_MFT_ROOT, u16, u16_chars, false, &existing_ref, NULL) == NTFS_ERR_NOENT) {
            ntfs_mft_no_t new_no = 0;
            ntfs_stat_t st;
            ntfs_err_t err = ntfs_op_mkdir(ctx->vol, NTFS_MFT_ROOT, name, 0755, &new_no, &st);
            if (err == NTFS_OK) {
                *found_mft_no = new_no;
                *found_seq = st.seq_no;
                if (new_no >= ctx->mft_bitmap.nbits) {
                    (void)chkdsk_bitmap_grow(&ctx->mft_bitmap, new_no + 1ULL);
                }
                chkdsk_bitmap_set(&ctx->mft_bitmap, new_no);
                if (new_no < ctx->total_mft_records) {
                    memset(&ctx->frs_info[new_no], 0, sizeof(ctx->frs_info[new_no]));
                    ctx->frs_info[new_no].in_use = true;
                    ctx->frs_info[new_no].is_base = true;
                    ctx->frs_info[new_no].is_dir = true;
                    ctx->frs_info[new_no].seq_no = st.seq_no;
                    ctx->frs_info[new_no].indexed = true;
                }

                /* Record \found.XXX's security_id ref so /sdcleanup never deletes it */
                uint32_t frs_size = ctx->boot.mft_record_size;
                uint8_t *frs = (uint8_t *)malloc(frs_size);
                if (frs != NULL && ntfs_mft_read_record(ctx->vol, new_no, frs) == NTFS_OK) {
                    ntfs_attr_hdr_t ah;
                    size_t aoff = 0;
                    if (ntfs_frs_find_attr(frs, frs_size, NTFS_AT_STANDARD_INFORMATION, NULL, 0, &ah, &aoff) == NTFS_OK &&
                        !ah.non_resident) {
                        ntfs_std_info_t si;
                        if (ntfs_std_info_parse(frs + aoff + ah.value_offset, ah.value_length, &si) == NTFS_OK && si.is_v3) {
                            (void)chkdsk_secid_add_ref(ctx, si.security_id);
                        }
                    }
                }
                free(frs);

                snprintf(found_name_out, found_name_cap, "%s", name);
                return NTFS_OK;
            }
            return err;
        }
    }
    return NTFS_ERR_NOSPC;
}

/* Build updated $ATTRIBUTE_LIST bytes dropping old NTFS_AT_FILE_NAME and collecting dropped ext FRSs */
static ntfs_err_t build_updated_fn_al(const uint8_t *old_al, size_t old_len,
                                      ntfs_mft_no_t base_no, ntfs_mft_ref_t base_ref,
                                      uint16_t new_fn_inst,
                                      uint8_t **out_buf, size_t *out_len,
                                      ntfs_mft_no_t **out_dropped_exts, size_t *out_dropped_cnt) {
    *out_dropped_exts = NULL;
    *out_dropped_cnt = 0;
    size_t dcap = 0;

    uint8_t *new_al = (uint8_t *)malloc(old_len + 32u);
    if (new_al == NULL) {
        return NTFS_ERR_NOMEM;
    }
    size_t npos = 0;
    bool inserted = false;
    size_t pos = 0;
    while (pos + 26u <= old_len) {
        uint32_t etype = ntfs_le32(old_al + pos);
        uint16_t elen = ntfs_le16(old_al + pos + 4u);
        if (elen < 26u || (elen & 7u) != 0 || pos + elen > old_len) {
            break;
        }
        if (etype == NTFS_AT_FILE_NAME) {
            ntfs_mft_no_t eno = NTFS_MFT_NO(ntfs_le64(old_al + pos + 16u));
            if (eno != base_no) {
                bool dup = false;
                for (size_t k = 0; k < *out_dropped_cnt; k++) {
                    if ((*out_dropped_exts)[k] == eno) {
                        dup = true;
                        break;
                    }
                }
                if (!dup) {
                    if (*out_dropped_cnt == dcap) {
                        size_t nc = (dcap == 0) ? 8u : dcap * 2u;
                        ntfs_mft_no_t *tmp = (ntfs_mft_no_t *)realloc(*out_dropped_exts, nc * sizeof(*tmp));
                        if (tmp != NULL) {
                            *out_dropped_exts = tmp;
                            dcap = nc;
                        }
                    }
                    if (*out_dropped_cnt < dcap) {
                        (*out_dropped_exts)[(*out_dropped_cnt)++] = eno;
                    }
                }
            }
            pos += elen;
            continue;
        }
        if (!inserted && etype > NTFS_AT_FILE_NAME) {
            memset(new_al + npos, 0, 32u);
            ntfs_put_le32(new_al + npos + 0, NTFS_AT_FILE_NAME);
            ntfs_put_le16(new_al + npos + 4, 32u);
            new_al[npos + 6] = 0u;
            new_al[npos + 7] = 26u;
            ntfs_put_sle64(new_al + npos + 8, 0);
            ntfs_put_le64(new_al + npos + 16, base_ref);
            ntfs_put_le16(new_al + npos + 24, new_fn_inst);
            npos += 32u;
            inserted = true;
        }
        memcpy(new_al + npos, old_al + pos, elen);
        npos += elen;
        pos += elen;
    }
    if (!inserted) {
        memset(new_al + npos, 0, 32u);
        ntfs_put_le32(new_al + npos + 0, NTFS_AT_FILE_NAME);
        ntfs_put_le16(new_al + npos + 4, 32u);
        new_al[npos + 6] = 0u;
        new_al[npos + 7] = 26u;
        ntfs_put_sle64(new_al + npos + 8, 0);
        ntfs_put_le64(new_al + npos + 16, base_ref);
        ntfs_put_le16(new_al + npos + 24, new_fn_inst);
        npos += 32u;
    }
    *out_buf = new_al;
    *out_len = npos;
    return NTFS_OK;
}

static bool stage2_splice_live_al(uint8_t *orig_frs, const uint8_t *live_frs, uint32_t frs_size) {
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

static ntfs_err_t stage2_write_al_bytes(ntfs_volume_t *vol, ntfs_mft_no_t mft_no,
                                        const uint8_t *buf, size_t len) {
    ntfs_attr_handle_t al_h;
    ntfs_err_t err = ntfs_attr_open(vol, mft_no, NTFS_AT_ATTRIBUTE_LIST, NULL, 0, &al_h);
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

static ntfs_err_t update_frs_fn_and_link(chkdsk_ctx_t *ctx, ntfs_mft_no_t mft_no,
                                         const ntfs_file_name_t *new_fn) {
    ntfs_volume_t *vol = ctx->vol;
    uint32_t frs_size = vol->boot.mft_record_size;
    uint8_t *frs = (uint8_t *)malloc(frs_size);
    if (frs == NULL) {
        return NTFS_ERR_NOMEM;
    }
    ntfs_err_t err = ntfs_mft_read_record(vol, mft_no, frs);
    if (err != NTFS_OK) {
        free(frs);
        return err;
    }

    uint8_t fn_buf[600];
    size_t fn_len = 0;
    err = ntfs_file_name_serialize(new_fn, fn_buf, sizeof(fn_buf), &fn_len);
    if (err != NTFS_OK) {
        free(frs);
        return err;
    }

    /* Pre-spill unmodified base FRS BEFORE deleting old $FILE_NAME so failure never leaves stripped FRS */
    size_t need_bytes = NTFS_ALIGN8(24u + fn_len);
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
        size_t base_fn_bytes = 0u;
        ntfs_attr_iter_t it;
        if (ntfs_attr_iter_init(frs, frs_size, &it) == NTFS_OK) {
            ntfs_attr_hdr_t iah;
            size_t ioff = 0;
            while (ntfs_attr_iter_next(&it, &iah, &ioff) == NTFS_OK) {
                if (iah.type == NTFS_AT_FILE_NAME && iah.name_length == 0u) {
                    base_fn_bytes += iah.length;
                }
            }
        }
        ntfs_attr_hdr_t pre_al;
        size_t pre_al_off = 0;
        bool has_al = (ntfs_frs_find_attr(frs, frs_size, NTFS_AT_ATTRIBUTE_LIST,
                                          NULL, 0, &pre_al, &pre_al_off) == NTFS_OK);
        size_t al_headroom = (has_al && !pre_al.non_resident) ? 32u : 0u;
        bool nr_al_tight = (has_al && pre_al.non_resident && free_bytes < 24u);
        if (free_bytes + base_fn_bytes >= need_bytes + al_headroom && !nr_al_tight) {
            have_space = true;
            break;
        }
        if (sp == 32) {
            err = NTFS_ERR_NOSPC;
            break;
        }
        err = ntfs_mft_spill_to_extension(vol, mft_no, frs);
        if (err != NTFS_OK) {
            break;
        }
        if (mft_no < ctx->total_mft_records) {
            ctx->frs_info[mft_no].has_attr_list = true;
        }
    }
    if (!have_space) {
        free(frs);
        return (err != NTFS_OK) ? err : NTFS_ERR_NOSPC;
    }

    /* Snapshot post-pre-spill, pre-delete base FRS for atomic rollback if post-write AL commit fails */
    uint8_t *orig_frs = (uint8_t *)malloc(frs_size);
    if (orig_frs == NULL) {
        free(frs);
        return NTFS_ERR_NOMEM;
    }
    memcpy(orig_frs, frs, frs_size);

    /* Delete old $FILE_NAME attributes from base FRS and insert new $FILE_NAME */
    ntfs_attr_hdr_t ah;
    size_t aoff = 0;
    while (ntfs_frs_find_attr(frs, frs_size, NTFS_AT_FILE_NAME, NULL, 0, &ah, &aoff) == NTFS_OK) {
        if (ntfs_frs_delete_attr_at(frs, frs_size, aoff) != NTFS_OK) {
            break;
        }
    }

    err = ntfs_frs_insert_resident_attr(frs, frs_size, NTFS_AT_FILE_NAME, NULL, 0,
                                        NTFS_RES_ATTR_INDEXED, fn_buf, fn_len);

    bool write_al_via_attr_api = false;
    bool orig_al_nr = false;
    uint8_t *orig_al_buf = NULL;
    size_t orig_al_len = 0;
    uint8_t *post_new_al = NULL;
    size_t post_new_len = 0;
    ntfs_mft_no_t *dropped_exts = NULL;
    size_t dropped_cnt = 0;

    if (err == NTFS_OK) {
        uint16_t new_fn_inst = 0;
        if (ntfs_frs_find_attr(frs, frs_size, NTFS_AT_FILE_NAME, NULL, 0, &ah, &aoff) == NTFS_OK) {
            new_fn_inst = ah.instance;
        }

        ntfs_mft_hdr_t hdr;
        if (ntfs_mft_parse_hdr(frs, frs_size, &hdr) == NTFS_OK) {
            hdr.link_count = 1u;
            (void)ntfs_mft_write_hdr(frs, frs_size, &hdr);
        }

        ntfs_attr_hdr_t al_ah;
        size_t al_off = 0;
        if (ntfs_frs_find_attr(frs, frs_size, NTFS_AT_ATTRIBUTE_LIST, NULL, 0, &al_ah, &al_off) == NTFS_OK) {
            ntfs_mft_ref_t base_ref = NTFS_MAKE_MFT_REF(mft_no, hdr.sequence_number);
            if (!al_ah.non_resident) {
                uint8_t *new_al = NULL;
                size_t new_al_len = 0;
                err = build_updated_fn_al(frs + al_off + al_ah.value_offset, al_ah.value_length,
                                          mft_no, base_ref, new_fn_inst,
                                          &new_al, &new_al_len, &dropped_exts, &dropped_cnt);
                if (err == NTFS_OK) {
                    uint8_t *staged = (uint8_t *)malloc(frs_size);
                    if (staged == NULL) {
                        err = NTFS_ERR_NOMEM;
                        free(new_al);
                    } else {
                        memcpy(staged, frs, frs_size);
                        ntfs_err_t serr = ntfs_frs_delete_attr_at(staged, frs_size, al_off);
                        if (serr == NTFS_OK) {
                            serr = ntfs_frs_insert_resident_attr(staged, frs_size, NTFS_AT_ATTRIBUTE_LIST,
                                                                 NULL, 0, 0, new_al, new_al_len);
                        }
                        if (serr == NTFS_OK) {
                            memcpy(frs, staged, frs_size);
                            free(new_al);
                        } else if (serr == NTFS_ERR_NOSPC) {
                            /* Resident AL grew past frs_size: write frs with intact old AL, then promote via attr API */
                            post_new_al = new_al;
                            post_new_len = new_al_len;
                            write_al_via_attr_api = true;
                        } else {
                            err = serr;
                            free(new_al);
                        }
                        free(staged);
                    }
                }
            } else {
                orig_al_nr = true;
                ntfs_attr_handle_t al_h;
                err = ntfs_attr_open(vol, mft_no, NTFS_AT_ATTRIBUTE_LIST, NULL, 0, &al_h);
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
                        err = build_updated_fn_al(orig_al_buf, orig_al_len, mft_no, base_ref, new_fn_inst,
                                                  &post_new_al, &post_new_len, &dropped_exts, &dropped_cnt);
                        if (err == NTFS_OK) {
                            write_al_via_attr_api = true;
                        }
                    }
                    ntfs_attr_close(&al_h);
                }
            }
        }
    }

    bool base_written = false;
    if (err == NTFS_OK) {
        err = ntfs_mft_write_record(vol, mft_no, frs);
        if (err == NTFS_OK) {
            base_written = true;
        }
    }

    if (err == NTFS_OK && write_al_via_attr_api && post_new_al != NULL) {
        err = stage2_write_al_bytes(vol, mft_no, post_new_al, post_new_len);
    }

    /* Roll back base FRS + $ATTRIBUTE_LIST if post-write AL update failed */
    if (err != NTFS_OK && base_written) {
        if (orig_al_nr && orig_al_buf != NULL) {
            bool al_restored = (stage2_write_al_bytes(vol, mft_no, orig_al_buf, orig_al_len) == NTFS_OK);
            bool restored_orig = false;
            if (al_restored) {
                uint8_t *live_frs = (uint8_t *)malloc(frs_size);
                if (live_frs != NULL) {
                    if (ntfs_mft_read_record(vol, mft_no, live_frs) == NTFS_OK &&
                        stage2_splice_live_al(orig_frs, live_frs, frs_size) &&
                        ntfs_mft_write_record(vol, mft_no, orig_frs) == NTFS_OK) {
                        restored_orig = true;
                    }
                    free(live_frs);
                }
            }
            if (!restored_orig && post_new_al != NULL) {
                ntfs_err_t re_err = stage2_write_al_bytes(vol, mft_no, post_new_al, post_new_len);
                if (re_err != NTFS_OK && al_restored) {
                    (void)stage2_write_al_bytes(vol, mft_no, orig_al_buf, orig_al_len);
                }
            }
        } else if (!orig_al_nr) {
            ntfs_runlist_t rb_al_rl;
            ntfs_runlist_init(&rb_al_rl);
            ntfs_attr_handle_t rb_h;
            if (ntfs_attr_open(vol, mft_no, NTFS_AT_ATTRIBUTE_LIST, NULL, 0, &rb_h) == NTFS_OK) {
                if (rb_h.non_resident) {
                    (void)ntfs_runlist_merge(&rb_al_rl, &rb_h.runlist);
                }
                ntfs_attr_close(&rb_h);
            }
            if (ntfs_mft_write_record(vol, mft_no, orig_frs) == NTFS_OK &&
                rb_al_rl.count > 0 && vol->alloc != NULL) {
                (void)ntfs_free_clusters(vol->alloc, &rb_al_rl);
            }
            ntfs_runlist_free(&rb_al_rl);
        }
    }
    free(orig_al_buf);
    free(post_new_al);
    free(orig_frs);

    /* Clean dropped $FILE_NAME attributes directly from the exact extension FRSs listed in old_al */
    if (err == NTFS_OK && dropped_cnt > 0) {
        uint8_t *efrs = (uint8_t *)malloc(frs_size);
        if (efrs != NULL) {
            for (size_t k = 0; k < dropped_cnt; k++) {
                ntfs_mft_no_t e = dropped_exts[k];
                if (ntfs_mft_read_record(vol, e, efrs) != NTFS_OK ||
                    !ext_frs_belongs_to_base(efrs, frs_size, mft_no)) {
                    continue;
                }
                bool emod = false;
                while (ntfs_frs_find_attr(efrs, frs_size, NTFS_AT_FILE_NAME, NULL, 0, &ah, &aoff) == NTFS_OK) {
                    if (ntfs_frs_delete_attr_at(efrs, frs_size, aoff) != NTFS_OK) {
                        break;
                    }
                    emod = true;
                }
                if (emod) {
                    ntfs_mft_hdr_t ehdr;
                    if (ntfs_mft_parse_hdr(efrs, frs_size, &ehdr) == NTFS_OK &&
                        ehdr.attrs_offset + 4u <= frs_size &&
                        ntfs_le32(efrs + ehdr.attrs_offset) == NTFS_AT_END) {
                        (void)ntfs_mft_free_record(vol, e);
                        if (e < ctx->total_mft_records) {
                            ctx->frs_info[e].in_use = false;
                        }
                        chkdsk_bitmap_clear(&ctx->mft_bitmap, e);
                    } else {
                        (void)ntfs_mft_write_record(vol, e, efrs);
                    }
                }
            }
            free(efrs);
        }
    }

    free(dropped_exts);
    free(frs);
    return err;
}

static void recover_orphans(chkdsk_ctx_t *ctx, bool only_forced) {
    ntfs_mft_no_t found_dir_no = 0;
    uint16_t found_dir_seq = 0;
    char found_dir_name[32] = {0};
    uint32_t chk_counter = 0;

    /* Phase 2a: Reconnect orphans whose original parent directory is valid & rooted */
    if (!only_forced) {
        for (ntfs_mft_no_t i = NTFS_FIRST_USER_MFT; i < ctx->total_mft_records; i++) {
            chkdsk_frs_info_t *info = &ctx->frs_info[i];
            if (!info->in_use || !info->is_base || info->indexed || info->force_found_xxx) {
                continue;
            }
            ntfs_file_name_t fn;
            if (!get_primary_fn(ctx, i, &fn, NULL)) {
                continue;
            }
            ntfs_mft_no_t pno = NTFS_MFT_NO(fn.parent_dir);
            if (pno >= ctx->total_mft_records || !ctx->frs_info[pno].in_use ||
                !ctx->frs_info[pno].is_base || !ctx->frs_info[pno].is_dir || pno == i) {
                continue;
            }

            bool cs = (fn.name_type == NTFS_FN_POSIX);
            ntfs_mft_ref_t dummy = 0;
            if (ntfs_dir_lookup(ctx->vol, pno, fn.name_utf16le, fn.name_len, cs, &dummy, NULL) == NTFS_ERR_NOENT) {
                bool fixed = false;
                if (ctx->opts.fix) {
                    ntfs_mft_ref_t ref = NTFS_MAKE_MFT_REF(i, info->seq_no);
                    if (ntfs_dir_insert(ctx->vol, pno, ref, &fn, cs) == NTFS_OK) {
                        fixed = true;
                        info->indexed = true;
                        ctx->stat_orphans_reconnected++;
                    }
                }
                chkdsk_add_finding(ctx, 2, CHKDSK_SEV_ERROR, fixed, i,
                                   "Recovering orphaned FRS %llu into original directory FRS %llu.",
                                   (unsigned long long)i, (unsigned long long)pno);
            }
        }
    }

    /* Phase 2b: Move remaining orphans (directories first, then files) to \found.XXX */
    for (int pass = 0; pass < 2; pass++) {
        bool want_dir = (pass == 0);
        for (ntfs_mft_no_t i = NTFS_FIRST_USER_MFT; i < ctx->total_mft_records; i++) {
            chkdsk_frs_info_t *info = &ctx->frs_info[i];
            if (!info->in_use || !info->is_base || info->indexed || info->is_dir != want_dir) {
                continue;
            }
            if (only_forced && !info->force_found_xxx) {
                continue;
            }
            if (!ctx->opts.fix) {
                chkdsk_add_finding(ctx, 2, CHKDSK_SEV_ERROR, false, i,
                                   "Orphan %s FRS %llu has no valid parent directory (would recover to \\found.000).",
                                   want_dir ? "directory" : "file", (unsigned long long)i);
                continue;
            }

            if (ensure_found_dir(ctx, &found_dir_no, &found_dir_seq,
                                 found_dir_name, sizeof(found_dir_name)) != NTFS_OK) {
                chkdsk_add_finding(ctx, 2, CHKDSK_SEV_FATAL, false, i,
                                   "Failed to create \\found.XXX directory for orphan FRS %llu.",
                                   (unsigned long long)i);
                return;
            }

            ntfs_file_name_t fn;
            memset(&fn, 0, sizeof(fn));
            bool has_orig_name = get_primary_fn(ctx, i, &fn, NULL);
            ntfs_mft_ref_t found_ref = NTFS_MAKE_MFT_REF(found_dir_no, found_dir_seq);
            fn.parent_dir = found_ref;
            fn.allocated_size = info->has_compressed_size ? info->compressed_size : info->alloc_size;
            fn.data_size = info->data_size;
            fn.file_attributes = info->file_attrs |
                                 (want_dir ? NTFS_FA_DUP_FILE_NAME_INDEX : 0u) |
                                 (info->has_view_index ? NTFS_FA_DUP_VIEW_INDEX : 0u);
            if (!has_orig_name) {
                fn.ea_or_reparse_tag = info->has_reparse ? info->reparse_tag
                                                         : (uint32_t)info->packed_ea_size;
            }
            fn.creation_time = info->cr_time;
            fn.mtime = info->mtime;
            fn.ctime = info->ctime;
            fn.atime = info->atime;

            bool need_gen_name = !has_orig_name || fn.name_len == 0;
            if (!need_gen_name) {
                ntfs_mft_ref_t dummy = 0;
                if (ntfs_dir_lookup(ctx->vol, found_dir_no, fn.name_utf16le, fn.name_len,
                                    false, &dummy, NULL) == NTFS_OK) {
                    need_gen_name = true;
                }
            }

            if (need_gen_name) {
                char gen[32];
                for (unsigned attempt = 0; attempt < 1000u; attempt++) {
                    if (attempt == 0) {
                        snprintf(gen, sizeof(gen), want_dir ? "dir_%08X.chk" : "file%08X.chk",
                                 chk_counter);
                    } else {
                        snprintf(gen, sizeof(gen), want_dir ? "%08X_dir.chk" : "%08Xfile.chk",
                                 chk_counter);
                    }
                    chk_counter++;
                    size_t chars = 0;
                    if (ntfs_utf8_to_utf16le(gen, strlen(gen), fn.name_utf16le, 255u, &chars) == NTFS_OK) {
                        fn.name_len = (uint8_t)chars;
                        fn.name_type = NTFS_FN_WIN32_AND_DOS;
                        ntfs_mft_ref_t dummy = 0;
                        if (ntfs_dir_lookup(ctx->vol, found_dir_no, fn.name_utf16le, fn.name_len,
                                            false, &dummy, NULL) == NTFS_ERR_NOENT) {
                            break;
                        }
                    }
                }
            }

            ntfs_mft_ref_t child_ref = NTFS_MAKE_MFT_REF(i, info->seq_no);
            bool fixed = (update_frs_fn_and_link(ctx, i, &fn) == NTFS_OK &&
                          ntfs_dir_insert(ctx->vol, found_dir_no, child_ref, &fn, false) == NTFS_OK);
            if (fixed) {
                info->indexed = true;
                ctx->stat_orphans_found_xxx++;
            }
            chkdsk_add_finding(ctx, 2, CHKDSK_SEV_ERROR, fixed, i,
                               "Recovered orphaned %s FRS %llu into \\%s.",
                               want_dir ? "directory" : "file",
                               (unsigned long long)i, found_dir_name);
        }
    }
}

ntfs_err_t chkdsk_stage2(chkdsk_ctx_t *ctx) {
    chkdsk_report_stage(ctx, 2, "Examining file name linkage");

    if (ctx->opts.quick_index) {
        chkdsk_add_finding(ctx, 2, CHKDSK_SEV_INFO, false, 0,
                           "WARNING: /I specified; performing less vigorous index verification.");
    }

    uint32_t passes = (ctx->opts.has_index_passes && ctx->opts.index_passes > 0u)
                    ? ctx->opts.index_passes : 1u;

    /* 1. Verify all directory $I30 B+ trees & rebuild any corrupt/unsorted ones */
    for (ntfs_mft_no_t i = 0; i < ctx->total_mft_records; i++) {
        if (ctx->frs_info[i].in_use && ctx->frs_info[i].is_base && ctx->frs_info[i].is_dir) {
            verify_directory_btree(ctx, i);
        }
    }

    /* 2. Index -> FRS check across all directories */
    for (ntfs_mft_no_t i = 0; i < ctx->total_mft_records; i++) {
        if (ctx->frs_info[i].in_use && ctx->frs_info[i].is_base && ctx->frs_info[i].is_dir) {
            check_directory_entries(ctx, i);
        }
    }

    /* 3. FRS -> Index link_count check (partitioned into `passes` slices; skipped if /I) */
    if (!ctx->opts.quick_index) {
        uint64_t slice = (ctx->total_mft_records + passes - 1ULL) / passes;
        for (uint32_t p = 0; p < passes; p++) {
            uint64_t lo = (uint64_t)p * slice;
            uint64_t hi = lo + slice;
            if (hi > ctx->total_mft_records) {
                hi = ctx->total_mft_records;
            }
            for (ntfs_mft_no_t i = lo; i < hi; i++) {
                chkdsk_frs_info_t *info = &ctx->frs_info[i];
                if (!info->in_use || !info->is_base || i == NTFS_MFT_ROOT) {
                    continue;
                }
                ntfs_file_name_t fn;
                uint16_t actual_links = 0;
                if (get_primary_fn(ctx, i, &fn, &actual_links)) {
                    if (actual_links != info->link_count && i >= NTFS_FIRST_USER_MFT) {
                        bool fixed = false;
                        if (ctx->opts.fix) {
                            uint32_t frs_size = ctx->boot.mft_record_size;
                            uint8_t *frs = (uint8_t *)malloc(frs_size);
                            if (frs != NULL && ntfs_mft_read_record(ctx->vol, i, frs) == NTFS_OK) {
                                ntfs_mft_hdr_t hdr;
                                if (ntfs_mft_parse_hdr(frs, frs_size, &hdr) == NTFS_OK) {
                                    hdr.link_count = actual_links;
                                    (void)ntfs_mft_write_hdr(frs, frs_size, &hdr);
                                    if (ntfs_mft_write_record(ctx->vol, i, frs) == NTFS_OK) {
                                        info->link_count = actual_links;
                                        fixed = true;
                                    }
                                }
                            }
                            free(frs);
                        }
                        chkdsk_add_finding(ctx, 2, CHKDSK_SEV_MINOR, fixed, i,
                                           "FRS %llu link_count (%u) differs from non-DOS $FILE_NAME count (%u).",
                                           (unsigned long long)i, (unsigned)info->link_count,
                                           (unsigned)actual_links);
                    }
                }
            }
        }
    }

    /* 4. Directory cycle detection & breaking (unless /C) */
    detect_and_break_cycles(ctx);

    /* 5. Two-phase orphan recovery (under /I, still recover cycle-broken force_found_xxx dirs) */
    recover_orphans(ctx, ctx->opts.quick_index);

    chkdsk_report_progress(ctx, "  %llu index entries processed.",
                           (unsigned long long)ctx->stat_indexes_count);
    return NTFS_OK;
}
