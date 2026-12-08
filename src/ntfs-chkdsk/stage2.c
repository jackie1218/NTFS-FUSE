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

/* Validate an index node (root or INDX block) and recursively traverse subnodes */
static void verify_index_node(chkdsk_ctx_t *ctx, ntfs_mft_no_t dir_no,
                              ntfs_attr_handle_t *alloc_attr, bool has_alloc,
                              const uint8_t *entries_base, size_t entries_len,
                              uint32_t depth, int *expected_leaf_depth,
                              vcn_set_t *visited, rebuild_list_t *salvage,
                              bool *out_corrupt) {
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

        if ((ie.flags & NTFS_IE_NODE) != 0) {
            if (!has_alloc) {
                *out_corrupt = true;
            } else if (!vcn_set_add(visited, ie.subnode_vcn)) {
                /* B+ tree internal cycle! */
                *out_corrupt = true;
            } else {
                uint32_t blk_sz = ctx->boot.index_block_size;
                uint64_t blk_off = ntfs_index_vcn_to_offset(ctx->vol, ie.subnode_vcn);
                uint8_t *blk = (uint8_t *)malloc(blk_sz);
                if (blk != NULL) {
                    size_t got = 0;
                    if (blk_off + blk_sz > alloc_attr->data_size ||
                        ntfs_attr_pread(alloc_attr, blk, blk_sz, blk_off, &got) != NTFS_OK ||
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
                            verify_index_node(ctx, dir_no, alloc_attr, has_alloc,
                                              blk + 0x18u + bh.header.entries_offset,
                                              bh.header.index_length - bh.header.entries_offset,
                                              depth + 1u, expected_leaf_depth,
                                              visited, salvage, out_corrupt);
                        }
                    }
                    free(blk);
                }
            }
        } else {
            if (*expected_leaf_depth < 0) {
                *expected_leaf_depth = (int)depth;
            } else if (*expected_leaf_depth != (int)depth) {
                *out_corrupt = true;
            }
        }

        if ((ie.flags & NTFS_IE_END) != 0) {
            saw_end = true;
            break;
        }

        ntfs_file_name_t fn;
        if (ie.key == NULL || ntfs_file_name_parse(ie.key, ie.key_length, &fn) != NTFS_OK) {
            *out_corrupt = true;
        } else {
            if (has_prev) {
                int cmp = ntfs_collate_filename(&ctx->vol->upcase,
                                                prev_fn.name_utf16le, prev_fn.name_len,
                                                fn.name_utf16le, fn.name_len);
                if (cmp >= 0) {
                    /* Out-of-order or duplicate key in $I30 */
                    *out_corrupt = true;
                }
            }
            prev_fn = fn;
            has_prev = true;
            rebuild_list_add(salvage, ie.indexed_file, &fn);
        }

        pos += ie.length;
    }

    if (!saw_end) {
        *out_corrupt = true;
    }
}

static void verify_directory_btree(chkdsk_ctx_t *ctx, ntfs_mft_no_t dir_no) {
    uint32_t frs_size = ctx->boot.mft_record_size;
    uint8_t *frs = (uint8_t *)malloc(frs_size);
    if (frs == NULL) {
        return;
    }

    if (ntfs_mft_read_record(ctx->vol, dir_no, frs) != NTFS_OK) {
        free(frs);
        return;
    }

    ntfs_attr_hdr_t ir_hdr;
    size_t ir_off = 0;
    bool corrupt = false;
    rebuild_list_t salvage;
    memset(&salvage, 0, sizeof(salvage));

    if (ntfs_frs_find_attr(frs, frs_size, NTFS_AT_INDEX_ROOT, k_i30_utf16le, 4u,
                           &ir_hdr, &ir_off) != NTFS_OK ||
        ir_hdr.non_resident) {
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
            }

            vcn_set_t visited;
            memset(&visited, 0, sizeof(visited));
            int expected_depth = -1;

            verify_index_node(ctx, dir_no, has_alloc ? &alloc_attr : NULL, has_alloc,
                              ir_val + 16u + ir.header.entries_offset,
                              ir.header.index_length - ir.header.entries_offset,
                              0u, &expected_depth, &visited, &salvage, &corrupt);

            free(visited.vcns);
            if (has_alloc) {
                ntfs_attr_close(&alloc_attr);
            }
        }
    }

    if (corrupt) {
        bool fixed = false;
        if (ctx->opts.fix) {
            if (ntfs_dir_rebuild(ctx->vol, dir_no, salvage.items, salvage.count) == NTFS_OK) {
                fixed = true;
            }
        }
        chkdsk_add_finding(ctx, 2, CHKDSK_SEV_ERROR, fixed, dir_no,
                           "Corrupt or mis-ordered $I30 index in directory FRS %llu (%s with %zu surviving entries).",
                           (unsigned long long)dir_no,
                           fixed ? "rebuilt" : "needs rebuild", salvage.count);
    }

    rebuild_list_free(&salvage);
    free(frs);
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

static bool frs_has_matching_fn(const uint8_t *frs, size_t frs_size,
                                ntfs_mft_no_t expected_parent,
                                const ntfs_file_name_t *target_fn) {
    ntfs_attr_iter_t it;
    if (ntfs_attr_iter_init(frs, frs_size, &it) != NTFS_OK) {
        return false;
    }
    ntfs_attr_hdr_t ah;
    size_t aoff = 0;
    while (ntfs_attr_iter_next(&it, &ah, &aoff) == NTFS_OK) {
        if (ah.type == NTFS_AT_FILE_NAME && !ah.non_resident) {
            ntfs_file_name_t fn;
            if (ntfs_file_name_parse(frs + aoff + ah.value_offset, ah.value_length, &fn) == NTFS_OK) {
                if (NTFS_MFT_NO(fn.parent_dir) == expected_parent &&
                    fn.name_len == target_fn->name_len &&
                    memcmp(fn.name_utf16le, target_fn->name_utf16le, (size_t)fn.name_len * 2u) == 0) {
                    return true;
                }
            }
        }
    }
    return false;
}

static void check_directory_entries(chkdsk_ctx_t *ctx, ntfs_mft_no_t dir_no) {
    dir_check_list_t list;
    memset(&list, 0, sizeof(list));
    if (ntfs_dir_enum(ctx->vol, dir_no, 0, collect_dir_entries_cb, &list) != NTFS_OK) {
        free(list.items);
        return;
    }

    uint32_t frs_size = ctx->boot.mft_record_size;
    uint8_t *frs = (uint8_t *)malloc(frs_size);
    if (frs == NULL) {
        free(list.items);
        return;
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
        } else if (ntfs_mft_read_record(ctx->vol, child_no, frs) != NTFS_OK ||
                   !frs_has_matching_fn(frs, frs_size, dir_no, fn)) {
            stale = true;
        }

        if (stale) {
            bool fixed = false;
            if (ctx->opts.fix) {
                if (ntfs_dir_delete(ctx->vol, dir_no, fn->name_utf16le, fn->name_len, true) == NTFS_OK ||
                    ntfs_dir_delete(ctx->vol, dir_no, fn->name_utf16le, fn->name_len, false) == NTFS_OK) {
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
            bool alloc_mismatch = ci->non_resident_data && (fn->allocated_size != ci->alloc_size);
            if (fn->data_size != ci->data_size || alloc_mismatch) {
                bool fixed = false;
                if (ctx->opts.fix) {
                    ntfs_file_name_t updated = *fn;
                    updated.data_size = ci->data_size;
                    updated.allocated_size = ci->alloc_size;
                    updated.file_attributes = ci->file_attrs;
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

    free(frs);
    free(list.items);
}

/* ==========================================================================
 * Helper: Read primary $FILE_NAME of an FRS
 * ========================================================================== */
static bool get_primary_fn(ntfs_volume_t *vol, ntfs_mft_no_t mft_no,
                           ntfs_file_name_t *out_fn, uint16_t *out_non_dos_links) {
    uint32_t frs_size = vol->boot.mft_record_size;
    uint8_t *frs = (uint8_t *)malloc(frs_size);
    if (frs == NULL) {
        return false;
    }
    if (ntfs_mft_read_record(vol, mft_no, frs) != NTFS_OK) {
        free(frs);
        return false;
    }

    bool found = false;
    uint16_t links = 0;
    ntfs_attr_iter_t it;
    if (ntfs_attr_iter_init(frs, frs_size, &it) == NTFS_OK) {
        ntfs_attr_hdr_t ah;
        size_t aoff = 0;
        while (ntfs_attr_iter_next(&it, &ah, &aoff) == NTFS_OK) {
            if (ah.type == NTFS_AT_FILE_NAME && !ah.non_resident) {
                ntfs_file_name_t fn;
                if (ntfs_file_name_parse(frs + aoff + ah.value_offset, ah.value_length, &fn) == NTFS_OK) {
                    if (fn.name_type != NTFS_FN_DOS) {
                        links++;
                    }
                    if (!found || fn.name_type == NTFS_FN_WIN32 || fn.name_type == NTFS_FN_WIN32_AND_DOS) {
                        *out_fn = fn;
                        found = true;
                    }
                }
            }
        }
    }

    if (out_non_dos_links != NULL) {
        *out_non_dos_links = links;
    }
    free(frs);
    return found;
}

/* Delete ALL $FILE_NAME aliases of `child_no` pointing to `parent_no` from `parent_no`'s $I30 */
static void delete_all_fn_from_parent(ntfs_volume_t *vol, ntfs_mft_no_t parent_no,
                                      ntfs_mft_no_t child_no) {
    uint32_t frs_size = vol->boot.mft_record_size;
    uint8_t *frs = (uint8_t *)malloc(frs_size);
    if (frs == NULL) {
        return;
    }
    if (ntfs_mft_read_record(vol, child_no, frs) == NTFS_OK) {
        ntfs_attr_iter_t it;
        if (ntfs_attr_iter_init(frs, frs_size, &it) == NTFS_OK) {
            ntfs_attr_hdr_t ah;
            size_t aoff = 0;
            while (ntfs_attr_iter_next(&it, &ah, &aoff) == NTFS_OK) {
                if (ah.type == NTFS_AT_FILE_NAME && !ah.non_resident) {
                    ntfs_file_name_t fn;
                    if (ntfs_file_name_parse(frs + aoff + ah.value_offset, ah.value_length, &fn) == NTFS_OK &&
                        NTFS_MFT_NO(fn.parent_dir) == parent_no) {
                        (void)ntfs_dir_delete(vol, parent_no, fn.name_utf16le, fn.name_len, true);
                        (void)ntfs_dir_delete(vol, parent_no, fn.name_utf16le, fn.name_len, false);
                    }
                }
            }
        }
    }
    free(frs);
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

    /* Populate parent pointers for all in-use base directories */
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
        if (get_primary_fn(ctx->vol, i, &fn, NULL)) {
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
        while (cur < n && ctx->frs_info[cur].in_use && ctx->frs_info[cur].is_dir && color[cur] == 0u) {
            color[cur] = 1u;
            path[plen++] = cur;
            ntfs_mft_no_t p = parent[cur];
            if (p == cur) {
                /* Self-loop on non-root directory */
                bool fixed = false;
                if (ctx->opts.fix) {
                    delete_all_fn_from_parent(ctx->vol, p, cur);
                    fixed = true;
                }
                ctx->frs_info[cur].indexed = false; /* Recover subtree into \found.XXX */
                ctx->frs_info[cur].force_found_xxx = true;
                ctx->stat_cycles_broken++;
                chkdsk_add_finding(ctx, 2, CHKDSK_SEV_ERROR, fixed, cur,
                                   "Directory self-cycle detected on FRS %llu; broken for orphan recovery.",
                                   (unsigned long long)cur);
                break;
            }
            cur = p;
        }

        if (cur < n && color[cur] == 1u) {
            /* Cycle detected at `cur`! Break edge from parent[cur] -> cur */
            ntfs_mft_no_t p = parent[cur];
            bool fixed = false;
            if (ctx->opts.fix) {
                delete_all_fn_from_parent(ctx->vol, p, cur);
                fixed = true;
            }
            ctx->frs_info[cur].indexed = false; /* Recover cycle root + subtree into \found.XXX */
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

    /* Ensure allocator is initialized if we need to create \found.XXX */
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
                snprintf(found_name_out, found_name_cap, "%s", name);
                return NTFS_OK;
            }
            return err;
        }
    }
    return NTFS_ERR_NOSPC;
}

static ntfs_err_t update_frs_fn_and_link(ntfs_volume_t *vol, ntfs_mft_no_t mft_no,
                                         const ntfs_file_name_t *new_fn) {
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

    /* Remove old $FILE_NAME attributes */
    ntfs_attr_hdr_t ah;
    size_t aoff = 0;
    while (ntfs_frs_find_attr(frs, frs_size, NTFS_AT_FILE_NAME, NULL, 0, &ah, &aoff) == NTFS_OK) {
        if (ntfs_frs_delete_attr_at(frs, frs_size, aoff) != NTFS_OK) {
            break;
        }
    }

    uint8_t fn_buf[600];
    size_t fn_len = 0;
    err = ntfs_file_name_serialize(new_fn, fn_buf, sizeof(fn_buf), &fn_len);
    if (err == NTFS_OK) {
        err = ntfs_frs_insert_resident_attr(frs, frs_size, NTFS_AT_FILE_NAME, NULL, 0,
                                            NTFS_RES_ATTR_INDEXED, fn_buf, fn_len);
    }
    if (err == NTFS_OK) {
        ntfs_mft_hdr_t hdr;
        if (ntfs_mft_parse_hdr(frs, frs_size, &hdr) == NTFS_OK) {
            hdr.link_count = 1u;
            (void)ntfs_mft_write_hdr(frs, frs_size, &hdr);
        }
        err = ntfs_mft_write_record(vol, mft_no, frs);
    }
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
        if (!get_primary_fn(ctx->vol, i, &fn, NULL)) {
            continue;
        }
        ntfs_mft_no_t pno = NTFS_MFT_NO(fn.parent_dir);
        if (pno >= ctx->total_mft_records || !ctx->frs_info[pno].in_use ||
            !ctx->frs_info[pno].is_base || !ctx->frs_info[pno].is_dir || pno == i) {
            continue;
        }

        ntfs_mft_ref_t dummy = 0;
        if (ntfs_dir_lookup(ctx->vol, pno, fn.name_utf16le, fn.name_len, false, &dummy, NULL) == NTFS_ERR_NOENT) {
            bool fixed = false;
            if (ctx->opts.fix) {
                ntfs_mft_ref_t ref = NTFS_MAKE_MFT_REF(i, info->seq_no);
                if (ntfs_dir_insert(ctx->vol, pno, ref, &fn, false) == NTFS_OK) {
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
            bool has_orig_name = get_primary_fn(ctx->vol, i, &fn, NULL);
            ntfs_mft_ref_t found_ref = NTFS_MAKE_MFT_REF(found_dir_no, found_dir_seq);
            fn.parent_dir = found_ref;
            fn.allocated_size = info->alloc_size;
            fn.data_size = info->data_size;
            fn.file_attributes = info->file_attrs | (want_dir ? NTFS_FA_DUP_FILE_NAME_INDEX : 0u);
            fn.creation_time = info->cr_time;
            fn.mtime = info->mtime;
            fn.ctime = info->ctime;
            fn.atime = info->atime;

            /* Preserve original name if valid and no collision in \found.XXX */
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
            bool fixed = (update_frs_fn_and_link(ctx->vol, i, &fn) == NTFS_OK &&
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
                if (get_primary_fn(ctx->vol, i, &fn, &actual_links)) {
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
