#include "chkdsk.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const uint8_t k_max_utf16le[8] = {'$', 0, 'M', 0, 'a', 0, 'x', 0};
static const uint8_t k_j_utf16le[4]   = {'$', 0, 'J', 0};
static const uint8_t k_r_utf16le[4]   = {'$', 0, 'R', 0};
static const uint8_t k_o_utf16le[4]   = {'$', 0, 'O', 0};

static void grow_mft_tracking_if_needed(chkdsk_ctx_t *ctx, ntfs_mft_no_t min_records) {
    ntfs_mft_no_t target = ctx->vol->mft_record_count;
    if (min_records > target) {
        target = min_records;
    }
    if (target <= ctx->total_mft_records) {
        return;
    }
    chkdsk_frs_info_t *ninfo = (chkdsk_frs_info_t *)realloc(
        ctx->frs_info, (size_t)target * sizeof(*ninfo));
    if (ninfo != NULL) {
        memset(ninfo + ctx->total_mft_records, 0,
               (size_t)(target - ctx->total_mft_records) * sizeof(*ninfo));
        ctx->frs_info = ninfo;
        ctx->total_mft_records = target;
    }
    if (target > ctx->mft_bitmap.nbits) {
        chkdsk_bitmap_t nbm;
        if (chkdsk_bitmap_init(&nbm, target) == NTFS_OK) {
            if (ctx->mft_bitmap.bits != NULL && ctx->mft_bitmap.nbytes > 0) {
                size_t copy_n = (ctx->mft_bitmap.nbytes < nbm.nbytes)
                                    ? ctx->mft_bitmap.nbytes
                                    : nbm.nbytes;
                memcpy(nbm.bits, ctx->mft_bitmap.bits, copy_n);
            }
            chkdsk_bitmap_free(&ctx->mft_bitmap);
            ctx->mft_bitmap = nbm;
        }
    }
}

static void clear_base_exts_in_tracking(chkdsk_ctx_t *ctx, ntfs_mft_no_t base_no,
                                        uint8_t *extra_mft_bm, size_t extra_mft_bm_bytes) {
    for (ntfs_mft_no_t e = 0; e < ctx->total_mft_records; e++) {
        if (ctx->frs_info[e].in_use && !ctx->frs_info[e].is_base &&
            ctx->frs_info[e].base_frs == base_no) {
            ctx->frs_info[e].in_use = false;
            ctx->frs_info[e].base_frs = 0;
            if (e < ctx->mft_bitmap.nbits) {
                chkdsk_bitmap_clear(&ctx->mft_bitmap, e);
            }
            if (extra_mft_bm != NULL && (e >> 3) < extra_mft_bm_bytes) {
                extra_mft_bm[e >> 3] &= (uint8_t)~(1u << (e & 7u));
            }
        }
    }
}

static void sync_live_exts_to_mft_bitmap(chkdsk_ctx_t *ctx, ntfs_mft_no_t base_no,
                                         uint8_t *extra_mft_bm, size_t extra_mft_bm_bytes) {
    grow_mft_tracking_if_needed(ctx, ctx->vol->mft_record_count);
    ntfs_attr_handle_t al_h;
    ntfs_err_t oerr = ntfs_attr_open(ctx->vol, base_no, NTFS_AT_ATTRIBUTE_LIST, NULL, 0, &al_h);
    if (oerr == NTFS_ERR_NOENT) {
        clear_base_exts_in_tracking(ctx, base_no, extra_mft_bm, extra_mft_bm_bytes);
        if (base_no < ctx->total_mft_records) {
            ctx->frs_info[base_no].has_attr_list = false;
        }
        return;
    }
    if (oerr != NTFS_OK) {
        return;
    }
    if (base_no < ctx->total_mft_records) {
        ctx->frs_info[base_no].has_attr_list = true;
    }
    size_t al_len = (size_t)al_h.data_size;
    uint8_t *al_buf = (al_len > 0 && al_len <= 16u * 1024u * 1024u)
                          ? (uint8_t *)malloc(al_len)
                          : NULL;
    size_t got = 0;
    if (al_buf != NULL &&
        ntfs_attr_pread(&al_h, al_buf, al_len, 0, &got) == NTFS_OK && got == al_len) {
        clear_base_exts_in_tracking(ctx, base_no, extra_mft_bm, extra_mft_bm_bytes);
        size_t pos = 0;
        while (pos + 26u <= al_len) {
            uint16_t elen = ntfs_le16(al_buf + pos + 4u);
            if (elen < 26u || (elen & 7u) != 0 || pos + elen > al_len) {
                break;
            }
            ntfs_mft_no_t eno = NTFS_MFT_NO(ntfs_le64(al_buf + pos + 16u));
            if (eno != base_no && eno < ctx->vol->mft_record_count) {
                if (eno < ctx->mft_bitmap.nbits) {
                    chkdsk_bitmap_set(&ctx->mft_bitmap, eno);
                }
                if (eno < ctx->total_mft_records) {
                    ctx->frs_info[eno].in_use = true;
                    ctx->frs_info[eno].is_base = false;
                    ctx->frs_info[eno].base_frs = base_no;
                }
                if (extra_mft_bm != NULL && (eno >> 3) < extra_mft_bm_bytes) {
                    extra_mft_bm[eno >> 3] |= (uint8_t)(1u << (eno & 7u));
                }
            }
            pos += elen;
        }
    }
    free(al_buf);
    ntfs_attr_close(&al_h);
}

static bool lcn_is_crosslinked(const chkdsk_ctx_t *ctx, ntfs_lcn_t lcn) {
    if (lcn == NTFS_LCN_HOLE) {
        return false;
    }
    for (size_t i = 0; i < ctx->crosslink_count; i++) {
        const chkdsk_crosslink_t *cl = &ctx->crosslinks[i];
        if (!cl->resolved && lcn >= cl->lcn && lcn < cl->lcn + (ntfs_lcn_t)cl->len) {
            return true;
        }
    }
    return false;
}

static bool runlist_has_crosslink(const chkdsk_ctx_t *ctx, const ntfs_runlist_t *rl) {
    for (size_t i = 0; i < rl->count; i++) {
        if (rl->runs[i].lcn == NTFS_LCN_HOLE) {
            continue;
        }
        for (uint64_t k = 0; k < rl->runs[i].len; k++) {
            if (lcn_is_crosslinked(ctx, rl->runs[i].lcn + (ntfs_lcn_t)k)) {
                return true;
            }
        }
    }
    return false;
}

static void remove_single_lcn_from_crosslink(chkdsk_ctx_t *ctx, size_t idx, ntfs_lcn_t old_lcn) {
    chkdsk_crosslink_t *cl = &ctx->crosslinks[idx];
    if (cl->len <= 1ULL) {
        cl->resolved = true;
    } else if (old_lcn == cl->lcn) {
        cl->lcn++;
        cl->vcn++;
        cl->len--;
    } else if (old_lcn == cl->lcn + (ntfs_lcn_t)cl->len - 1) {
        cl->len--;
    } else {
        /* Split interior cluster out into [lcn..old_lcn) and [old_lcn+1..end) */
        if (ctx->crosslink_count == ctx->crosslink_cap) {
            size_t ncap = (ctx->crosslink_cap == 0) ? 16u : ctx->crosslink_cap * 2u;
            chkdsk_crosslink_t *nb = (chkdsk_crosslink_t *)realloc(
                ctx->crosslinks, ncap * sizeof(*nb));
            if (nb == NULL) {
                return;
            }
            ctx->crosslinks = nb;
            ctx->crosslink_cap = ncap;
            cl = &ctx->crosslinks[idx];
        }
        uint64_t left_len = (uint64_t)(old_lcn - cl->lcn);
        uint64_t right_len = cl->len - left_len - 1ULL;
        chkdsk_crosslink_t right = *cl;
        right.lcn = old_lcn + 1;
        right.vcn = cl->vcn + (ntfs_vcn_t)(left_len + 1ULL);
        right.len = right_len;
        right.resolved = false;
        cl->len = left_len;
        ctx->crosslinks[ctx->crosslink_count++] = right;
    }
    ctx->stat_crosslinks_resolved++;
}

static void resolve_vacated_bitmap_crosslinks(chkdsk_ctx_t *ctx, ntfs_mft_no_t base_frs,
                                              uint32_t attr_type,
                                              const ntfs_lcn_t *vacated_lcns, size_t vacated_cnt,
                                              uint8_t *merged_bm, size_t merged_bm_bytes) {
    for (size_t vi = 0; vi < vacated_cnt; vi++) {
        ntfs_lcn_t old_lcn = vacated_lcns[vi];
        bool handled = false;
        /* (a) Prefer resolving an entry owned by this bitmap attribute */
        for (size_t i = 0; i < ctx->crosslink_count; i++) {
            const chkdsk_crosslink_t *cl = &ctx->crosslinks[i];
            if (!cl->resolved && cl->base_frs == base_frs &&
                cl->attr_type == attr_type && cl->attr_name_len == 0u &&
                old_lcn >= cl->lcn && old_lcn < cl->lcn + (ntfs_lcn_t)cl->len) {
                remove_single_lcn_from_crosslink(ctx, i, old_lcn);
                handled = true;
                break;
            }
        }
        if (handled) {
            continue;
        }
        /* (b) Bitmap was primary claimant: promote first unresolved claimant on old_lcn */
        for (size_t i = 0; i < ctx->crosslink_count; i++) {
            const chkdsk_crosslink_t *cl = &ctx->crosslinks[i];
            if (!cl->resolved &&
                old_lcn >= cl->lcn && old_lcn < cl->lcn + (ntfs_lcn_t)cl->len) {
                remove_single_lcn_from_crosslink(ctx, i, old_lcn);
                handled = true;
                break;
            }
        }
        if (handled) {
            continue;
        }
        /* (c) Pure self-crosslink with all bitmap VCNs vacated: free old_lcn */
        if (old_lcn > 0 && (uint64_t)old_lcn < ctx->vol_bitmap.nbits) {
            chkdsk_bitmap_clear(&ctx->vol_bitmap, (uint64_t)old_lcn);
            if (merged_bm != NULL && !chkdsk_bitmap_get(&ctx->bad_bitmap, (uint64_t)old_lcn) &&
                ((uint64_t)old_lcn >> 3) < merged_bm_bytes) {
                merged_bm[(uint64_t)old_lcn >> 3] &= (uint8_t)~(1u << ((uint64_t)old_lcn & 7u));
            }
        }
    }
}

static bool append_vacated_lcn(ntfs_lcn_t **arr, size_t *cnt, size_t *cap, ntfs_lcn_t lcn) {
    if (*cnt == *cap) {
        size_t ncap = (*cap == 0) ? 8u : (*cap) * 2u;
        ntfs_lcn_t *nb = (ntfs_lcn_t *)realloc(*arr, ncap * sizeof(*nb));
        if (nb == NULL) {
            return false;
        }
        *arr = nb;
        *cap = ncap;
    }
    (*arr)[(*cnt)++] = lcn;
    return true;
}

static void trim_trailing_runlist_holes(ntfs_runlist_t *rl, uint64_t min_vcns) {
    while (rl->count > 0) {
        ntfs_run_t *last = &rl->runs[rl->count - 1u];
        if (last->lcn != NTFS_LCN_HOLE) {
            break;
        }
        if ((uint64_t)last->vcn >= min_vcns) {
            rl->count--;
        } else if ((uint64_t)last->vcn + last->len > min_vcns) {
            last->len = min_vcns - (uint64_t)last->vcn;
            break;
        } else {
            break;
        }
    }
}

static bool attr_has_sparse_holes(const ntfs_attr_handle_t *attr) {
    if (!attr->non_resident) {
        return false;
    }
    if (attr->runlist.count > 0 && attr->runlist.runs[0].vcn > 0) {
        return true;
    }
    return ntfs_runlist_physical_clusters(&attr->runlist) <
           ntfs_runlist_total_clusters(&attr->runlist);
}

/* Collect all leading/explicit/inter-run sparse holes within [0, max_vcns) */
static ntfs_err_t collect_runlist_holes(const ntfs_runlist_t *rl, uint64_t max_vcns,
                                        ntfs_runlist_t *out_holes) {
    ntfs_vcn_t cursor = 0;
    for (size_t i = 0; i < rl->count; i++) {
        ntfs_vcn_t rv = rl->runs[i].vcn;
        uint64_t rlen = rl->runs[i].len;
        if ((uint64_t)cursor >= max_vcns) {
            break;
        }
        if (rv > cursor) {
            uint64_t gap = (uint64_t)(rv - cursor);
            if ((uint64_t)cursor + gap > max_vcns) {
                gap = max_vcns - (uint64_t)cursor;
            }
            if (gap > 0) {
                ntfs_err_t e = ntfs_runlist_append(out_holes, cursor, NTFS_LCN_HOLE, gap);
                if (e != NTFS_OK) {
                    return e;
                }
            }
            cursor = rv;
        }
        if (rl->runs[i].lcn == NTFS_LCN_HOLE) {
            uint64_t hlen = rlen;
            if ((uint64_t)rv < max_vcns) {
                if ((uint64_t)rv + hlen > max_vcns) {
                    hlen = max_vcns - (uint64_t)rv;
                }
                if (hlen > 0) {
                    ntfs_err_t e = ntfs_runlist_append(out_holes, rv, NTFS_LCN_HOLE, hlen);
                    if (e != NTFS_OK) {
                        return e;
                    }
                }
            }
        }
        if (rv + (ntfs_vcn_t)rlen > cursor) {
            cursor = rv + (ntfs_vcn_t)rlen;
        }
    }
    return NTFS_OK;
}

static ntfs_err_t verify_and_sync_bitmap_attr(chkdsk_ctx_t *ctx, ntfs_mft_no_t mft_no,
                                              uint32_t attr_type, const char *label,
                                              const chkdsk_bitmap_t *ground_truth,
                                              const chkdsk_bitmap_t *extra_or_bm,
                                              bool pad_tail_ones,
                                              bool report_findings) {
    ntfs_attr_handle_t bm_attr;
    ntfs_err_t err = ntfs_attr_open(ctx->vol, mft_no, attr_type, NULL, 0, &bm_attr);
    if (err != NTFS_OK) {
        chkdsk_add_finding(ctx, 3, CHKDSK_SEV_ERROR, false, mft_no,
                           "Cannot open %s bitmap attribute: %s", label, ntfs_strerror(err));
        return err;
    }

    size_t expected_bytes = ground_truth->nbytes;
    uint8_t *disk_bm = (uint8_t *)calloc(1, expected_bytes > 0 ? expected_bytes : 1u);
    uint8_t *merged_bm = (uint8_t *)calloc(1, expected_bytes > 0 ? expected_bytes : 1u);
    if (disk_bm == NULL || merged_bm == NULL) {
        free(disk_bm);
        free(merged_bm);
        ntfs_attr_close(&bm_attr);
        return NTFS_ERR_NOMEM;
    }

    if (expected_bytes > 0) {
        memcpy(merged_bm, ground_truth->bits, expected_bytes);
        if (extra_or_bm != NULL && extra_or_bm->bits != NULL) {
            size_t n = (extra_or_bm->nbytes < expected_bytes) ? extra_or_bm->nbytes : expected_bytes;
            for (size_t i = 0; i < n; i++) {
                merged_bm[i] |= extra_or_bm->bits[i];
            }
        }
        /* NTFS Volume $Bitmap trailing bits [total_clusters, nbytes*8) MUST be padded with 1s */
        if (pad_tail_ones && (ground_truth->nbits & 7u) != 0u) {
            uint32_t used_in_last = (uint32_t)(ground_truth->nbits & 7u);
            merged_bm[expected_bytes - 1u] |= (uint8_t)(0xFFu << used_in_last);
        }
    }

    uint64_t orig_data_size = bm_attr.data_size;
    size_t read_len = (orig_data_size < expected_bytes) ? (size_t)orig_data_size : expected_bytes;
    size_t got = 0;
    if (read_len > 0) {
        (void)ntfs_attr_pread(&bm_attr, disk_bm, read_len, 0, &got);
    }

    uint64_t false_alloc = 0; /* 1 on disk, 0 in ground truth (minor) */
    uint64_t false_free = 0;  /* 0 on disk, 1 in ground truth (critical error) */

    for (uint64_t idx = 0; idx < ground_truth->nbits; idx++) {
        bool disk_bit = ((((unsigned)disk_bm[idx >> 3] >> (idx & 7u)) & 1u) != 0);
        bool true_bit = ((((unsigned)merged_bm[idx >> 3] >> (idx & 7u)) & 1u) != 0);
        if (disk_bit && !true_bit) {
            false_alloc++;
        } else if (!disk_bit && true_bit) {
            false_free++;
        }
    }

    uint32_t cs = ctx->boot.bytes_per_cluster;
    uint64_t need_clusters = ((uint64_t)expected_bytes + (uint64_t)cs - 1ULL) / (uint64_t)cs;
    bool bm_has_crosslink =
        (mft_no == NTFS_MFT_BITMAP && bm_attr.non_resident &&
         runlist_has_crosslink(ctx, &bm_attr.runlist));
    bool bm_struct_corrupt =
        (mft_no == NTFS_MFT_BITMAP && !bm_attr.non_resident) ||
        (bm_attr.non_resident &&
         (bm_attr.allocated_size / (uint64_t)cs < need_clusters ||
          attr_has_sparse_holes(&bm_attr) ||
          ntfs_runlist_physical_clusters(&bm_attr.runlist) < need_clusters));
    bool vol_bm_needs_bootstrap =
        (mft_no == NTFS_MFT_BITMAP && ctx->vol->alloc == NULL &&
         (bm_struct_corrupt || bm_has_crosslink));

    ntfs_err_t ret = NTFS_OK;
    if (false_free > 0 || false_alloc > 0 || orig_data_size < expected_bytes ||
        bm_struct_corrupt || bm_has_crosslink) {
        bool fixed = false;
        if (ctx->opts.fix) {
            bool ready_to_write = true;
            if (vol_bm_needs_bootstrap) {
                /*
                 * Bootstrap growth/materialization/relocation of Volume $Bitmap before vol->alloc exists:
                 * replace any cross-linked clusters, trim trailing holes, allocate needed clusters
                 * directly from ctx->vol_bitmap (skipping bad_bitmap & LCN 0), mark them in both
                 * ctx->vol_bitmap and merged_bm, and persist the non-resident runlist before writing.
                 */
                if (!bm_attr.non_resident) {
                    ntfs_runlist_free(&bm_attr.runlist);
                    ntfs_runlist_init(&bm_attr.runlist);
                }
                /* 0. Trim any trailing pure-hole segments beyond need_clusters */
                trim_trailing_runlist_holes(&bm_attr.runlist, need_clusters);

                uint64_t scan = 1ULL;
                ntfs_runlist_t new_runs;
                ntfs_runlist_init(&new_runs);
                ntfs_lcn_t *vacated_lcns = NULL;
                size_t vacated_cnt = 0;
                size_t vacated_cap = 0;

                /* 0b. Relocate any cross-linked VCNs off shared clusters BEFORE writing bitmap bytes */
                if (bm_has_crosslink) {
                    ntfs_runlist_t reloc;
                    ntfs_runlist_init(&reloc);
                    for (size_t ri = 0; ri < bm_attr.runlist.count && ready_to_write; ri++) {
                        if (bm_attr.runlist.runs[ri].lcn == NTFS_LCN_HOLE) {
                            continue;
                        }
                        for (uint64_t k = 0; k < bm_attr.runlist.runs[ri].len && ready_to_write; k++) {
                            ntfs_lcn_t cur_lcn = bm_attr.runlist.runs[ri].lcn + (ntfs_lcn_t)k;
                            ntfs_vcn_t cur_vcn = bm_attr.runlist.runs[ri].vcn + (ntfs_vcn_t)k;
                            if (!lcn_is_crosslinked(ctx, cur_lcn)) {
                                continue;
                            }
                            bool found = false;
                            while (scan < ctx->boot.total_clusters) {
                                if (!chkdsk_bitmap_get(&ctx->vol_bitmap, scan) &&
                                    !chkdsk_bitmap_get(&ctx->bad_bitmap, scan)) {
                                    if (!append_vacated_lcn(&vacated_lcns, &vacated_cnt, &vacated_cap, cur_lcn) ||
                                        ntfs_runlist_append(&reloc, cur_vcn, (ntfs_lcn_t)scan, 1ULL) != NTFS_OK ||
                                        ntfs_runlist_append(&new_runs, cur_vcn, (ntfs_lcn_t)scan, 1ULL) != NTFS_OK) {
                                        ready_to_write = false;
                                        break;
                                    }
                                    chkdsk_bitmap_set(&ctx->vol_bitmap, scan);
                                    if ((scan >> 3) < expected_bytes) {
                                        merged_bm[scan >> 3] |= (uint8_t)(1u << (scan & 7u));
                                    }
                                    scan++;
                                    found = true;
                                    break;
                                }
                                scan++;
                            }
                            if (!found) {
                                ready_to_write = false;
                            }
                        }
                    }
                    if (ready_to_write && reloc.count > 0 &&
                        ntfs_runlist_merge(&bm_attr.runlist, &reloc) != NTFS_OK) {
                        ready_to_write = false;
                    }
                    ntfs_runlist_free(&reloc);
                }
                /* 1. Materialize all leading/interior sparse holes across the full runlist */
                ntfs_runlist_t holes;
                ntfs_runlist_init(&holes);
                uint64_t cur_total = ntfs_runlist_total_clusters(&bm_attr.runlist);
                uint64_t hole_bound = (cur_total > need_clusters) ? cur_total : need_clusters;
                if (ready_to_write &&
                    collect_runlist_holes(&bm_attr.runlist, hole_bound, &holes) != NTFS_OK) {
                    ready_to_write = false;
                }
                for (size_t hi = 0; hi < holes.count && ready_to_write; hi++) {
                    ntfs_runlist_t fill;
                    ntfs_runlist_init(&fill);
                    uint64_t rem = holes.runs[hi].len;
                    ntfs_vcn_t hvcn = holes.runs[hi].vcn;
                    while (rem > 0 && scan < ctx->boot.total_clusters) {
                        if (!chkdsk_bitmap_get(&ctx->vol_bitmap, scan) &&
                            !chkdsk_bitmap_get(&ctx->bad_bitmap, scan)) {
                            if (ntfs_runlist_append(&fill, hvcn, (ntfs_lcn_t)scan, 1ULL) != NTFS_OK ||
                                ntfs_runlist_append(&new_runs, hvcn, (ntfs_lcn_t)scan, 1ULL) != NTFS_OK) {
                                ready_to_write = false;
                                break;
                            }
                            chkdsk_bitmap_set(&ctx->vol_bitmap, scan);
                            if ((scan >> 3) < expected_bytes) {
                                merged_bm[scan >> 3] |= (uint8_t)(1u << (scan & 7u));
                            }
                            hvcn++;
                            rem--;
                        }
                        scan++;
                    }
                    if (rem > 0 || !ready_to_write ||
                        ntfs_runlist_merge(&bm_attr.runlist, &fill) != NTFS_OK) {
                        ready_to_write = false;
                    }
                    ntfs_runlist_free(&fill);
                }
                ntfs_runlist_free(&holes);

                /* 2. Append any missing tail clusters up to need_clusters */
                uint64_t have_clusters = ntfs_runlist_total_clusters(&bm_attr.runlist);
                ntfs_vcn_t next_vcn = (ntfs_vcn_t)have_clusters;
                while (ready_to_write && have_clusters < need_clusters && scan < ctx->boot.total_clusters) {
                    if (!chkdsk_bitmap_get(&ctx->vol_bitmap, scan) &&
                        !chkdsk_bitmap_get(&ctx->bad_bitmap, scan)) {
                        if (ntfs_runlist_append(&bm_attr.runlist, next_vcn,
                                                (ntfs_lcn_t)scan, 1ULL) != NTFS_OK ||
                            ntfs_runlist_append(&new_runs, next_vcn,
                                                (ntfs_lcn_t)scan, 1ULL) != NTFS_OK) {
                            ready_to_write = false;
                            break;
                        }
                        chkdsk_bitmap_set(&ctx->vol_bitmap, scan);
                        if ((scan >> 3) < expected_bytes) {
                            merged_bm[scan >> 3] |= (uint8_t)(1u << (scan & 7u));
                        }
                        next_vcn++;
                        have_clusters++;
                    }
                    scan++;
                }

                /* 3. Pre-write merged_bm slices to newly allocated clusters BEFORE persisting FRS 6 */
                if (ready_to_write && new_runs.count > 0) {
                    uint8_t *cbuf = (uint8_t *)malloc(cs);
                    if (cbuf == NULL) {
                        ready_to_write = false;
                    } else {
                        for (size_t ri = 0; ri < new_runs.count && ready_to_write; ri++) {
                            if (new_runs.runs[ri].lcn == NTFS_LCN_HOLE) {
                                continue;
                            }
                            for (uint64_t k = 0; k < new_runs.runs[ri].len && ready_to_write; k++) {
                                memset(cbuf, 0, cs);
                                uint64_t boff = (uint64_t)(new_runs.runs[ri].vcn + (ntfs_vcn_t)k) * (uint64_t)cs;
                                if (boff < expected_bytes) {
                                    size_t avail = expected_bytes - (size_t)boff;
                                    size_t n = (avail < (size_t)cs) ? avail : (size_t)cs;
                                    memcpy(cbuf, merged_bm + boff, n);
                                }
                                uint64_t doff = (uint64_t)(new_runs.runs[ri].lcn + (ntfs_lcn_t)k) * (uint64_t)cs;
                                if (ntfs_io_pwrite(ctx->vol->io, cbuf, cs, doff) != NTFS_OK) {
                                    ready_to_write = false;
                                }
                            }
                        }
                        free(cbuf);
                    }
                }

                if (ready_to_write && have_clusters >= need_clusters &&
                    ntfs_runlist_physical_clusters(&bm_attr.runlist) >= need_clusters &&
                    !attr_has_sparse_holes(&bm_attr)) {
                    bm_attr.non_resident = true;
                    bm_attr.allocated_size = have_clusters * (uint64_t)cs;
                    bm_attr.data_size = expected_bytes;
                    bm_attr.initialized_size = expected_bytes;
                    if (ntfs_attr_persist_nonresident(&bm_attr) != NTFS_OK) {
                        ready_to_write = false;
                    } else if (vacated_cnt > 0) {
                        resolve_vacated_bitmap_crosslinks(ctx, NTFS_MFT_BITMAP, NTFS_AT_DATA,
                                                          vacated_lcns, vacated_cnt,
                                                          merged_bm, expected_bytes);
                    }
                } else {
                    ready_to_write = false;
                }

                if (!ready_to_write) {
                    for (size_t ri = 0; ri < new_runs.count; ri++) {
                        if (new_runs.runs[ri].lcn == NTFS_LCN_HOLE) {
                            continue;
                        }
                        for (uint64_t k = 0; k < new_runs.runs[ri].len; k++) {
                            chkdsk_bitmap_clear(&ctx->vol_bitmap,
                                                (uint64_t)(new_runs.runs[ri].lcn + (ntfs_lcn_t)k));
                        }
                    }
                }
                free(vacated_lcns);
                ntfs_runlist_free(&new_runs);
            } else if (bm_attr.data_size < expected_bytes) {
                if (ntfs_attr_truncate(&bm_attr, expected_bytes) != NTFS_OK) {
                    ready_to_write = false;
                } else if (mft_no == NTFS_MFT_MFT) {
                    /* Preserve any extension FRS spilled from $MFT during $MFT:$BITMAP growth */
                    sync_live_exts_to_mft_bitmap(ctx, NTFS_MFT_MFT, merged_bm, expected_bytes);
                }
            }

            if (ready_to_write) {
                size_t written = 0;
                if (ntfs_attr_pwrite(&bm_attr, merged_bm, expected_bytes, 0, &written) == NTFS_OK &&
                    written == expected_bytes) {
                    fixed = true;
                }
            }
            if (!fixed) {
                ret = NTFS_ERR_IO;
            }
        }
        if (report_findings) {
            if (orig_data_size < expected_bytes) {
                chkdsk_add_finding(ctx, 3, CHKDSK_SEV_ERROR, fixed, mft_no,
                                   "%s bitmap was truncated (%llu < %zu bytes).",
                                   label, (unsigned long long)orig_data_size, expected_bytes);
            }
            if (bm_struct_corrupt) {
                chkdsk_add_finding(ctx, 3, CHKDSK_SEV_ERROR, fixed, mft_no,
                                   "%s bitmap has sparse/short allocation structure.", label);
            }
            if (bm_has_crosslink) {
                chkdsk_add_finding(ctx, 1, CHKDSK_SEV_ERROR, fixed, mft_no,
                                   "%s bitmap had cross-linked cluster(s).", label);
            }
            if (false_free > 0) {
                chkdsk_add_finding(ctx, 3, CHKDSK_SEV_ERROR, fixed, mft_no,
                                   "%s bitmap had %llu allocated bit(s) marked free.",
                                   label, (unsigned long long)false_free);
            }
            if (false_alloc > 0) {
                chkdsk_add_finding(ctx, 3, CHKDSK_SEV_MINOR, fixed, mft_no,
                                   "%s bitmap had %llu unused bit(s) marked allocated.",
                                   label, (unsigned long long)false_alloc);
            }
        }
    }

    free(merged_bm);
    free(disk_bm);
    ntfs_attr_close(&bm_attr);
    return ret;
}

/*
 * Grow a truncated or sparse $MFT:$BITMAP safely in Step 2:
 * allocates needed clusters from vol->alloc up front, then temporarily NULLs
 * ctx->vol->alloc across ntfs_attr_persist_nonresident so ntfs_mft_expand cannot
 * zero-fill and allocate live user FRSs while $MFT:$BITMAP is still truncated on disk.
 */
static bool grow_and_write_mft_bitmap_safe(chkdsk_ctx_t *ctx) {
    ntfs_attr_handle_t bm_attr;
    if (ntfs_attr_open(ctx->vol, NTFS_MFT_MFT, NTFS_AT_BITMAP, NULL, 0, &bm_attr) != NTFS_OK) {
        return false;
    }

    size_t expected_bytes = ctx->mft_bitmap.nbytes;
    uint32_t cs = ctx->boot.bytes_per_cluster;
    uint64_t need_clusters = ((uint64_t)expected_bytes + (uint64_t)cs - 1ULL) / (uint64_t)cs;
    bool ok = false;

    if (!bm_attr.non_resident && expected_bytes <= bm_attr.data_size) {
        size_t written = 0;
        ok = (ntfs_attr_pwrite(&bm_attr, ctx->mft_bitmap.bits, expected_bytes, 0, &written) == NTFS_OK &&
              written == expected_bytes);
        ntfs_attr_close(&bm_attr);
        return ok;
    }

    if (ctx->vol->alloc == NULL) {
        ntfs_attr_close(&bm_attr);
        return false;
    }

    ntfs_runlist_t new_runs;
    ntfs_runlist_init(&new_runs);
    bool alloc_ok = true;

    if (!bm_attr.non_resident) {
        ntfs_runlist_free(&bm_attr.runlist);
        ntfs_runlist_init(&bm_attr.runlist);
    } else {
        /* Trim trailing pure-hole segments beyond need_clusters, then fill leading/interior holes */
        trim_trailing_runlist_holes(&bm_attr.runlist, need_clusters);
        ntfs_runlist_t holes;
        ntfs_runlist_init(&holes);
        uint64_t cur_total = ntfs_runlist_total_clusters(&bm_attr.runlist);
        uint64_t hole_bound = (cur_total > need_clusters) ? cur_total : need_clusters;
        if (collect_runlist_holes(&bm_attr.runlist, hole_bound, &holes) != NTFS_OK) {
            alloc_ok = false;
        }
        for (size_t i = 0; i < holes.count && alloc_ok; i++) {
            ntfs_runlist_t fill;
            ntfs_runlist_init(&fill);
            if (ntfs_alloc_clusters(ctx->vol->alloc, holes.runs[i].len, 0,
                                    holes.runs[i].vcn, NTFS_ALLOC_MFT, &fill) == NTFS_OK &&
                ntfs_runlist_merge(&bm_attr.runlist, &fill) == NTFS_OK &&
                ntfs_runlist_merge(&new_runs, &fill) == NTFS_OK) {
                /* ok */
            } else {
                if (fill.count > 0) {
                    (void)ntfs_free_clusters(ctx->vol->alloc, &fill);
                }
                alloc_ok = false;
            }
            ntfs_runlist_free(&fill);
        }
        ntfs_runlist_free(&holes);
    }

    uint64_t have_clusters = ntfs_runlist_total_clusters(&bm_attr.runlist);
    if (alloc_ok && have_clusters < need_clusters) {
        ntfs_runlist_t tail;
        ntfs_runlist_init(&tail);
        if (ntfs_alloc_clusters(ctx->vol->alloc, need_clusters - have_clusters, 0,
                                (ntfs_vcn_t)have_clusters, NTFS_ALLOC_MFT, &tail) == NTFS_OK &&
            ntfs_runlist_merge(&bm_attr.runlist, &tail) == NTFS_OK &&
            ntfs_runlist_merge(&new_runs, &tail) == NTFS_OK) {
            have_clusters = ntfs_runlist_total_clusters(&bm_attr.runlist);
        } else {
            if (tail.count > 0) {
                (void)ntfs_free_clusters(ctx->vol->alloc, &tail);
            }
            alloc_ok = false;
        }
        ntfs_runlist_free(&tail);
    }

    if (alloc_ok && have_clusters >= need_clusters &&
        ntfs_runlist_physical_clusters(&bm_attr.runlist) >= need_clusters &&
        !attr_has_sparse_holes(&bm_attr)) {
        /*
         * Pre-write ground-truth $MFT:$BITMAP slices directly to newly allocated clusters
         * and flush vol->alloc BEFORE persisting MFT #0 so MFT #0 never references
         * uninitialized or unallocated clusters on flush/write failure or crash.
         */
        bool prep_ok = true;
        if (new_runs.count > 0) {
            uint8_t *cbuf = (uint8_t *)malloc(cs);
            if (cbuf == NULL) {
                prep_ok = false;
            } else {
                for (size_t ri = 0; ri < new_runs.count && prep_ok; ri++) {
                    if (new_runs.runs[ri].lcn == NTFS_LCN_HOLE) {
                        continue;
                    }
                    for (uint64_t k = 0; k < new_runs.runs[ri].len && prep_ok; k++) {
                        memset(cbuf, 0, cs);
                        uint64_t boff = (uint64_t)(new_runs.runs[ri].vcn + (ntfs_vcn_t)k) * (uint64_t)cs;
                        if (boff < expected_bytes && ctx->mft_bitmap.bits != NULL) {
                            size_t avail = expected_bytes - (size_t)boff;
                            size_t n = (avail < (size_t)cs) ? avail : (size_t)cs;
                            memcpy(cbuf, ctx->mft_bitmap.bits + boff, n);
                        }
                        uint64_t doff = (uint64_t)(new_runs.runs[ri].lcn + (ntfs_lcn_t)k) * (uint64_t)cs;
                        if (ntfs_io_pwrite(ctx->vol->io, cbuf, cs, doff) != NTFS_OK) {
                            prep_ok = false;
                        }
                    }
                }
                free(cbuf);
            }
            if (prep_ok && ntfs_alloc_flush(ctx->vol->alloc) != NTFS_OK) {
                prep_ok = false;
            }
        }

        if (prep_ok) {
            bm_attr.non_resident = true;
            bm_attr.allocated_size = have_clusters * (uint64_t)cs;
            bm_attr.data_size = expected_bytes;
            bm_attr.initialized_size = expected_bytes;

            /* Suppress ntfs_mft_expand during persist while $MFT:$BITMAP is still truncated on disk */
            ntfs_alloc_t *saved_alloc = ctx->vol->alloc;
            ctx->vol->alloc = NULL;
            ntfs_err_t perr = ntfs_attr_persist_nonresident(&bm_attr);
            ctx->vol->alloc = saved_alloc;

            /* Sync any extension FRS spilled from $MFT into ctx->mft_bitmap before writing */
            sync_live_exts_to_mft_bitmap(ctx, NTFS_MFT_MFT, NULL, 0);

            if (perr == NTFS_OK) {
                size_t write_len = (ctx->mft_bitmap.nbytes < expected_bytes)
                                       ? ctx->mft_bitmap.nbytes
                                       : expected_bytes;
                size_t written = 0;
                if (ntfs_attr_pwrite(&bm_attr, ctx->mft_bitmap.bits, write_len, 0, &written) == NTFS_OK &&
                    written == write_len) {
                    ok = true;
                }
            } else if (new_runs.count > 0) {
                (void)ntfs_free_clusters(ctx->vol->alloc, &new_runs);
                (void)ntfs_alloc_flush(ctx->vol->alloc);
            }
        } else if (new_runs.count > 0) {
            (void)ntfs_free_clusters(ctx->vol->alloc, &new_runs);
        }
    } else if (new_runs.count > 0) {
        (void)ntfs_free_clusters(ctx->vol->alloc, &new_runs);
    }

    ntfs_runlist_free(&new_runs);
    ntfs_attr_close(&bm_attr);
    return ok;
}

/*
 * Relocate any cross-linked VCNs of $MFT:$BITMAP onto fresh free clusters from ctx->vol_bitmap
 * and update MFT #0's $BITMAP mapping pairs in-place (zero spills, zero writes to shared clusters).
 */
static ntfs_err_t relocate_mft_bitmap_crosslinks_inplace(chkdsk_ctx_t *ctx,
                                                         ntfs_attr_handle_t *mft_bm) {
    uint32_t cs = ctx->boot.bytes_per_cluster;
    uint32_t frs_size = ctx->boot.mft_record_size;
    uint8_t *frs = (uint8_t *)malloc(frs_size);
    uint8_t *cbuf = (uint8_t *)malloc(cs);
    if (frs == NULL || cbuf == NULL) {
        free(frs);
        free(cbuf);
        return NTFS_ERR_NOMEM;
    }

    ntfs_err_t err = ntfs_mft_read_record(ctx->vol, NTFS_MFT_MFT, frs);
    ntfs_attr_hdr_t ah;
    size_t aoff = 0;
    if (err == NTFS_OK) {
        err = ntfs_frs_find_attr(frs, frs_size, NTFS_AT_BITMAP, NULL, 0, &ah, &aoff);
    }
    if (err == NTFS_OK && (!ah.non_resident || ah.lowest_vcn != 0)) {
        err = NTFS_ERR_NOSPC;
    }
    /* Refuse in-place rewrite unless MFT #0's $BITMAP extent matches mft_bm->runlist identically */
    if (err == NTFS_OK) {
        ntfs_runlist_t ext0_rl;
        ntfs_runlist_init(&ext0_rl);
        if (ntfs_runlist_decode(frs + aoff + ah.mapping_pairs_offset,
                                ah.length - ah.mapping_pairs_offset,
                                0, ctx->boot.total_clusters, &ext0_rl) != NTFS_OK ||
            ext0_rl.count != mft_bm->runlist.count ||
            (ext0_rl.count > 0 &&
             memcmp(ext0_rl.runs, mft_bm->runlist.runs,
                    ext0_rl.count * sizeof(*ext0_rl.runs)) != 0)) {
            err = NTFS_ERR_NOSPC;
        }
        ntfs_runlist_free(&ext0_rl);
    }

    ntfs_runlist_t reloc;
    ntfs_runlist_init(&reloc);
    ntfs_lcn_t *vacated_lcns = NULL;
    size_t vacated_cnt = 0;
    size_t vacated_cap = 0;
    uint64_t scan = 1ULL;
    size_t expected_bytes = ctx->mft_bitmap.nbytes;

    for (size_t ri = 0; ri < mft_bm->runlist.count && err == NTFS_OK; ri++) {
        if (mft_bm->runlist.runs[ri].lcn == NTFS_LCN_HOLE) {
            continue;
        }
        for (uint64_t k = 0; k < mft_bm->runlist.runs[ri].len && err == NTFS_OK; k++) {
            ntfs_lcn_t cur_lcn = mft_bm->runlist.runs[ri].lcn + (ntfs_lcn_t)k;
            ntfs_vcn_t cur_vcn = mft_bm->runlist.runs[ri].vcn + (ntfs_vcn_t)k;
            if (!lcn_is_crosslinked(ctx, cur_lcn)) {
                continue;
            }
            bool found = false;
            while (scan < ctx->boot.total_clusters) {
                if (!chkdsk_bitmap_get(&ctx->vol_bitmap, scan) &&
                    !chkdsk_bitmap_get(&ctx->bad_bitmap, scan)) {
                    memset(cbuf, 0, cs);
                    uint64_t boff = (uint64_t)cur_vcn * (uint64_t)cs;
                    if (boff < expected_bytes && ctx->mft_bitmap.bits != NULL) {
                        size_t avail = expected_bytes - (size_t)boff;
                        size_t n = (avail < (size_t)cs) ? avail : (size_t)cs;
                        memcpy(cbuf, ctx->mft_bitmap.bits + boff, n);
                    }
                    err = ntfs_io_pwrite(ctx->vol->io, cbuf, cs, scan * (uint64_t)cs);
                    if (err == NTFS_OK &&
                        !append_vacated_lcn(&vacated_lcns, &vacated_cnt, &vacated_cap, cur_lcn)) {
                        err = NTFS_ERR_NOMEM;
                    }
                    if (err == NTFS_OK) {
                        err = ntfs_runlist_append(&reloc, cur_vcn, (ntfs_lcn_t)scan, 1ULL);
                    }
                    if (err == NTFS_OK) {
                        chkdsk_bitmap_set(&ctx->vol_bitmap, scan);
                    }
                    scan++;
                    found = true;
                    break;
                }
                scan++;
            }
            if (!found && err == NTFS_OK) {
                err = NTFS_ERR_NOSPC;
            }
        }
    }

    if (err == NTFS_OK && reloc.count > 0) {
        ntfs_runlist_t updated_rl;
        ntfs_runlist_init(&updated_rl);
        err = ntfs_runlist_merge(&updated_rl, &mft_bm->runlist);
        if (err == NTFS_OK) {
            err = ntfs_runlist_merge(&updated_rl, &reloc);
        }
        size_t mp_len = 0;
        if (err == NTFS_OK) {
            err = ntfs_runlist_encode(&updated_rl, 0, updated_rl.count, NULL, 0, &mp_len);
        }
        if (err == NTFS_OK) {
            uint32_t new_len = (uint32_t)NTFS_ALIGN8((size_t)ah.mapping_pairs_offset + mp_len);
            uint32_t old_len = ah.length;
            uint32_t used = ntfs_le32(frs + 0x18u);
            int64_t delta = (int64_t)new_len - (int64_t)old_len;
            if (used <= frs_size && aoff + old_len <= used &&
                (int64_t)used + delta <= (int64_t)frs_size) {
                memmove(frs + aoff + new_len, frs + aoff + old_len, used - (aoff + old_len));
                if (delta < 0) {
                    memset(frs + used + delta, 0, (size_t)(-delta));
                }
                ntfs_put_le32(frs + aoff + 4u, new_len);
                memset(frs + aoff + ah.mapping_pairs_offset, 0, new_len - ah.mapping_pairs_offset);
                size_t w = 0;
                err = ntfs_runlist_encode(&updated_rl, 0, updated_rl.count,
                                          frs + aoff + ah.mapping_pairs_offset,
                                          new_len - ah.mapping_pairs_offset, &w);
                if (err == NTFS_OK) {
                    ntfs_vcn_t new_hi = (updated_rl.count == 0)
                                            ? -1
                                            : (updated_rl.runs[updated_rl.count - 1u].vcn +
                                               (ntfs_vcn_t)updated_rl.runs[updated_rl.count - 1u].len - 1);
                    ntfs_put_sle64(frs + aoff + 0x18u, new_hi);
                    ntfs_put_le32(frs + 0x18u, (uint32_t)((int64_t)used + delta));
                    err = ntfs_mft_write_record(ctx->vol, NTFS_MFT_MFT, frs);
                }
            } else {
                err = NTFS_ERR_NOSPC;
            }
        }
        ntfs_runlist_free(&updated_rl);
    }

    if (err != NTFS_OK) {
        for (size_t ri = 0; ri < reloc.count; ri++) {
            for (uint64_t k = 0; k < reloc.runs[ri].len; k++) {
                chkdsk_bitmap_clear(&ctx->vol_bitmap, (uint64_t)(reloc.runs[ri].lcn + (ntfs_lcn_t)k));
            }
        }
    } else if (vacated_cnt > 0) {
        resolve_vacated_bitmap_crosslinks(ctx, NTFS_MFT_MFT, NTFS_AT_BITMAP,
                                          vacated_lcns, vacated_cnt, NULL, 0);
    }

    free(vacated_lcns);
    ntfs_runlist_free(&reloc);
    free(cbuf);
    free(frs);
    return err;
}

ntfs_err_t chkdsk_sync_bitmaps(chkdsk_ctx_t *ctx, bool report_findings) {
    if (!ctx->opts.fix) {
        (void)verify_and_sync_bitmap_attr(ctx, NTFS_MFT_BITMAP, NTFS_AT_DATA, "Volume $Bitmap",
                                          &ctx->vol_bitmap, &ctx->bad_bitmap, true, report_findings);
        (void)verify_and_sync_bitmap_attr(ctx, NTFS_MFT_MFT, NTFS_AT_BITMAP, "$MFT",
                                          &ctx->mft_bitmap, NULL, false, report_findings);
        return NTFS_OK;
    }

    /*
     * In /F mode, prevent ntfs_mft_alloc_record from picking a false-free user FRS if
     * Step 1 ($Bitmap) or Step 2 ($MFT:$BITMAP) spills an extension record:
     *  - If $MFT:$BITMAP is already >= expected_bytes and non-sparse, sync it in-place FIRST.
     *  - Otherwise (truncated/sparse), capture original findings up front, patch its existing
     *    non-sparse prefix in-place BEFORE Step 1, then grow & write $MFT:$BITMAP safely in Step 2.
     */
    bool mft_bm_synced_first = false;
    bool mft_bm_need_step2 = false;
    bool mft_struct_corrupt = false;
    ntfs_err_t mft_bm_err = NTFS_OK;
    uint64_t mft_orig_data_size = 0;
    uint64_t mft_false_free = 0;
    uint64_t mft_false_alloc = 0;
    size_t mft_expected_bytes = ctx->mft_bitmap.nbytes;

    ntfs_attr_handle_t mft_bm;
    if (ntfs_attr_open(ctx->vol, NTFS_MFT_MFT, NTFS_AT_BITMAP, NULL, 0, &mft_bm) == NTFS_OK) {
        if (mft_bm.non_resident && runlist_has_crosslink(ctx, &mft_bm.runlist)) {
            ntfs_err_t rerr = relocate_mft_bitmap_crosslinks_inplace(ctx, &mft_bm);
            ntfs_attr_close(&mft_bm);
            if (rerr != NTFS_OK) {
                chkdsk_add_finding(ctx, 1, CHKDSK_SEV_ERROR, false, NTFS_MFT_MFT,
                                   "Cannot safely relocate cross-linked $MFT:$BITMAP clusters: %s",
                                   ntfs_strerror(rerr));
                ctx->unfixable_errors = true;
                return rerr;
            }
            if (report_findings) {
                chkdsk_add_finding(ctx, 1, CHKDSK_SEV_ERROR, true, NTFS_MFT_MFT,
                                   "$MFT bitmap had cross-linked cluster(s); relocated.");
            }
            if (ntfs_attr_open(ctx->vol, NTFS_MFT_MFT, NTFS_AT_BITMAP, NULL, 0, &mft_bm) != NTFS_OK) {
                ctx->unfixable_errors = true;
                return NTFS_ERR_IO;
            }
        }
        uint32_t cs = ctx->boot.bytes_per_cluster;
        uint64_t mft_need_clusters =
            ((uint64_t)mft_expected_bytes + (uint64_t)cs - 1ULL) / (uint64_t)cs;
        bool non_sparse = !attr_has_sparse_holes(&mft_bm);
        mft_struct_corrupt =
            mft_bm.non_resident &&
            (mft_bm.allocated_size / (uint64_t)cs < mft_need_clusters ||
             !non_sparse ||
             ntfs_runlist_physical_clusters(&mft_bm.runlist) < mft_need_clusters);
        bool can_inplace = non_sparse && mft_bm.data_size >= mft_expected_bytes && !mft_struct_corrupt;
        if (can_inplace) {
            ntfs_attr_close(&mft_bm);
            mft_bm_err = verify_and_sync_bitmap_attr(ctx, NTFS_MFT_MFT, NTFS_AT_BITMAP, "$MFT",
                                                     &ctx->mft_bitmap, NULL, false, report_findings);
            if (mft_bm_err != NTFS_OK) {
                ctx->unfixable_errors = true;
                return mft_bm_err;
            }
            mft_bm_synced_first = true;
        } else {
            mft_bm_need_step2 = true;
            mft_orig_data_size = mft_bm.data_size;
            uint8_t *disk_bm = (uint8_t *)calloc(1, mft_expected_bytes > 0 ? mft_expected_bytes : 1u);
            if (disk_bm != NULL) {
                size_t read_len = (mft_orig_data_size < mft_expected_bytes)
                                      ? (size_t)mft_orig_data_size
                                      : mft_expected_bytes;
                size_t got = 0;
                if (read_len > 0) {
                    (void)ntfs_attr_pread(&mft_bm, disk_bm, read_len, 0, &got);
                }
                for (uint64_t idx = 0; idx < ctx->mft_bitmap.nbits; idx++) {
                    bool disk_bit = ((((unsigned)disk_bm[idx >> 3] >> (idx & 7u)) & 1u) != 0);
                    bool true_bit = chkdsk_bitmap_get(&ctx->mft_bitmap, idx);
                    if (disk_bit && !true_bit) {
                        mft_false_alloc++;
                    } else if (!disk_bit && true_bit) {
                        mft_false_free++;
                    }
                }
                free(disk_bm);
            }
            /* Patch all existing physical bytes in-place before Step 1 so no false-free user FRS can be picked */
            bool prefix_ok = true;
            if (mft_orig_data_size > 0 && ctx->mft_bitmap.bits != NULL) {
                if (!mft_bm.non_resident) {
                    size_t prefix_len = (mft_orig_data_size < mft_expected_bytes)
                                            ? (size_t)mft_orig_data_size
                                            : mft_expected_bytes;
                    size_t pw = 0;
                    if (ntfs_attr_pwrite(&mft_bm, ctx->mft_bitmap.bits, prefix_len, 0, &pw) != NTFS_OK ||
                        pw != prefix_len) {
                        prefix_ok = false;
                    }
                } else {
                    uint64_t aligned_alloc = (mft_bm.allocated_size / (uint64_t)cs) * (uint64_t)cs;
                    uint64_t limit = mft_orig_data_size;
                    if ((uint64_t)mft_expected_bytes < limit) {
                        limit = (uint64_t)mft_expected_bytes;
                    }
                    if (aligned_alloc < limit) {
                        limit = aligned_alloc;
                    }
                    for (size_t ri = 0; ri < mft_bm.runlist.count && prefix_ok; ri++) {
                        if (mft_bm.runlist.runs[ri].lcn == NTFS_LCN_HOLE) {
                            continue;
                        }
                        uint64_t r_start = (uint64_t)mft_bm.runlist.runs[ri].vcn * (uint64_t)cs;
                        uint64_t r_end = r_start + mft_bm.runlist.runs[ri].len * (uint64_t)cs;
                        if (r_start >= limit) {
                            break;
                        }
                        if (r_end > limit) {
                            r_end = limit;
                        }
                        if (r_end > r_start) {
                            size_t want = (size_t)(r_end - r_start);
                            size_t pw = 0;
                            if (ntfs_attr_pwrite(&mft_bm, ctx->mft_bitmap.bits + r_start,
                                                 want, r_start, &pw) != NTFS_OK ||
                                pw != want) {
                                prefix_ok = false;
                            }
                        }
                    }
                }
            }
            ntfs_attr_close(&mft_bm);
            if (!prefix_ok) {
                if (report_findings) {
                    if (mft_orig_data_size < mft_expected_bytes) {
                        chkdsk_add_finding(ctx, 3, CHKDSK_SEV_ERROR, false, NTFS_MFT_MFT,
                                           "$MFT bitmap was truncated (%llu < %zu bytes).",
                                           (unsigned long long)mft_orig_data_size, mft_expected_bytes);
                    }
                    if (mft_struct_corrupt) {
                        chkdsk_add_finding(ctx, 3, CHKDSK_SEV_ERROR, false, NTFS_MFT_MFT,
                                           "$MFT bitmap has sparse/short allocation structure.");
                    }
                    if (mft_false_free > 0) {
                        chkdsk_add_finding(ctx, 3, CHKDSK_SEV_ERROR, false, NTFS_MFT_MFT,
                                           "$MFT bitmap had %llu allocated bit(s) marked free.",
                                           (unsigned long long)mft_false_free);
                    }
                    if (mft_false_alloc > 0) {
                        chkdsk_add_finding(ctx, 3, CHKDSK_SEV_MINOR, false, NTFS_MFT_MFT,
                                           "$MFT bitmap had %llu unused bit(s) marked allocated.",
                                           (unsigned long long)mft_false_alloc);
                    }
                }
                ctx->unfixable_errors = true;
                return NTFS_ERR_IO;
            }
        }
    }

    /* Step 1: Reconstruct Volume $Bitmap and init vol->alloc ONLY if $Bitmap synced cleanly */
    ntfs_err_t vol_bm_err = verify_and_sync_bitmap_attr(
        ctx, NTFS_MFT_BITMAP, NTFS_AT_DATA, "Volume $Bitmap",
        &ctx->vol_bitmap, &ctx->bad_bitmap, true, report_findings);
    sync_live_exts_to_mft_bitmap(ctx, NTFS_MFT_BITMAP, NULL, 0);
    if (vol_bm_err == NTFS_OK && ctx->vol->alloc == NULL) {
        vol_bm_err = ntfs_alloc_init(ctx->vol, ctx->vol->opts.mft_zone_tier, &ctx->vol->alloc);
    }

    /* Step 2: Finish growing & writing truncated/sparse $MFT:$BITMAP if not already synced in-place */
    if (!mft_bm_synced_first) {
        if (mft_bm_need_step2) {
            bool fixed = (vol_bm_err == NTFS_OK) && grow_and_write_mft_bitmap_safe(ctx);
            if (!fixed) {
                mft_bm_err = NTFS_ERR_IO;
            }
            if (report_findings) {
                if (mft_orig_data_size < mft_expected_bytes) {
                    chkdsk_add_finding(ctx, 3, CHKDSK_SEV_ERROR, fixed, NTFS_MFT_MFT,
                                       "$MFT bitmap was truncated (%llu < %zu bytes).",
                                       (unsigned long long)mft_orig_data_size, mft_expected_bytes);
                }
                if (mft_struct_corrupt) {
                    chkdsk_add_finding(ctx, 3, CHKDSK_SEV_ERROR, fixed, NTFS_MFT_MFT,
                                       "$MFT bitmap has sparse/short allocation structure.");
                }
                if (mft_false_free > 0) {
                    chkdsk_add_finding(ctx, 3, CHKDSK_SEV_ERROR, fixed, NTFS_MFT_MFT,
                                       "$MFT bitmap had %llu allocated bit(s) marked free.",
                                       (unsigned long long)mft_false_free);
                }
                if (mft_false_alloc > 0) {
                    chkdsk_add_finding(ctx, 3, CHKDSK_SEV_MINOR, fixed, NTFS_MFT_MFT,
                                       "$MFT bitmap had %llu unused bit(s) marked allocated.",
                                       (unsigned long long)mft_false_alloc);
                }
            }
        } else {
            mft_bm_err = verify_and_sync_bitmap_attr(ctx, NTFS_MFT_MFT, NTFS_AT_BITMAP, "$MFT",
                                                     &ctx->mft_bitmap, NULL, false, report_findings);
        }
    }

    if (vol_bm_err != NTFS_OK || mft_bm_err != NTFS_OK) {
        if (ctx->vol->alloc != NULL) {
            ntfs_alloc_destroy(ctx->vol->alloc);
            ctx->vol->alloc = NULL;
        }
        ctx->unfixable_errors = true;
        return (vol_bm_err != NTFS_OK) ? vol_bm_err : mft_bm_err;
    }
    return NTFS_OK;
}

static bool reload_bitmap_from_attr(ntfs_volume_t *vol, ntfs_mft_no_t mft_no,
                                    uint32_t attr_type, chkdsk_bitmap_t *bm) {
    ntfs_attr_handle_t bm_attr;
    if (ntfs_attr_open(vol, mft_no, attr_type, NULL, 0, &bm_attr) != NTFS_OK) {
        return false;
    }
    if (bm_attr.data_size < bm->nbytes) {
        ntfs_attr_close(&bm_attr);
        return false;
    }
    uint8_t *tmp = (uint8_t *)malloc(bm->nbytes > 0 ? bm->nbytes : 1u);
    if (tmp == NULL) {
        ntfs_attr_close(&bm_attr);
        return false;
    }
    size_t got = 0;
    bool ok = (bm->nbytes == 0) ||
              (ntfs_attr_pread(&bm_attr, tmp, bm->nbytes, 0, &got) == NTFS_OK && got == bm->nbytes);
    if (ok && bm->nbytes > 0) {
        memcpy(bm->bits, tmp, bm->nbytes);
    }
    free(tmp);
    ntfs_attr_close(&bm_attr);
    return ok;
}

ntfs_err_t chkdsk_post_stage3_system(chkdsk_ctx_t *ctx) {
    /* Re-discover $Extend children in case Stage 2 rebuilt a corrupt $Extend $I30 */
    (void)ntfs_extend_init(ctx->vol);

    /* 1. $UsnJrnl verification */
    if (ctx->vol->extend_usnjrnl_mft != 0 &&
        (ctx->vol->vol_info.flags & NTFS_VOL_DELETE_USN_UNDERWAY) == 0) {
        ntfs_attr_handle_t max_attr;
        if (ntfs_attr_open(ctx->vol, ctx->vol->extend_usnjrnl_mft, NTFS_AT_DATA,
                           k_max_utf16le, 4u, &max_attr) == NTFS_OK) {
            if (max_attr.data_size != 32ULL) {
                chkdsk_add_finding(ctx, 3, CHKDSK_SEV_ERROR, false, ctx->vol->extend_usnjrnl_mft,
                                   "$UsnJrnl:$Max size (%llu) != 32 bytes.",
                                   (unsigned long long)max_attr.data_size);
            }
            ntfs_attr_close(&max_attr);
        }

        ntfs_attr_handle_t j_attr;
        if (ntfs_attr_open(ctx->vol, ctx->vol->extend_usnjrnl_mft, NTFS_AT_DATA,
                           k_j_utf16le, 2u, &j_attr) == NTFS_OK) {
            if (ctx->max_usn_seen > 0 && j_attr.data_size < ctx->max_usn_seen) {
                chkdsk_add_finding(ctx, 3, CHKDSK_SEV_ERROR, false, ctx->vol->extend_usnjrnl_mft,
                                   "$UsnJrnl:$J data_size (%llu) < max USN seen in MFT (%llu).",
                                   (unsigned long long)j_attr.data_size,
                                   (unsigned long long)ctx->max_usn_seen);
            }
            ntfs_attr_close(&j_attr);
        }
    }

    /* 2. $Reparse ($R index) consistency */
    if (ctx->vol->extend_reparse_mft != 0) {
        for (ntfs_mft_no_t i = NTFS_FIRST_USER_MFT; i < ctx->total_mft_records; i++) {
            const chkdsk_frs_info_t *info = &ctx->frs_info[i];
            if (!info->in_use || !info->is_base || !info->has_reparse || info->reparse_tag == 0u) {
                continue;
            }
            uint8_t key[12];
            ntfs_put_le32(key + 0, info->reparse_tag);
            ntfs_put_le64(key + 4, NTFS_MAKE_MFT_REF(i, info->seq_no));
            uint8_t dummy[16];
            size_t dlen = 0;
            if (ntfs_view_index_lookup(ctx->vol, ctx->vol->extend_reparse_mft,
                                       k_r_utf16le, 2u, NTFS_COLLATION_NTOFS_ULONGS,
                                       key, sizeof(key), dummy, sizeof(dummy), &dlen) != NTFS_OK) {
                bool fixed = false;
                if (ctx->opts.fix) {
                    if (ntfs_extend_reparse_insert(ctx->vol, info->reparse_tag,
                                                   NTFS_MAKE_MFT_REF(i, info->seq_no)) == NTFS_OK) {
                        fixed = true;
                    }
                }
                chkdsk_add_finding(ctx, 3, CHKDSK_SEV_ERROR, fixed, i,
                                   "Missing $Extend\\$Reparse ($R) entry for FRS %llu (tag 0x%08x).",
                                   (unsigned long long)i, (unsigned)info->reparse_tag);
            }
        }
    }

    /* 3. $ObjId ($O index) consistency */
    if (ctx->vol->extend_objid_mft != 0) {
        for (ntfs_mft_no_t i = NTFS_FIRST_USER_MFT; i < ctx->total_mft_records; i++) {
            const chkdsk_frs_info_t *info = &ctx->frs_info[i];
            if (!info->in_use || !info->is_base || !info->has_objid) {
                continue;
            }
            uint8_t dummy[64];
            size_t dlen = 0;
            if (ntfs_view_index_lookup(ctx->vol, ctx->vol->extend_objid_mft,
                                       k_o_utf16le, 2u, NTFS_COLLATION_NTOFS_ULONGS,
                                       info->obj_id, 16u, dummy, sizeof(dummy), &dlen) != NTFS_OK) {
                bool fixed = false;
                if (ctx->opts.fix) {
                    uint8_t data[56];
                    memset(data, 0, sizeof(data));
                    ntfs_put_le64(data, NTFS_MAKE_MFT_REF(i, info->seq_no));
                    if (ntfs_view_index_insert(ctx->vol, ctx->vol->extend_objid_mft,
                                               k_o_utf16le, 2u, NTFS_COLLATION_NTOFS_ULONGS,
                                               info->obj_id, 16u, data, sizeof(data)) == NTFS_OK) {
                        fixed = true;
                    }
                }
                chkdsk_add_finding(ctx, 3, CHKDSK_SEV_MINOR, fixed, i,
                                   "Missing $Extend\\$ObjId ($O) entry for FRS %llu.",
                                   (unsigned long long)i);
            }
        }
    }

    /* 4. $Quota out-of-date marking if repairs modified files */
    if (ctx->opts.fix && ctx->vol->extend_quota_mft != 0 &&
        (ctx->errors_fixed || ctx->minor_issues_fixed)) {
        (void)ntfs_extend_quota_mark_out_of_date(ctx->vol);
    }

    /*
     * 5-6. In /F mode, Stage 1 already verified & synced both bitmaps and initialized vol->alloc;
     * Stages 2-3 may have allocated new clusters and spilled new extension FRSs via libntfs.
     * Reload on-disk bitmaps into ctx so we NEVER clobber Stage 2-3 allocations!
     * In RO mode, report bitmap mismatches now.
     */
    if (ctx->opts.fix) {
        if (ctx->vol->alloc != NULL) {
            ntfs_err_t ferr = ntfs_alloc_flush(ctx->vol->alloc);
            if (ferr != NTFS_OK) {
                chkdsk_add_finding(ctx, 3, CHKDSK_SEV_ERROR, false, NTFS_MFT_BITMAP,
                                   "Failed to flush Volume $Bitmap after Stage 3: %s",
                                   ntfs_strerror(ferr));
                return ferr;
            }
        }
        /*
         * Reload on-disk $Bitmap into ctx->vol_bitmap to pick up Stage 2-3 allocations,
         * while preserving live-file-only ownership on bad_bitmap clusters so /B can
         * cleanly free previously-bad non-live clusters without freeing live files.
         */
        chkdsk_bitmap_t disk_copy;
        bool reloaded = false;
        if (chkdsk_bitmap_init(&disk_copy, ctx->vol_bitmap.nbits) == NTFS_OK) {
            if (reload_bitmap_from_attr(ctx->vol, NTFS_MFT_BITMAP, NTFS_AT_DATA, &disk_copy)) {
                for (uint64_t c = 0; c < ctx->vol_bitmap.nbits; c++) {
                    if (!chkdsk_bitmap_get(&ctx->bad_bitmap, c)) {
                        if (chkdsk_bitmap_get(&disk_copy, c)) {
                            chkdsk_bitmap_set(&ctx->vol_bitmap, c);
                        } else {
                            chkdsk_bitmap_clear(&ctx->vol_bitmap, c);
                        }
                    }
                }
                reloaded = true;
            }
            chkdsk_bitmap_free(&disk_copy);
        }
        if (!reloaded) {
            chkdsk_add_finding(ctx, 3, CHKDSK_SEV_ERROR, false, NTFS_MFT_BITMAP,
                               "Failed to reload Volume $Bitmap after Stage 3.");
            return NTFS_ERR_IO;
        }
        (void)reload_bitmap_from_attr(ctx->vol, NTFS_MFT_MFT, NTFS_AT_BITMAP, &ctx->mft_bitmap);
    } else {
        (void)chkdsk_sync_bitmaps(ctx, true);
    }

    return NTFS_OK;
}

/* ==========================================================================
 * Stage 4 & Stage 5: Surface Scan & Bad Cluster Salvage (/R and /B)
 * ========================================================================== */

static bool alloc_one_free_cluster(chkdsk_ctx_t *ctx, uint64_t *cursor, ntfs_lcn_t *out_lcn) {
    uint64_t total = ctx->boot.total_clusters;
    uint64_t start = (*cursor >= 1 && *cursor < total) ? *cursor : 1ULL;
    for (int wrap = 0; wrap < 2; wrap++) {
        uint64_t lo = (wrap == 0) ? start : 1ULL;
        uint64_t hi = (wrap == 0) ? total : start;
        for (uint64_t c = lo; c < hi; c++) {
            if (!chkdsk_bitmap_get(&ctx->vol_bitmap, c) &&
                !chkdsk_bitmap_get(&ctx->bad_bitmap, c)) {
                chkdsk_bitmap_set(&ctx->vol_bitmap, c);
                *out_lcn = (ntfs_lcn_t)c;
                *cursor = c + 1ULL;
                return true;
            }
        }
    }
    return false;
}

static void salvage_cluster_sectors(chkdsk_ctx_t *ctx, ntfs_lcn_t bad_lcn, uint8_t *out_buf) {
    uint32_t clus_sz = ctx->boot.bytes_per_cluster;
    uint32_t sec_sz = ctx->boot.bytes_per_sector;
    memset(out_buf, 0, clus_sz);
    uint64_t base_off = (uint64_t)bad_lcn * (uint64_t)clus_sz;
    for (uint32_t off = 0; off < clus_sz; off += sec_sz) {
        if (ntfs_io_pread(ctx->active_io, out_buf + off, sec_sz, base_off + off) != NTFS_OK) {
            memset(out_buf + off, 0, sec_sz);
        }
    }
}

static ntfs_err_t find_nonres_extent_by_vcn(const uint8_t *frs, size_t frs_size,
                                            uint32_t attr_type, const uint8_t *aname,
                                            uint8_t aname_len, ntfs_vcn_t vcn,
                                            ntfs_attr_hdr_t *out_ah, size_t *out_aoff) {
    ntfs_attr_iter_t it;
    ntfs_err_t err = ntfs_attr_iter_init(frs, frs_size, &it);
    if (err != NTFS_OK) {
        return err;
    }
    ntfs_attr_hdr_t ah;
    size_t aoff = 0;
    while (ntfs_attr_iter_next(&it, &ah, &aoff) == NTFS_OK) {
        if (!ah.non_resident || ah.type != attr_type || ah.name_length != aname_len) {
            continue;
        }
        if (aname_len > 0) {
            if (aname == NULL || !ntfs_range_ok(ah.name_offset, (size_t)aname_len * 2u, ah.length)) {
                continue;
            }
            if (memcmp(frs + aoff + ah.name_offset, aname, (size_t)aname_len * 2u) != 0) {
                continue;
            }
        }
        if (ah.highest_vcn >= ah.lowest_vcn && vcn >= ah.lowest_vcn && vcn <= ah.highest_vcn) {
            *out_ah = ah;
            *out_aoff = aoff;
            return NTFS_OK;
        }
    }
    return NTFS_ERR_NOENT;
}

static ntfs_err_t replace_single_cluster_in_frs(chkdsk_ctx_t *ctx, ntfs_mft_no_t mft_no,
                                                uint32_t attr_type, const uint8_t *aname,
                                                uint8_t aname_len, ntfs_vcn_t vcn,
                                                ntfs_lcn_t new_lcn) {
    uint32_t frs_size = ctx->boot.mft_record_size;
    uint8_t *frs = (uint8_t *)malloc(frs_size);
    if (frs == NULL) {
        return NTFS_ERR_NOMEM;
    }
    ntfs_err_t err = ntfs_mft_read_record(ctx->vol, mft_no, frs);
    if (err != NTFS_OK) {
        free(frs);
        return err;
    }

    ntfs_attr_hdr_t ah;
    size_t aoff = 0;
    err = find_nonres_extent_by_vcn(frs, frs_size, attr_type, aname, aname_len, vcn, &ah, &aoff);
    if (err == NTFS_OK) {
        ntfs_runlist_t rl;
        ntfs_runlist_t rep;
        ntfs_runlist_init(&rl);
        ntfs_runlist_init(&rep);
        err = ntfs_runlist_decode(frs + aoff + ah.mapping_pairs_offset,
                                  ah.length - ah.mapping_pairs_offset,
                                  ah.lowest_vcn, ctx->boot.total_clusters, &rl);
        if (err == NTFS_OK) {
            err = ntfs_runlist_append(&rep, vcn, new_lcn, 1ULL);
        }
        if (err == NTFS_OK) {
            err = ntfs_runlist_merge(&rl, &rep);
        }
        if (err == NTFS_OK) {
            /* Shift runlist by lowest_vcn so ntfs_runlist_encode doesn't prepend a bogus hole on ext FRS */
            ntfs_runlist_t shifted;
            ntfs_runlist_init(&shifted);
            if (ah.lowest_vcn > 0 && rl.count > 0) {
                err = ntfs_runlist_reserve(&shifted, rl.count);
                for (size_t ri = 0; ri < rl.count && err == NTFS_OK; ri++) {
                    if (rl.runs[ri].vcn < ah.lowest_vcn) {
                        err = NTFS_ERR_CORRUPT;
                    } else {
                        err = ntfs_runlist_append(&shifted, rl.runs[ri].vcn - ah.lowest_vcn,
                                                  rl.runs[ri].lcn, rl.runs[ri].len);
                    }
                }
            }
            const ntfs_runlist_t *enc_rl = (ah.lowest_vcn > 0 && rl.count > 0) ? &shifted : &rl;
            size_t mp_len = 0;
            if (err == NTFS_OK) {
                err = ntfs_runlist_encode(enc_rl, 0, enc_rl->count, NULL, 0, &mp_len);
            }
            if (err == NTFS_OK) {
                uint32_t new_len = (uint32_t)NTFS_ALIGN8((size_t)ah.mapping_pairs_offset + mp_len);
                uint32_t old_len = ah.length;
                uint32_t used = ntfs_le32(frs + 0x18u);
                int64_t delta = (int64_t)new_len - (int64_t)old_len;
                if (used <= frs_size && aoff + old_len <= used &&
                    (int64_t)used + delta <= (int64_t)frs_size) {
                    memmove(frs + aoff + new_len, frs + aoff + old_len, used - (aoff + old_len));
                    if (delta < 0) {
                        memset(frs + used + delta, 0, (size_t)(-delta));
                    }
                    ntfs_put_le32(frs + aoff + 4u, new_len);
                    memset(frs + aoff + ah.mapping_pairs_offset, 0, new_len - ah.mapping_pairs_offset);
                    size_t w = 0;
                    err = ntfs_runlist_encode(enc_rl, 0, enc_rl->count,
                                              frs + aoff + ah.mapping_pairs_offset,
                                              new_len - ah.mapping_pairs_offset, &w);
                    if (err == NTFS_OK) {
                        ntfs_vcn_t new_hi = (rl.count == 0)
                                          ? (ah.lowest_vcn - 1)
                                          : (rl.runs[rl.count - 1].vcn + (ntfs_vcn_t)rl.runs[rl.count - 1].len - 1);
                        ntfs_put_sle64(frs + aoff + 0x18u, new_hi);
                        ntfs_put_le32(frs + 0x18u, (uint32_t)((int64_t)used + delta));
                        err = ntfs_mft_write_record(ctx->vol, mft_no, frs);
                        if (err == NTFS_OK && attr_type == NTFS_AT_INDEX_ALLOCATION &&
                            ctx->vol->indx_cache != NULL) {
                            ntfs_indx_cache_invalidate_all(ctx->vol->indx_cache);
                        }
                    }
                } else {
                    err = NTFS_ERR_NOSPC;
                }
            }
            ntfs_runlist_free(&shifted);
        }
        ntfs_runlist_free(&rep);
        ntfs_runlist_free(&rl);
    }

    free(frs);
    return err;
}

ntfs_err_t chkdsk_stage45(chkdsk_ctx_t *ctx) {
    if (!ctx->opts.recover && !ctx->opts.recheck_bad) {
        return NTFS_OK;
    }

    /* Flush & release vol->alloc before Stage 4/5 mutates $Bitmap directly */
    if (ctx->opts.fix && ctx->vol->alloc != NULL) {
        ntfs_err_t ferr = ntfs_alloc_flush(ctx->vol->alloc);
        if (ferr != NTFS_OK) {
            chkdsk_add_finding(ctx, 4, CHKDSK_SEV_ERROR, false, NTFS_MFT_BITMAP,
                               "Failed to flush Volume $Bitmap before Stage 4/5: %s",
                               ntfs_strerror(ferr));
            return ferr;
        }
        ntfs_alloc_destroy(ctx->vol->alloc);
        ctx->vol->alloc = NULL;
    }

    uint32_t clus_sz = ctx->boot.bytes_per_cluster;
    uint32_t frs_size = ctx->boot.mft_record_size;
    bool bitmap_dirty = false;

    /*
     * /B Pre-pass: clear existing $BadClus entries to re-evaluate all clusters.
     * Note: ONLY clear bad_bitmap (NOT vol_bitmap), so live file clusters are never freed!
     */
    if (ctx->opts.recheck_bad && ctx->opts.fix) {
        if (ntfs_badclus_clear_all(ctx->vol) == NTFS_OK) {
            for (uint64_t c = 0; c < ctx->boot.total_clusters; c++) {
                if (chkdsk_bitmap_get(&ctx->bad_bitmap, c)) {
                    chkdsk_bitmap_clear(&ctx->bad_bitmap, c);
                }
            }
            ctx->stat_bad_sectors_kb = 0;
            bitmap_dirty = true;
            chkdsk_report_progress(ctx, "Cleared previous bad cluster list (/B) for re-evaluation.");
        }
    }

    /* Stage 4: Looking for bad clusters in user file data (includes extension FRSs!) */
    chkdsk_report_stage(ctx, 4, "Looking for bad clusters in user file data");

    uint8_t *frs = (uint8_t *)malloc(frs_size);
    uint8_t *cbuf = (uint8_t *)malloc(clus_sz);
    uint8_t *vbuf = (uint8_t *)malloc(clus_sz);
    if (frs == NULL || cbuf == NULL || vbuf == NULL) {
        free(frs);
        free(cbuf);
        free(vbuf);
        return NTFS_ERR_NOMEM;
    }

    uint64_t alloc_cursor = 1ULL;

    for (ntfs_mft_no_t i = 0;
         i < ((ctx->vol->mft_record_count > 0) ? ctx->vol->mft_record_count : ctx->total_mft_records);
         i++) {
        if (ntfs_mft_read_record(ctx->vol, i, frs) != NTFS_OK) {
            continue;
        }
        ntfs_mft_hdr_t hdr;
        if (ntfs_mft_parse_hdr(frs, frs_size, &hdr) != NTFS_OK ||
            (hdr.flags & NTFS_MFT_REC_IN_USE) == 0) {
            continue;
        }
        ntfs_mft_no_t base_no = (hdr.base_mft_record != 0ULL)
                                    ? NTFS_MFT_NO(hdr.base_mft_record)
                                    : i;
        /* Skip $BadClus and $MFT/$MFTMirr/$Boot (plus their extensions) in Stage 4 relocation */
        if (base_no == NTFS_MFT_BADCLUS || base_no == NTFS_MFT_MFT ||
            base_no == NTFS_MFT_MFTMIRR || base_no == NTFS_MFT_BOOT) {
            continue;
        }
        ntfs_attr_iter_t it;
        if (ntfs_attr_iter_init(frs, frs_size, &it) != NTFS_OK) {
            continue;
        }
        ntfs_attr_hdr_t ah;
        size_t aoff = 0;
        while (ntfs_attr_iter_next(&it, &ah, &aoff) == NTFS_OK) {
            if (!ah.non_resident) {
                continue;
            }
            const uint8_t *aname = (ah.name_length > 0 &&
                                    ntfs_range_ok(ah.name_offset, (size_t)ah.name_length * 2u, ah.length))
                                 ? (frs + aoff + ah.name_offset) : NULL;
            ntfs_runlist_t rl;
            ntfs_runlist_init(&rl);
            if (ntfs_runlist_decode(frs + aoff + ah.mapping_pairs_offset,
                                    ah.length - ah.mapping_pairs_offset,
                                    ah.lowest_vcn, ctx->boot.total_clusters, &rl) == NTFS_OK) {
                for (size_t r = 0; r < rl.count; r++) {
                    if (rl.runs[r].lcn == NTFS_LCN_HOLE) {
                        continue;
                    }
                    for (uint64_t k = 0; k < rl.runs[r].len; k++) {
                        ntfs_lcn_t lcn = rl.runs[r].lcn + (ntfs_lcn_t)k;
                        ntfs_vcn_t vcn = rl.runs[r].vcn + (ntfs_vcn_t)k;
                        uint64_t disk_off = (uint64_t)lcn * (uint64_t)clus_sz;
                        if (ntfs_io_pread(ctx->active_io, cbuf, clus_sz, disk_off) != NTFS_OK) {
                            salvage_cluster_sectors(ctx, lcn, cbuf);
                            bool fixed = false;
                            if (ctx->opts.fix) {
                                /* Retry up to 16 candidate free clusters in case one is also bad */
                                for (int attempt = 0; attempt < 16 && !fixed; attempt++) {
                                    ntfs_lcn_t new_lcn = NTFS_LCN_HOLE;
                                    if (!alloc_one_free_cluster(ctx, &alloc_cursor, &new_lcn)) {
                                        break;
                                    }
                                    uint64_t new_off = (uint64_t)new_lcn * (uint64_t)clus_sz;
                                    if (ntfs_io_pwrite(ctx->active_io, cbuf, clus_sz, new_off) == NTFS_OK &&
                                        ntfs_io_pread(ctx->active_io, vbuf, clus_sz, new_off) == NTFS_OK &&
                                        memcmp(cbuf, vbuf, clus_sz) == 0) {
                                        if (replace_single_cluster_in_frs(ctx, i, ah.type, aname,
                                                                          ah.name_length, vcn, new_lcn) == NTFS_OK) {
                                            /* FRS now references new_lcn: ALWAYS flush vol_bitmap & stop retrying */
                                            bitmap_dirty = true;
                                            if (ntfs_badclus_mark(ctx->vol, lcn, 1ULL) == NTFS_OK) {
                                                chkdsk_bitmap_set(&ctx->bad_bitmap, (uint64_t)lcn);
                                                chkdsk_bitmap_clear(&ctx->vol_bitmap, (uint64_t)lcn);
                                                fixed = true;
                                            }
                                            break;
                                        } else {
                                            chkdsk_bitmap_clear(&ctx->vol_bitmap, (uint64_t)new_lcn);
                                            break;
                                        }
                                    } else {
                                        /* Candidate cluster itself failed write/verify: mark it bad and retry */
                                        (void)ntfs_badclus_mark(ctx->vol, new_lcn, 1ULL);
                                        chkdsk_bitmap_set(&ctx->bad_bitmap, (uint64_t)new_lcn);
                                        chkdsk_bitmap_clear(&ctx->vol_bitmap, (uint64_t)new_lcn);
                                        bitmap_dirty = true;
                                    }
                                }
                            }
                            ctx->stat_bad_clusters_found++;
                            ctx->stat_bad_sectors_kb += clus_sz / 1024ULL;
                            chkdsk_add_finding(ctx, 4, CHKDSK_SEV_ERROR, fixed, i,
                                               "Bad cluster LCN %lld in FRS %llu; %s.",
                                               (long long)lcn, (unsigned long long)i,
                                               fixed ? "salvaged and relocated" : "cannot relocate");
                        }
                    }
                }
            }
            ntfs_runlist_free(&rl);
        }
    }

    free(frs);
    free(vbuf);

    /* Stage 5: Looking for bad, free clusters */
    chkdsk_report_stage(ctx, 5, "Looking for bad, free clusters");

    uint64_t chunk_clusters = (1024u * 1024u) / clus_sz;
    if (chunk_clusters == 0) {
        chunk_clusters = 1;
    }
    uint8_t *chunk_buf = (uint8_t *)malloc((size_t)(chunk_clusters * clus_sz));

    uint64_t c = 0;
    while (c < ctx->boot.total_clusters) {
        if (chkdsk_bitmap_get(&ctx->vol_bitmap, c) || chkdsk_bitmap_get(&ctx->bad_bitmap, c)) {
            c++;
            continue;
        }
        uint64_t run = 0;
        while (c + run < ctx->boot.total_clusters && run < chunk_clusters &&
               !chkdsk_bitmap_get(&ctx->vol_bitmap, c + run) &&
               !chkdsk_bitmap_get(&ctx->bad_bitmap, c + run)) {
            run++;
        }

        uint64_t off = c * (uint64_t)clus_sz;
        size_t len = (size_t)(run * (uint64_t)clus_sz);
        if (chunk_buf != NULL && ntfs_io_pread(ctx->active_io, chunk_buf, len, off) == NTFS_OK) {
            c += run;
            continue;
        }

        for (uint64_t k = 0; k < run; k++) {
            uint64_t cur = c + k;
            if (ntfs_io_pread(ctx->active_io, cbuf, clus_sz, cur * (uint64_t)clus_sz) != NTFS_OK) {
                bool fixed = false;
                if (ctx->opts.fix) {
                    if (ntfs_badclus_mark(ctx->vol, (ntfs_lcn_t)cur, 1ULL) == NTFS_OK) {
                        chkdsk_bitmap_set(&ctx->bad_bitmap, cur);
                        bitmap_dirty = true;
                        fixed = true;
                    }
                }
                ctx->stat_bad_clusters_found++;
                ctx->stat_bad_sectors_kb += clus_sz / 1024ULL;
                chkdsk_add_finding(ctx, 5, CHKDSK_SEV_ERROR, fixed, NTFS_MFT_BADCLUS,
                                   "Adding bad free cluster LCN %llu to $BadClus.",
                                   (unsigned long long)cur);
            }
        }
        c += run;
    }

    free(chunk_buf);
    free(cbuf);

    if (bitmap_dirty && ctx->opts.fix) {
        ntfs_err_t bm_err = verify_and_sync_bitmap_attr(ctx, NTFS_MFT_BITMAP, NTFS_AT_DATA,
                                                        "Volume $Bitmap", &ctx->vol_bitmap,
                                                        &ctx->bad_bitmap, true, false);
        if (bm_err != NTFS_OK) {
            chkdsk_add_finding(ctx, 5, CHKDSK_SEV_ERROR, false, NTFS_MFT_BITMAP,
                               "Failed to sync Volume $Bitmap after bad-cluster scan: %s",
                               ntfs_strerror(bm_err));
            return bm_err;
        }
    }

    return NTFS_OK;
}

/* ==========================================================================
 * Finalization Sequence (§3.5.4)
 * ========================================================================== */

ntfs_err_t chkdsk_finalize(chkdsk_ctx_t *ctx) {
    if (!ctx->opts.fix || ctx->vol == NULL) {
        return NTFS_OK;
    }

    bool flush_ok = true;

    /* 1. Flush metadata caches */
    if (ctx->vol->mft_cache != NULL && ntfs_mft_cache_flush_all(ctx->vol->mft_cache) != NTFS_OK) {
        flush_ok = false;
    }
    if (ctx->vol->indx_cache != NULL && ntfs_indx_cache_flush_all(ctx->vol->indx_cache) != NTFS_OK) {
        flush_ok = false;
    }

    /* 2. Reset / resize $LogFile (ensure vol->alloc is initialized from current $Bitmap first) */
    if (ctx->vol->alloc == NULL) {
        if (ntfs_alloc_init(ctx->vol, ctx->vol->opts.mft_zone_tier, &ctx->vol->alloc) != NTFS_OK) {
            flush_ok = false;
        }
    }
    uint64_t new_log_bytes = 0;
    if (ctx->opts.has_log_size) {
        if (ctx->opts.log_size_kib < 2048ULL) {
            chkdsk_add_finding(ctx, 5, CHKDSK_SEV_INFO, false, NTFS_MFT_LOGFILE,
                               "Specified /L:%llu KiB is below minimum 2048 KiB; keeping existing $LogFile size.",
                               (unsigned long long)ctx->opts.log_size_kib);
        } else {
            new_log_bytes = ctx->opts.log_size_kib * 1024ULL;
        }
    }
    ntfs_err_t jerr = ntfs_journal_reset(ctx->vol, new_log_bytes);
    if (jerr == NTFS_OK && new_log_bytes > 0) {
        ctx->stat_logfile_kb = new_log_bytes / 1024ULL;
    } else if (jerr != NTFS_OK) {
        flush_ok = false;
    }

    /* 3. Flush allocator ($Bitmap) AFTER $LogFile reset/resize */
    if (ctx->vol->alloc != NULL && ntfs_alloc_flush(ctx->vol->alloc) != NTFS_OK) {
        flush_ok = false;
    }

    /* 4. Re-synchronize $MFTMirr and backup boot sector */
    if (ntfs_mft_sync_mirror(ctx->vol) != NTFS_OK) {
        flush_ok = false;
    }
    if (ntfs_boot_sync_backup(ctx->active_io, &ctx->boot) != NTFS_OK) {
        flush_ok = false;
    }

    /* 5. Update $Volume flags: ONLY clear VOLUME_IS_DIRTY if no unfixable errors and all flushes succeeded! */
    {
        uint32_t frs_size = ctx->boot.mft_record_size;
        uint8_t *frs = (uint8_t *)malloc(frs_size);
        if (frs != NULL && ntfs_mft_read_record(ctx->vol, NTFS_MFT_VOLUME, frs) == NTFS_OK) {
            ntfs_attr_hdr_t ah;
            size_t aoff = 0;
            if (ntfs_frs_find_attr(frs, frs_size, NTFS_AT_VOLUME_INFORMATION, NULL, 0, &ah, &aoff) == NTFS_OK &&
                !ah.non_resident && ah.value_length >= 12u) {
                ntfs_vol_info_t vi;
                if (ntfs_vol_info_parse(frs + aoff + ah.value_offset, ah.value_length, &vi) == NTFS_OK) {
                    vi.flags &= (uint16_t)(~NTFS_VOL_CHKDSK_UNDERWAY);
                    if (!ctx->unfixable_errors && flush_ok && jerr == NTFS_OK) {
                        vi.flags &= (uint16_t)(~(NTFS_VOL_IS_DIRTY | NTFS_VOL_RESIZE_LOG_FILE));
                    }
                    if (ctx->errors_fixed || ctx->minor_issues_fixed) {
                        vi.flags |= NTFS_VOL_MODIFIED_BY_CHKDSK;
                    }
                    if (ntfs_vol_info_serialize(&vi, frs + aoff + ah.value_offset, ah.value_length) == NTFS_OK) {
                        if (ntfs_mft_write_record(ctx->vol, NTFS_MFT_VOLUME, frs) != NTFS_OK) {
                            flush_ok = false;
                        } else {
                            ctx->vol->vol_info = vi;
                        }
                    }
                }
            }
        }
        free(frs);
    }

    /* Re-sync $MFTMirr after $Volume update */
    if (ntfs_mft_sync_mirror(ctx->vol) != NTFS_OK) {
        flush_ok = false;
    }

    /* 6. Flush underlying device */
    if (ntfs_io_sync(ctx->active_io) != NTFS_OK) {
        flush_ok = false;
    }
    return flush_ok ? NTFS_OK : NTFS_ERR_IO;
}
