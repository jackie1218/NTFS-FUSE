#include "chkdsk.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* ==========================================================================
 * Security ID Refcount Table Helpers
 * ========================================================================== */

ntfs_err_t chkdsk_secid_add_ref(chkdsk_ctx_t *ctx, uint32_t security_id) {
    for (size_t i = 0; i < ctx->secid_ref_count; i++) {
        if (ctx->secid_refs[i].security_id == security_id) {
            ctx->secid_refs[i].ref_count++;
            return NTFS_OK;
        }
    }
    if (ctx->secid_ref_count == ctx->secid_ref_cap) {
        size_t new_cap = (ctx->secid_ref_cap == 0) ? 64u : ctx->secid_ref_cap * 2u;
        chkdsk_secid_ref_t *tmp = (chkdsk_secid_ref_t *)realloc(
            ctx->secid_refs, new_cap * sizeof(*tmp));
        if (tmp == NULL) {
            return NTFS_ERR_NOMEM;
        }
        ctx->secid_refs = tmp;
        ctx->secid_ref_cap = new_cap;
    }
    ctx->secid_refs[ctx->secid_ref_count].security_id = security_id;
    ctx->secid_refs[ctx->secid_ref_count].ref_count = 1;
    ctx->secid_ref_count++;
    return NTFS_OK;
}

uint64_t chkdsk_secid_get_ref(const chkdsk_ctx_t *ctx, uint32_t security_id) {
    for (size_t i = 0; i < ctx->secid_ref_count; i++) {
        if (ctx->secid_refs[i].security_id == security_id) {
            return ctx->secid_refs[i].ref_count;
        }
    }
    return 0;
}

/* ==========================================================================
 * Raw MFT Record Read (bypasses cache & unfixup so Stage 1 inspects raw USA)
 * ========================================================================== */

static ntfs_err_t read_raw_mft_record(chkdsk_ctx_t *ctx, ntfs_mft_no_t mft_no,
                                      uint8_t *out_buf) {
    uint32_t frs_size = ctx->boot.mft_record_size;
    uint32_t clus_size = ctx->boot.bytes_per_cluster;
    uint64_t byte_off = 0;
    if (!ntfs_mul_u64(mft_no, frs_size, &byte_off)) {
        return NTFS_ERR_OVERFLOW;
    }

    size_t done = 0;
    while (done < frs_size) {
        uint64_t cur = byte_off + done;
        ntfs_vcn_t vcn = (ntfs_vcn_t)(cur / clus_size);
        uint64_t in_clus = cur % clus_size;
        ntfs_lcn_t lcn = NTFS_LCN_HOLE;
        uint64_t contig = 0;
        ntfs_err_t err = ntfs_runlist_vcn_to_lcn(&ctx->vol->mft_runlist, vcn, &lcn, &contig);
        if (err != NTFS_OK || lcn == NTFS_LCN_HOLE) {
            return NTFS_ERR_CORRUPT;
        }
        size_t chunk = frs_size - done;
        uint64_t avail = clus_size - in_clus;
        if ((uint64_t)chunk > avail) {
            chunk = (size_t)avail;
        }
        uint64_t disk_off = 0;
        if (!ntfs_mul_u64((uint64_t)lcn, clus_size, &disk_off) ||
            !ntfs_add_u64(disk_off, in_clus, &disk_off)) {
            return NTFS_ERR_OVERFLOW;
        }
        err = ntfs_io_pread(ctx->active_io, out_buf + done, chunk, disk_off);
        if (err != NTFS_OK) {
            return err;
        }
        done += chunk;
    }
    return NTFS_OK;
}

static bool is_valid_attr_type(uint32_t type) {
    switch (type) {
    case NTFS_AT_STANDARD_INFORMATION:
    case NTFS_AT_ATTRIBUTE_LIST:
    case NTFS_AT_FILE_NAME:
    case NTFS_AT_OBJECT_ID:
    case NTFS_AT_SECURITY_DESCRIPTOR:
    case NTFS_AT_VOLUME_NAME:
    case NTFS_AT_VOLUME_INFORMATION:
    case NTFS_AT_DATA:
    case NTFS_AT_INDEX_ROOT:
    case NTFS_AT_INDEX_ALLOCATION:
    case NTFS_AT_BITMAP:
    case NTFS_AT_REPARSE_POINT:
    case NTFS_AT_EA_INFORMATION:
    case NTFS_AT_EA:
    case NTFS_AT_PROPERTY_SET:
    case NTFS_AT_LOGGED_UTILITY_STREAM:
        return true;
    default:
        return false;
    }
}

static bool is_utf16le_i30(const uint8_t *name, uint8_t name_len) {
    static const uint8_t k_i30[8] = {'$', 0, 'I', 0, '3', 0, '0', 0};
    return name_len == 4u && memcmp(name, k_i30, 8u) == 0;
}

static bool is_utf16le_bad(const uint8_t *name, uint8_t name_len) {
    static const uint8_t k_bad[8] = {'$', 0, 'B', 0, 'a', 0, 'd', 0};
    return name_len == 4u && memcmp(name, k_bad, 8u) == 0;
}

static ntfs_err_t record_crosslink(chkdsk_ctx_t *ctx, ntfs_lcn_t lcn, uint64_t len,
                                   ntfs_mft_no_t owner_frs, uint32_t attr_type,
                                   const uint8_t *name, uint8_t name_len,
                                   ntfs_vcn_t vcn) {
    if (ctx->crosslink_count == ctx->crosslink_cap) {
        size_t new_cap = (ctx->crosslink_cap == 0) ? 16u : ctx->crosslink_cap * 2u;
        chkdsk_crosslink_t *tmp = (chkdsk_crosslink_t *)realloc(
            ctx->crosslinks, new_cap * sizeof(*tmp));
        if (tmp == NULL) {
            return NTFS_ERR_NOMEM;
        }
        ctx->crosslinks = tmp;
        ctx->crosslink_cap = new_cap;
    }
    chkdsk_crosslink_t *cl = &ctx->crosslinks[ctx->crosslink_count++];
    memset(cl, 0, sizeof(*cl));
    cl->lcn = lcn;
    cl->len = len;
    cl->owner_frs = owner_frs;
    cl->attr_type = attr_type;
    cl->attr_name_len = name_len;
    if (name != NULL && name_len > 0) {
        size_t copy_bytes = (size_t)name_len * 2u;
        if (copy_bytes > sizeof(cl->attr_name)) {
            copy_bytes = sizeof(cl->attr_name);
            cl->attr_name_len = (uint8_t)(copy_bytes / 2u);
        }
        memcpy(cl->attr_name, name, copy_bytes);
    }
    cl->vcn = vcn;
    cl->resolved = false;
    return NTFS_OK;
}

/* Sort attributes inside an unfixed-up FRS in non-decreasing type order */
static bool sort_frs_attributes(uint8_t *frs, size_t frs_size, uint16_t attrs_off) {
    typedef struct attr_slice {
        uint32_t type;
        size_t   off;
        size_t   len;
    } attr_slice_t;

    attr_slice_t slices[128];
    size_t count = 0;
    size_t off = attrs_off;
    bool unsorted = false;

    while (off + 4u <= frs_size && count < 128u) {
        uint32_t type = ntfs_le32(frs + off);
        if (type == NTFS_AT_END) {
            break;
        }
        if (off + 8u > frs_size) {
            break;
        }
        uint32_t alen = ntfs_le32(frs + off + 4u);
        if (alen < 16u || (alen & 7u) != 0 || off + alen > frs_size - 4u) {
            break;
        }
        if (count > 0 && type < slices[count - 1].type) {
            unsorted = true;
        }
        slices[count].type = type;
        slices[count].off = off;
        slices[count].len = alen;
        count++;
        off += alen;
    }

    if (!unsorted || count <= 1u) {
        return false;
    }

    /* Stable insertion sort by type */
    for (size_t i = 1; i < count; i++) {
        attr_slice_t key = slices[i];
        size_t j = i;
        while (j > 0 && slices[j - 1].type > key.type) {
            slices[j] = slices[j - 1];
            j--;
        }
        slices[j] = key;
    }

    uint8_t *tmp = (uint8_t *)malloc(frs_size);
    if (tmp == NULL) {
        return false;
    }
    memcpy(tmp, frs, attrs_off);
    size_t woff = attrs_off;
    for (size_t i = 0; i < count; i++) {
        memcpy(tmp + woff, frs + slices[i].off, slices[i].len);
        woff += slices[i].len;
    }
    ntfs_put_le32(tmp + woff, NTFS_AT_END);
    memset(tmp + woff + 4u, 0, frs_size - (woff + 4u));
    uint32_t new_used = (uint32_t)NTFS_ALIGN8(woff + 4u);
    if (new_used > frs_size) {
        new_used = (uint32_t)frs_size;
    }
    ntfs_put_le32(tmp + 0x18u, new_used);
    memcpy(frs, tmp, frs_size);
    free(tmp);
    return true;
}

/* Allocate a contiguous run of `count` free clusters from ground-truth bitmaps */
static bool alloc_free_clusters_from_ground_truth(chkdsk_ctx_t *ctx, uint64_t count,
                                                  ntfs_lcn_t *out_lcn) {
    uint64_t total = ctx->boot.total_clusters;
    uint64_t run_start = 0;
    uint64_t run_len = 0;

    for (uint64_t c = 1; c < total; c++) {
        if (!chkdsk_bitmap_get(&ctx->vol_bitmap, c) &&
            !chkdsk_bitmap_get(&ctx->bad_bitmap, c)) {
            if (run_len == 0) {
                run_start = c;
            }
            run_len++;
            if (run_len == count) {
                for (uint64_t k = 0; k < count; k++) {
                    chkdsk_bitmap_set(&ctx->vol_bitmap, run_start + k);
                }
                *out_lcn = (ntfs_lcn_t)run_start;
                return true;
            }
        } else {
            run_len = 0;
        }
    }
    return false;
}

/* Update a non-resident attribute's runlist inside an FRS in-place */
static ntfs_err_t rewrite_frs_attr_runlist(uint8_t *frs, size_t frs_size,
                                           size_t attr_off,
                                           const ntfs_runlist_t *rl) {
    ntfs_attr_hdr_t ah;
    ntfs_err_t err = ntfs_attr_parse_hdr(frs + attr_off, frs_size - attr_off, &ah);
    if (err != NTFS_OK || !ah.non_resident) {
        return NTFS_ERR_CORRUPT;
    }

    size_t mp_len = 0;
    err = ntfs_runlist_encode(rl, 0, rl->count, NULL, 0, &mp_len);
    if (err != NTFS_OK) {
        return err;
    }

    uint32_t new_attr_len = (uint32_t)NTFS_ALIGN8((size_t)ah.mapping_pairs_offset + mp_len);
    uint32_t old_attr_len = ah.length;
    uint32_t bytes_in_use = ntfs_le32(frs + 0x18u);
    if (bytes_in_use > frs_size || attr_off + old_attr_len > bytes_in_use) {
        return NTFS_ERR_CORRUPT;
    }

    int64_t delta = (int64_t)new_attr_len - (int64_t)old_attr_len;
    if ((int64_t)bytes_in_use + delta > (int64_t)frs_size) {
        return NTFS_ERR_NOSPC;
    }

    /* Shift trailing attributes */
    size_t tail_off = attr_off + old_attr_len;
    size_t tail_len = bytes_in_use - tail_off;
    memmove(frs + attr_off + new_attr_len, frs + tail_off, tail_len);
    if (delta < 0) {
        memset(frs + bytes_in_use + delta, 0, (size_t)(-delta));
    }

    /* Update attribute length, mapping pairs, highest_vcn, and FRS bytes_in_use */
    ntfs_put_le32(frs + attr_off + 4u, new_attr_len);
    memset(frs + attr_off + ah.mapping_pairs_offset, 0, new_attr_len - ah.mapping_pairs_offset);
    size_t written = 0;
    err = ntfs_runlist_encode(rl, 0, rl->count,
                              frs + attr_off + ah.mapping_pairs_offset,
                              new_attr_len - ah.mapping_pairs_offset, &written);
    if (err != NTFS_OK) {
        return err;
    }

    uint64_t total_clus = ntfs_runlist_total_clusters(rl);
    ntfs_vcn_t new_highest = (total_clus == 0) ? -1 : (ah.lowest_vcn + (ntfs_vcn_t)total_clus - 1);
    ntfs_put_sle64(frs + attr_off + 0x18u, new_highest);

    uint32_t new_used = (uint32_t)((int64_t)bytes_in_use + delta);
    ntfs_put_le32(frs + 0x18u, new_used);
    return NTFS_OK;
}

static ntfs_err_t resolve_crosslinks(chkdsk_ctx_t *ctx) {
    if (ctx->crosslink_count == 0) {
        return NTFS_OK;
    }

    uint32_t frs_size = ctx->boot.mft_record_size;
    uint32_t clus_size = ctx->boot.bytes_per_cluster;
    if (frs_size < NTFS_MFT_HDR_MIN_SIZE) {
        return NTFS_ERR_CORRUPT;
    }
    uint8_t *frs = (uint8_t *)calloc(1, frs_size);
    if (frs == NULL) {
        return NTFS_ERR_NOMEM;
    }

    for (size_t i = 0; i < ctx->crosslink_count; i++) {
        chkdsk_crosslink_t *cl = &ctx->crosslinks[i];
        if (!ctx->opts.fix) {
            chkdsk_add_finding(ctx, 1, CHKDSK_SEV_ERROR, false, cl->owner_frs,
                               "Cross-linked clusters [%lld..%lld) in FRS %llu (read-only: not resolved).",
                               (long long)cl->lcn, (long long)(cl->lcn + (ntfs_lcn_t)cl->len),
                               (unsigned long long)cl->owner_frs);
            continue;
        }

        ntfs_lcn_t new_lcn = NTFS_LCN_HOLE;
        bool has_space = alloc_free_clusters_from_ground_truth(ctx, cl->len, &new_lcn);
        bool resolved = false;

        if (has_space) {
            /* Copy-on-resolve: copy exact cluster bytes to new_lcn BEFORE remapping (§4.3 step 2) */
            size_t copy_bytes = (size_t)(cl->len * (uint64_t)clus_size);
            uint8_t *buf = (uint8_t *)malloc(copy_bytes);
            uint8_t *verify = (uint8_t *)malloc(copy_bytes);
            if (buf != NULL && verify != NULL) {
                uint64_t src_off = (uint64_t)cl->lcn * (uint64_t)clus_size;
                uint64_t dst_off = (uint64_t)new_lcn * (uint64_t)clus_size;
                if (ntfs_io_pread(ctx->active_io, buf, copy_bytes, src_off) == NTFS_OK &&
                    ntfs_io_pwrite(ctx->active_io, buf, copy_bytes, dst_off) == NTFS_OK &&
                    ntfs_io_pread(ctx->active_io, verify, copy_bytes, dst_off) == NTFS_OK &&
                    memcmp(buf, verify, copy_bytes) == 0) {
                    /* Remap secondary claimant's attribute */
                    if (ntfs_mft_read_record(ctx->vol, cl->owner_frs, frs) == NTFS_OK) {
                        ntfs_attr_hdr_t ah;
                        size_t aoff = 0;
                        if (ntfs_frs_find_attr(frs, frs_size, cl->attr_type,
                                               cl->attr_name_len > 0 ? cl->attr_name : NULL,
                                               cl->attr_name_len, &ah, &aoff) == NTFS_OK &&
                            ah.non_resident) {
                            ntfs_runlist_t rl;
                            ntfs_runlist_init(&rl);
                            if (ntfs_runlist_decode(frs + aoff + ah.mapping_pairs_offset,
                                                    ah.length - ah.mapping_pairs_offset,
                                                    ah.lowest_vcn, ctx->boot.total_clusters,
                                                    &rl) == NTFS_OK) {
                                /* Build updated runlist replacing [cl->vcn, cl->vcn + cl->len) */
                                ntfs_runlist_t replacement;
                                ntfs_runlist_init(&replacement);
                                if (ntfs_runlist_append(&replacement, cl->vcn, new_lcn, cl->len) == NTFS_OK &&
                                    ntfs_runlist_merge(&rl, &replacement) == NTFS_OK &&
                                    rewrite_frs_attr_runlist(frs, frs_size, aoff, &rl) == NTFS_OK &&
                                    ntfs_mft_write_record(ctx->vol, cl->owner_frs, frs) == NTFS_OK) {
                                    resolved = true;
                                    cl->resolved = true;
                                    ctx->stat_crosslinks_resolved++;
                                }
                                ntfs_runlist_free(&replacement);
                            }
                            ntfs_runlist_free(&rl);
                        }
                    }
                }
            }
            free(buf);
            free(verify);

            if (!resolved) {
                /* Roll back tentatively reserved clusters in ground-truth vol_bitmap */
                for (uint64_t k = 0; k < cl->len; k++) {
                    chkdsk_bitmap_clear(&ctx->vol_bitmap, (uint64_t)new_lcn + k);
                }
                chkdsk_add_finding(ctx, 1, CHKDSK_SEV_ERROR, false, cl->owner_frs,
                                   "Failed to duplicate/remap cross-linked clusters [%lld..%lld) in FRS %llu.",
                                   (long long)cl->lcn, (long long)(cl->lcn + (ntfs_lcn_t)cl->len),
                                   (unsigned long long)cl->owner_frs);
            } else {
                chkdsk_add_finding(ctx, 1, CHKDSK_SEV_ERROR, true, cl->owner_frs,
                                   "Cross-linked clusters [%lld..%lld) in FRS %llu duplicated to LCN %lld (zero data loss).",
                                   (long long)cl->lcn, (long long)(cl->lcn + (ntfs_lcn_t)cl->len),
                                   (unsigned long long)cl->owner_frs, (long long)new_lcn);
            }
        } else {
            /* Disk-full fallback: truncate secondary claimant at cross-linked VCN */
            if (ntfs_mft_read_record(ctx->vol, cl->owner_frs, frs) == NTFS_OK) {
                ntfs_attr_hdr_t ah;
                size_t aoff = 0;
                if (ntfs_frs_find_attr(frs, frs_size, cl->attr_type,
                                       cl->attr_name_len > 0 ? cl->attr_name : NULL,
                                       cl->attr_name_len, &ah, &aoff) == NTFS_OK &&
                    ah.non_resident) {
                    ntfs_runlist_t rl;
                    ntfs_runlist_init(&rl);
                    if (ntfs_runlist_decode(frs + aoff + ah.mapping_pairs_offset,
                                            ah.length - ah.mapping_pairs_offset,
                                            ah.lowest_vcn, ctx->boot.total_clusters,
                                            &rl) == NTFS_OK) {
                        uint64_t new_total_vcns = (cl->vcn > 0) ? (uint64_t)cl->vcn : 0ULL;
                        if (ntfs_runlist_truncate(&rl, new_total_vcns) == NTFS_OK &&
                            rewrite_frs_attr_runlist(frs, frs_size, aoff, &rl) == NTFS_OK) {
                            if (ah.lowest_vcn == 0) {
                                uint64_t new_alloc = new_total_vcns * (uint64_t)clus_size;
                                ntfs_put_le64(frs + aoff + 0x28u, new_alloc);
                                if (ah.data_size > new_alloc) {
                                    ntfs_put_le64(frs + aoff + 0x30u, new_alloc);
                                }
                                if (ah.initialized_size > new_alloc) {
                                    ntfs_put_le64(frs + aoff + 0x38u, new_alloc);
                                }
                            }
                            if (ntfs_mft_write_record(ctx->vol, cl->owner_frs, frs) == NTFS_OK) {
                                resolved = true;
                                cl->resolved = true;
                            }
                        }
                    }
                    ntfs_runlist_free(&rl);
                }
            }
            chkdsk_add_finding(ctx, 1, CHKDSK_SEV_ERROR, resolved, cl->owner_frs,
                               "Insufficient free space to duplicate cross-linked clusters in FRS %llu; truncated at VCN %lld.",
                               (unsigned long long)cl->owner_frs, (long long)cl->vcn);
        }
    }

    free(frs);
    return NTFS_OK;
}

ntfs_err_t chkdsk_stage1(chkdsk_ctx_t *ctx) {
    chkdsk_report_stage(ctx, 1, "Examining basic file system structure");

    ctx->total_mft_records = ctx->vol->mft_record_count;
    if (ctx->total_mft_records < 16ULL) {
        chkdsk_add_finding(ctx, 1, CHKDSK_SEV_FATAL, false, 0,
                           "$MFT contains fewer than 16 records (%llu).",
                           (unsigned long long)ctx->total_mft_records);
        return NTFS_ERR_CORRUPT;
    }

    ctx->frs_info = (chkdsk_frs_info_t *)calloc((size_t)ctx->total_mft_records,
                                                sizeof(chkdsk_frs_info_t));
    if (ctx->frs_info == NULL) {
        return NTFS_ERR_NOMEM;
    }

    ntfs_err_t err = chkdsk_bitmap_init(&ctx->mft_bitmap, ctx->total_mft_records);
    if (err != NTFS_OK) {
        return err;
    }
    err = chkdsk_bitmap_init(&ctx->vol_bitmap, ctx->boot.total_clusters);
    if (err != NTFS_OK) {
        return err;
    }
    err = chkdsk_bitmap_init(&ctx->bad_bitmap, ctx->boot.total_clusters);
    if (err != NTFS_OK) {
        return err;
    }

    uint32_t frs_size = ctx->boot.mft_record_size;
    uint32_t clus_size = ctx->boot.bytes_per_cluster;
    if (frs_size < NTFS_MFT_HDR_MIN_SIZE) {
        return NTFS_ERR_CORRUPT;
    }
    uint8_t *frs = (uint8_t *)calloc(1, frs_size);
    if (frs == NULL) {
        return NTFS_ERR_NOMEM;
    }

    for (ntfs_mft_no_t i = 0; i < ctx->total_mft_records; i++) {
        chkdsk_frs_info_t *info = &ctx->frs_info[i];
        err = read_raw_mft_record(ctx, i, frs);
        if (err != NTFS_OK) {
            info->corrupt = true;
            chkdsk_add_finding(ctx, 1, (i < 16u) ? CHKDSK_SEV_FATAL : CHKDSK_SEV_ERROR,
                               false, i, "Unreadable MFT record %llu: %s",
                               (unsigned long long)i, ntfs_strerror(err));
            continue;
        }

        uint32_t magic = ntfs_le32(frs);
        if (magic == 0u) {
            /* Never-used zeroed MFT slot */
            continue;
        }

        bool usa_ok = false;
        if (magic == NTFS_MFT_MAGIC_FILE) {
            usa_ok = (ntfs_usa_unfixup(frs, frs_size, NTFS_MFT_HDR_MIN_SIZE, NULL) == NTFS_OK);
        }

        if (magic != NTFS_MFT_MAGIC_FILE || !usa_ok) {
            info->corrupt = true;
            bool fixed = false;
            if (i >= NTFS_FIRST_USER_MFT && ctx->opts.fix) {
                if (ntfs_mft_init_record(frs, frs_size, i, 1u, 0u, 0ULL) == NTFS_OK) {
                    ntfs_put_le16(frs + 0x16u, 0u); /* Clear NTFS_MFT_REC_IN_USE */
                    if (ntfs_mft_write_record(ctx->vol, i, frs) == NTFS_OK) {
                        fixed = true;
                    }
                }
            }
            chkdsk_add_finding(ctx, 1, (i < 16u) ? CHKDSK_SEV_FATAL : CHKDSK_SEV_ERROR,
                               fixed, i,
                               "Corrupt FRS %llu (%s); %s.",
                               (unsigned long long)i,
                               (magic == NTFS_MFT_MAGIC_BAAD) ? "BAAD magic" : "invalid magic/USA fixup",
                               fixed ? "marked unused" : "cannot be used");
            continue;
        }

        ntfs_mft_hdr_t hdr;
        err = ntfs_mft_parse_hdr(frs, frs_size, &hdr);
        if (err != NTFS_OK) {
            info->corrupt = true;
            chkdsk_add_finding(ctx, 1, CHKDSK_SEV_ERROR, false, i,
                               "FRS %llu header failed validation.", (unsigned long long)i);
            continue;
        }

        if ((hdr.flags & NTFS_MFT_REC_IN_USE) == 0) {
            continue;
        }

        bool dirty = false;

        /* Header invariants */
        if (hdr.bytes_allocated != frs_size) {
            hdr.bytes_allocated = frs_size;
            dirty = true;
            chkdsk_add_finding(ctx, 1, CHKDSK_SEV_ERROR, ctx->opts.fix, i,
                               "FRS %llu bytes_allocated mismatch.", (unsigned long long)i);
        }
        if (hdr.sequence_number == 0) {
            hdr.sequence_number = 1u;
            dirty = true;
            chkdsk_add_finding(ctx, 1, CHKDSK_SEV_ERROR, ctx->opts.fix, i,
                               "FRS %llu had sequence_number == 0; set to 1.", (unsigned long long)i);
        }
        if (hdr.usa_offset >= NTFS_MFT_HDR_V31_SIZE &&
            (uint64_t)hdr.mft_record_number != i && i <= UINT32_MAX) {
            hdr.mft_record_number = (uint32_t)i;
            dirty = true;
            chkdsk_add_finding(ctx, 1, CHKDSK_SEV_ERROR, ctx->opts.fix, i,
                               "FRS %llu mft_record_number field mismatch.", (unsigned long long)i);
        }

        if (dirty) {
            (void)ntfs_mft_write_hdr(frs, frs_size, &hdr);
        }

        /* Sort attributes if out of order */
        if (sort_frs_attributes(frs, frs_size, hdr.attrs_offset)) {
            dirty = true;
            (void)ntfs_mft_parse_hdr(frs, frs_size, &hdr);
            chkdsk_add_finding(ctx, 1, CHKDSK_SEV_ERROR, ctx->opts.fix, i,
                               "FRS %llu attributes were unsorted; sorted in place.",
                               (unsigned long long)i);
        }

        info->in_use = true;
        info->is_base = (hdr.base_mft_record == 0ULL);
        info->base_frs = NTFS_MFT_NO(hdr.base_mft_record);
        info->seq_no = hdr.sequence_number;
        info->link_count = hdr.link_count;
        info->is_system = (i <= NTFS_MFT_RESERVED_END) || ((hdr.flags & NTFS_MFT_REC_IS_SYSTEM) != 0);
        chkdsk_bitmap_set(&ctx->mft_bitmap, i);

        /* Walk attributes */
        bool has_std_info = false;
        bool has_i30_root = false;
        bool has_view_idx = false;
        bool has_attr_list = false;
        size_t attr_list_off = 0;
        ntfs_attr_hdr_t attr_list_hdr;
        memset(&attr_list_hdr, 0, sizeof(attr_list_hdr));

        uint16_t max_inst = 0;
        bool dup_inst = false;
        uint16_t seen_inst[128];
        size_t seen_inst_cnt = 0;

        size_t off = hdr.attrs_offset;
        while (off + 4u <= frs_size) {
            uint32_t type = ntfs_le32(frs + off);
            if (type == NTFS_AT_END) {
                uint32_t expected_used = (uint32_t)NTFS_ALIGN8(off + 4u);
                if (expected_used <= frs_size && hdr.bytes_in_use != expected_used) {
                    hdr.bytes_in_use = expected_used;
                    (void)ntfs_mft_write_hdr(frs, frs_size, &hdr);
                    dirty = true;
                    chkdsk_add_finding(ctx, 1, CHKDSK_SEV_MINOR, ctx->opts.fix, i,
                                       "FRS %llu bytes_in_use mismatch corrected.", (unsigned long long)i);
                }
                break;
            }

            ntfs_attr_hdr_t ah;
            if (!is_valid_attr_type(type) ||
                ntfs_attr_parse_hdr(frs + off, frs_size - off, &ah) != NTFS_OK ||
                ah.length < 16u || (ah.length & 7u) != 0 ||
                off + ah.length > frs_size - 4u) {
                /* Truncate corrupt attribute record cleanly */
                ntfs_put_le32(frs + off, NTFS_AT_END);
                memset(frs + off + 4u, 0, frs_size - (off + 4u));
                hdr.bytes_in_use = (uint32_t)NTFS_ALIGN8(off + 4u);
                if (hdr.bytes_in_use > frs_size) {
                    hdr.bytes_in_use = frs_size;
                }
                (void)ntfs_mft_write_hdr(frs, frs_size, &hdr);
                dirty = true;
                chkdsk_add_finding(ctx, 1, CHKDSK_SEV_ERROR, ctx->opts.fix, i,
                                   "Corrupt attribute at offset %zu in FRS %llu; truncated attribute list.",
                                   off, (unsigned long long)i);
                break;
            }

            /* Instance tag uniqueness check */
            if (ah.instance >= hdr.next_attr_instance) {
                dup_inst = true;
            }
            for (size_t k = 0; k < seen_inst_cnt; k++) {
                if (seen_inst[k] == ah.instance) {
                    dup_inst = true;
                    break;
                }
            }
            if (seen_inst_cnt < 128u) {
                seen_inst[seen_inst_cnt++] = ah.instance;
            }
            if (ah.instance >= max_inst) {
                max_inst = (uint16_t)(ah.instance + 1u);
            }

            const uint8_t *aname = (ah.name_length > 0 && ntfs_range_ok(ah.name_offset, (size_t)ah.name_length * 2u, ah.length))
                                 ? (frs + off + ah.name_offset) : NULL;

            if (!ah.non_resident) {
                const uint8_t *val = frs + off + ah.value_offset;
                if (ah.type == NTFS_AT_STANDARD_INFORMATION) {
                    ntfs_std_info_t si;
                    if (ntfs_std_info_parse(val, ah.value_length, &si) == NTFS_OK) {
                        has_std_info = true;
                        info->file_attrs = si.file_attributes;
                        info->cr_time = si.creation_time;
                        info->mtime = si.mtime;
                        info->ctime = si.ctime;
                        info->atime = si.atime;
                        if (si.is_v3) {
                            info->security_id = si.security_id;
                            (void)chkdsk_secid_add_ref(ctx, si.security_id);
                            if (si.usn > ctx->max_usn_seen) {
                                ctx->max_usn_seen = si.usn;
                            }
                        }
                    } else {
                        chkdsk_add_finding(ctx, 1, CHKDSK_SEV_ERROR, false, i,
                                           "Invalid $STANDARD_INFORMATION in FRS %llu.", (unsigned long long)i);
                    }
                } else if (ah.type == NTFS_AT_ATTRIBUTE_LIST) {
                    has_attr_list = true;
                    attr_list_off = off;
                    attr_list_hdr = ah;
                } else if (ah.type == NTFS_AT_FILE_NAME) {
                    ntfs_file_name_t fn;
                    if (ntfs_file_name_parse(val, ah.value_length, &fn) != NTFS_OK) {
                        chkdsk_add_finding(ctx, 1, CHKDSK_SEV_ERROR, false, i,
                                           "Malformed $FILE_NAME attribute in FRS %llu.", (unsigned long long)i);
                    }
                } else if (ah.type == NTFS_AT_INDEX_ROOT) {
                    if (aname != NULL && is_utf16le_i30(aname, ah.name_length)) {
                        has_i30_root = true;
                    } else {
                        has_view_idx = true;
                    }
                } else if (ah.type == NTFS_AT_REPARSE_POINT) {
                    /* Note: Valid $EA + $REPARSE_POINT coexistence is preserved for WSL! */
                    if (ah.value_length < 8u || ah.value_length > 16384u || ntfs_le32(val) == 0u) {
                        chkdsk_add_finding(ctx, 1, CHKDSK_SEV_ERROR, false, i,
                                           "Invalid $REPARSE_POINT attribute in FRS %llu.", (unsigned long long)i);
                    } else {
                        info->has_reparse = true;
                        info->reparse_tag = ntfs_le32(val);
                    }
                } else if (ah.type == NTFS_AT_EA_INFORMATION) {
                    ntfs_ea_info_t ei;
                    if (ntfs_ea_info_parse(val, ah.value_length, &ei) == NTFS_OK) {
                        info->has_ea = true;
                        info->packed_ea_size = ei.packed_ea_size;
                    }
                } else if (ah.type == NTFS_AT_OBJECT_ID) {
                    if (ah.value_length >= 16u) {
                        info->has_objid = true;
                        memcpy(info->obj_id, val, 16u);
                    }
                } else if (ah.type == NTFS_AT_DATA && ah.name_length == 0) {
                    info->data_size = ah.value_length;
                    info->alloc_size = NTFS_ALIGN8(ah.value_length);
                }
            } else {
                /* Non-resident attribute */
                if (ah.type == NTFS_AT_ATTRIBUTE_LIST) {
                    has_attr_list = true;
                    attr_list_off = off;
                    attr_list_hdr = ah;
                }

                /* Size invariants on first extent (lowest_vcn == 0) */
                if (ah.lowest_vcn == 0) {
                    bool size_fixed = false;
                    uint64_t alloc_sz = ah.allocated_size;
                    uint64_t data_sz = ah.data_size;
                    uint64_t init_sz = ah.initialized_size;

                    if (data_sz > alloc_sz) {
                        data_sz = alloc_sz;
                        size_fixed = true;
                    }
                    if (init_sz > data_sz) {
                        init_sz = data_sz;
                        size_fixed = true;
                    }
                    if (size_fixed) {
                        ntfs_put_le64(frs + off + 0x30u, data_sz);
                        ntfs_put_le64(frs + off + 0x38u, init_sz);
                        dirty = true;
                        chkdsk_add_finding(ctx, 1, CHKDSK_SEV_ERROR, ctx->opts.fix, i,
                                           "FRS %llu attr 0x%x size invariant violation clamped.",
                                           (unsigned long long)i, (unsigned)ah.type);
                    }
                    if (ah.type == NTFS_AT_DATA && ah.name_length == 0) {
                        info->data_size = data_sz;
                        info->alloc_size = alloc_sz;
                        info->non_resident_data = true;
                    }
                }

                /* Validate mapping pairs syntax & cluster bounds (cluster bitmap registration deferred to Pass 1B) */
                ntfs_runlist_t rl;
                ntfs_runlist_init(&rl);
                ntfs_err_t rl_err = ntfs_runlist_decode(
                    frs + off + ah.mapping_pairs_offset,
                    ah.length - ah.mapping_pairs_offset,
                    ah.lowest_vcn, ctx->boot.total_clusters, &rl);
                if (rl_err != NTFS_OK) {
                    chkdsk_add_finding(ctx, 1, CHKDSK_SEV_ERROR, false, i,
                                       "Invalid data runs in FRS %llu attr 0x%x: %s",
                                       (unsigned long long)i, (unsigned)ah.type, ntfs_strerror(rl_err));
                }
                ntfs_runlist_free(&rl);
            }

            off += ah.length;
        }

        /* Renumber duplicate or out-of-range instance tags */
        if (dup_inst) {
            uint16_t next_id = 0;
            size_t roff = hdr.attrs_offset;
            while (roff + 4u <= frs_size && ntfs_le32(frs + roff) != NTFS_AT_END) {
                uint32_t alen = ntfs_le32(frs + roff + 4u);
                if (alen < 16u || roff + alen > frs_size - 4u) {
                    break;
                }
                ntfs_put_le16(frs + roff + 0x0Eu, next_id++);
                roff += alen;
            }
            hdr.next_attr_instance = next_id;
            (void)ntfs_mft_write_hdr(frs, frs_size, &hdr);
            dirty = true;
            chkdsk_add_finding(ctx, 1, CHKDSK_SEV_MINOR, ctx->opts.fix, i,
                               "FRS %llu attribute instance tags renumbered.", (unsigned long long)i);
        }

        /* Base FRS checks */
        if (info->is_base) {
            if (!has_std_info && i >= NTFS_FIRST_USER_MFT) {
                info->corrupt = true;
                bool fixed = false;
                if (ctx->opts.fix) {
                    if (ntfs_mft_init_record(frs, frs_size, i, (uint16_t)(hdr.sequence_number + 1u), 0u, 0ULL) == NTFS_OK) {
                        ntfs_put_le16(frs + 0x16u, 0u); /* Clear NTFS_MFT_REC_IN_USE */
                        if (ntfs_mft_write_record(ctx->vol, i, frs) == NTFS_OK) {
                            fixed = true;
                        }
                    }
                }
                info->in_use = false;
                chkdsk_bitmap_clear(&ctx->mft_bitmap, i);
                chkdsk_add_finding(ctx, 1, CHKDSK_SEV_ERROR, fixed, i,
                                   "Base FRS %llu missing $STANDARD_INFORMATION; marked unused.",
                                   (unsigned long long)i);
                continue;
            }

            info->is_dir = has_i30_root || ((hdr.flags & NTFS_MFT_REC_IS_DIRECTORY) != 0);
            info->has_view_index = has_view_idx;

            /* Sync FRS_IS_DIRECTORY flag */
            bool flag_dir = (hdr.flags & NTFS_MFT_REC_IS_DIRECTORY) != 0;
            if (has_i30_root && !flag_dir) {
                hdr.flags |= NTFS_MFT_REC_IS_DIRECTORY;
                (void)ntfs_mft_write_hdr(frs, frs_size, &hdr);
                dirty = true;
                chkdsk_add_finding(ctx, 1, CHKDSK_SEV_MINOR, ctx->opts.fix, i,
                                   "FRS %llu has $I30 index but missing IS_DIRECTORY flag.",
                                   (unsigned long long)i);
            }

            if (info->is_dir) {
                ctx->stat_indexes_count++;
            } else {
                ctx->stat_files_count++;
            }

            /* Scan $ATTRIBUTE_LIST to claim extension FRSs */
            if (has_attr_list) {
                uint8_t *al_buf = NULL;
                size_t al_len = 0;
                if (!attr_list_hdr.non_resident) {
                    al_len = attr_list_hdr.value_length;
                    al_buf = (uint8_t *)malloc(al_len);
                    if (al_buf != NULL) {
                        memcpy(al_buf, frs + attr_list_off + attr_list_hdr.value_offset, al_len);
                    }
                } else {
                    ntfs_attr_handle_t al_h;
                    if (ntfs_attr_open(ctx->vol, i, NTFS_AT_ATTRIBUTE_LIST, NULL, 0, &al_h) == NTFS_OK) {
                        al_len = (size_t)al_h.data_size;
                        al_buf = (uint8_t *)malloc(al_len);
                        size_t got = 0;
                        if (al_buf != NULL &&
                            ntfs_attr_pread(&al_h, al_buf, al_len, 0, &got) != NTFS_OK) {
                            free(al_buf);
                            al_buf = NULL;
                        }
                        ntfs_attr_close(&al_h);
                    }
                }
                if (al_buf != NULL) {
                    size_t pos = 0;
                    while (pos + 26u <= al_len) {
                        uint16_t elen = ntfs_le16(al_buf + pos + 4u);
                        if (elen < 26u || (elen & 7u) != 0 || pos + elen > al_len) {
                            break;
                        }
                        ntfs_mft_ref_t ref = ntfs_le64(al_buf + pos + 16u);
                        ntfs_mft_no_t child_no = NTFS_MFT_NO(ref);
                        if (child_no != i && child_no < ctx->total_mft_records) {
                            ctx->frs_info[child_no].claimed_ext = true;
                        }
                        pos += elen;
                    }
                    free(al_buf);
                }
            }
        }

        if (dirty && ctx->opts.fix) {
            (void)ntfs_mft_write_record(ctx->vol, i, frs);
        }
    }

    /* Post-scan 1: Orphan extension FRS cleanup */
    for (ntfs_mft_no_t i = 0; i < ctx->total_mft_records; i++) {
        chkdsk_frs_info_t *info = &ctx->frs_info[i];
        if (info->in_use && !info->is_base && !info->claimed_ext) {
            bool fixed = false;
            if (ctx->opts.fix) {
                if (ntfs_mft_init_record(frs, frs_size, i, (uint16_t)(info->seq_no + 1u), 0u, 0ULL) == NTFS_OK) {
                    ntfs_put_le16(frs + 0x16u, 0u); /* Clear NTFS_MFT_REC_IN_USE */
                    if (ntfs_mft_write_record(ctx->vol, i, frs) == NTFS_OK) {
                        fixed = true;
                    }
                }
            }
            info->in_use = false;
            chkdsk_bitmap_clear(&ctx->mft_bitmap, i);
            chkdsk_add_finding(ctx, 1, CHKDSK_SEV_ERROR, fixed, i,
                               "Orphan extension FRS %llu (base %llu) marked unused.",
                               (unsigned long long)i, (unsigned long long)info->base_frs);
        }
    }

    /* Pass 1B: Register clusters into vol_bitmap/bad_bitmap ONLY for surviving in-use FRSs */
    for (ntfs_mft_no_t i = 0; i < ctx->total_mft_records; i++) {
        chkdsk_frs_info_t *info = &ctx->frs_info[i];
        if (!info->in_use) {
            continue;
        }
        if (ntfs_mft_read_record(ctx->vol, i, frs) != NTFS_OK) {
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
            const uint8_t *aname = (ah.name_length > 0 && ntfs_range_ok(ah.name_offset, (size_t)ah.name_length * 2u, ah.length))
                                 ? (frs + aoff + ah.name_offset) : NULL;
            ntfs_runlist_t rl;
            ntfs_runlist_init(&rl);
            if (ntfs_runlist_decode(frs + aoff + ah.mapping_pairs_offset,
                                    ah.length - ah.mapping_pairs_offset,
                                    ah.lowest_vcn, ctx->boot.total_clusters, &rl) == NTFS_OK) {
                bool is_badclus_bad = (i == NTFS_MFT_BADCLUS && ah.type == NTFS_AT_DATA &&
                                       aname != NULL && is_utf16le_bad(aname, ah.name_length));
                for (size_t r = 0; r < rl.count; r++) {
                    if (rl.runs[r].lcn == NTFS_LCN_HOLE) {
                        continue;
                    }
                    ntfs_lcn_t lcn = rl.runs[r].lcn;
                    uint64_t rlen = rl.runs[r].len;
                    ntfs_vcn_t rvcn = rl.runs[r].vcn;

                    if (is_badclus_bad) {
                        for (uint64_t k = 0; k < rlen; k++) {
                            chkdsk_bitmap_set(&ctx->bad_bitmap, (uint64_t)lcn + k);
                        }
                        ctx->stat_bad_sectors_kb += (rlen * (uint64_t)clus_size) / 1024ULL;
                        continue;
                    }

                    uint64_t cl_start = 0;
                    uint64_t cl_len = 0;
                    for (uint64_t k = 0; k < rlen; k++) {
                        uint64_t c = (uint64_t)lcn + k;
                        if (chkdsk_bitmap_get(&ctx->vol_bitmap, c)) {
                            if (cl_len == 0) {
                                cl_start = k;
                            }
                            cl_len++;
                        } else {
                            if (cl_len > 0) {
                                (void)record_crosslink(ctx, lcn + (ntfs_lcn_t)cl_start, cl_len,
                                                       i, ah.type, aname, ah.name_length,
                                                       rvcn + (ntfs_vcn_t)cl_start);
                                cl_len = 0;
                            }
                            chkdsk_bitmap_set(&ctx->vol_bitmap, c);
                        }
                    }
                    if (cl_len > 0) {
                        (void)record_crosslink(ctx, lcn + (ntfs_lcn_t)cl_start, cl_len,
                                               i, ah.type, aname, ah.name_length,
                                               rvcn + (ntfs_vcn_t)cl_start);
                    }
                }

                uint64_t phys_kb = (ntfs_runlist_physical_clusters(&rl) * (uint64_t)clus_size) / 1024ULL;
                if (info->is_system) {
                    ctx->stat_system_kb += phys_kb;
                } else if (ah.type == NTFS_AT_INDEX_ALLOCATION) {
                    ctx->stat_indexes_kb += phys_kb;
                } else {
                    ctx->stat_files_kb += phys_kb;
                }
            }
            ntfs_runlist_free(&rl);
        }
    }

    free(frs);

    /* Post-scan 2: Copy-on-resolve cross-linked clusters */
    err = resolve_crosslinks(ctx);
    if (err != NTFS_OK) {
        return err;
    }

    /*
     * In /F mode, synchronize the verified Stage 1 bitmaps to disk and initialize
     * vol->alloc from the verified $Bitmap BEFORE Stages 2-3 can allocate clusters.
     */
    if (ctx->opts.fix) {
        (void)chkdsk_sync_bitmaps(ctx, true);
        if (ctx->vol->alloc == NULL) {
            (void)ntfs_alloc_init(ctx->vol, ctx->vol->opts.mft_zone_tier, &ctx->vol->alloc);
        }
    }

    chkdsk_report_progress(ctx, "  %llu file records processed.",
                           (unsigned long long)ctx->total_mft_records);
    return NTFS_OK;
}
