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
    cl->base_frs = (owner_frs < ctx->total_mft_records && !ctx->frs_info[owner_frs].is_base)
                 ? ctx->frs_info[owner_frs].base_frs : owner_frs;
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

typedef struct attr_slice {
    uint32_t   type;
    uint8_t    name_len;
    uint16_t   name_off;
    uint8_t    non_resident;
    ntfs_vcn_t lowest_vcn;
    size_t     off;
    size_t     len;
} attr_slice_t;

static int cmp_attr_slices(const uint8_t *frs, const ntfs_upcase_t *upcase,
                           const attr_slice_t *a, const attr_slice_t *b) {
    if (a->type != b->type) {
        return (a->type < b->type) ? -1 : 1;
    }
    const uint8_t *na = (a->name_len > 0 && ntfs_range_ok(a->name_off, (size_t)a->name_len * 2u, a->len))
                            ? (frs + a->off + a->name_off)
                            : NULL;
    const uint8_t *nb = (b->name_len > 0 && ntfs_range_ok(b->name_off, (size_t)b->name_len * 2u, b->len))
                            ? (frs + b->off + b->name_off)
                            : NULL;
    uint8_t la = (na != NULL) ? a->name_len : 0u;
    uint8_t lb = (nb != NULL) ? b->name_len : 0u;
    int nc = ntfs_upcase_cmp_utf16le(upcase, na, la, nb, lb);
    if (nc != 0) {
        return nc;
    }
    if (a->non_resident && b->non_resident && a->lowest_vcn != b->lowest_vcn) {
        return (a->lowest_vcn < b->lowest_vcn) ? -1 : 1;
    }
    return 0;
}

/* Sort attributes inside an unfixed-up FRS in (type, upcase(name), lowest_vcn) order */
static bool sort_frs_attributes(uint8_t *frs, size_t frs_size, uint16_t attrs_off,
                                const ntfs_upcase_t *upcase) {
    size_t max_slices = frs_size / 16u + 1u;
    attr_slice_t *slices = (attr_slice_t *)malloc(max_slices * sizeof(*slices));
    if (slices == NULL) {
        return false;
    }

    size_t count = 0;
    size_t off = attrs_off;
    bool unsorted = false;

    while (off + 4u <= frs_size && count < max_slices) {
        uint32_t type = ntfs_le32(frs + off);
        if (type == NTFS_AT_END) {
            break;
        }
        if (off + 16u > frs_size) {
            break;
        }
        uint32_t alen = ntfs_le32(frs + off + 4u);
        if (alen < 16u || (alen & 7u) != 0 || off + alen > frs_size - 4u) {
            break;
        }
        attr_slice_t cur;
        cur.type = type;
        cur.non_resident = frs[off + 8u];
        cur.name_len = frs[off + 9u];
        cur.name_off = ntfs_le16(frs + off + 10u);
        cur.lowest_vcn = (cur.non_resident && alen >= 24u) ? ntfs_sle64(frs + off + 16u) : 0;
        cur.off = off;
        cur.len = alen;
        if (count > 0 && cmp_attr_slices(frs, upcase, &slices[count - 1], &cur) > 0) {
            unsorted = true;
        }
        slices[count++] = cur;
        off += alen;
    }

    if (!unsorted || count <= 1u) {
        free(slices);
        return false;
    }

    /* Stable insertion sort by (type, upcase(name), lowest_vcn) */
    for (size_t i = 1; i < count; i++) {
        attr_slice_t key = slices[i];
        size_t j = i;
        while (j > 0 && cmp_attr_slices(frs, upcase, &slices[j - 1], &key) > 0) {
            slices[j] = slices[j - 1];
            j--;
        }
        slices[j] = key;
    }

    uint8_t *tmp = (uint8_t *)malloc(frs_size);
    if (tmp == NULL) {
        free(slices);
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
    free(slices);
    return true;
}

/* Locate the exact non-resident attribute extent covering `vcn` in an FRS */
static ntfs_err_t find_nonres_attr_for_vcn(const uint8_t *frs, size_t frs_size,
                                           uint32_t type, const uint8_t *name,
                                           uint8_t name_len, ntfs_vcn_t vcn,
                                           ntfs_attr_hdr_t *out_hdr, size_t *out_off) {
    ntfs_attr_iter_t it;
    ntfs_err_t err = ntfs_attr_iter_init(frs, frs_size, &it);
    if (err != NTFS_OK) {
        return err;
    }
    ntfs_attr_hdr_t ah;
    size_t aoff = 0;
    while (ntfs_attr_iter_next(&it, &ah, &aoff) == NTFS_OK) {
        if (!ah.non_resident || ah.type != type || ah.name_length != name_len) {
            continue;
        }
        if (name_len > 0) {
            if (name == NULL || !ntfs_range_ok(ah.name_offset, (size_t)name_len * 2u, ah.length)) {
                continue;
            }
            if (memcmp(frs + aoff + ah.name_offset, name, (size_t)name_len * 2u) != 0) {
                continue;
            }
        }
        if (ah.highest_vcn >= ah.lowest_vcn && vcn >= ah.lowest_vcn && vcn <= ah.highest_vcn) {
            *out_hdr = ah;
            *out_off = aoff;
            return NTFS_OK;
        }
    }
    return NTFS_ERR_NOENT;
}

/* Count total free clusters available in ground-truth bitmaps (excluding LCN 0) */
static uint64_t count_free_ground_truth(const chkdsk_ctx_t *ctx) {
    uint64_t free_cnt = 0;
    for (uint64_t c = 1; c < ctx->boot.total_clusters; c++) {
        if (!chkdsk_bitmap_get(&ctx->vol_bitmap, c) &&
            !chkdsk_bitmap_get(&ctx->bad_bitmap, c)) {
            free_cnt++;
        }
    }
    return free_cnt;
}

/* Allocate up to `want` contiguous free clusters (at least 1) from ground-truth bitmaps */
static uint64_t alloc_chunk_from_ground_truth(chkdsk_ctx_t *ctx, uint64_t want,
                                              uint64_t *cursor, ntfs_lcn_t *out_lcn) {
    uint64_t total = ctx->boot.total_clusters;
    uint64_t start = (*cursor >= 1 && *cursor < total) ? *cursor : 1ULL;

    for (int wrap = 0; wrap < 2; wrap++) {
        uint64_t lo = (wrap == 0) ? start : 1ULL;
        uint64_t hi = (wrap == 0) ? total : start;
        for (uint64_t c = lo; c < hi; c++) {
            if (!chkdsk_bitmap_get(&ctx->vol_bitmap, c) &&
                !chkdsk_bitmap_get(&ctx->bad_bitmap, c)) {
                uint64_t got = 0;
                while (got < want && c + got < hi &&
                       !chkdsk_bitmap_get(&ctx->vol_bitmap, c + got) &&
                       !chkdsk_bitmap_get(&ctx->bad_bitmap, c + got)) {
                    chkdsk_bitmap_set(&ctx->vol_bitmap, c + got);
                    got++;
                }
                *out_lcn = (ntfs_lcn_t)c;
                *cursor = c + got;
                return got;
            }
        }
    }
    return 0;
}

/* Encode a single extent runlist whose VCNs start at `lowest_vcn` (avoiding bogus leading holes!) */
static ntfs_err_t encode_extent_runlist(const ntfs_runlist_t *rl, ntfs_vcn_t lowest_vcn,
                                        uint8_t *out_buf, size_t out_cap, size_t *out_len) {
    if (lowest_vcn == 0 || rl->count == 0) {
        return ntfs_runlist_encode(rl, 0, rl->count, out_buf, out_cap, out_len);
    }
    ntfs_runlist_t shifted;
    ntfs_runlist_init(&shifted);
    ntfs_err_t err = ntfs_runlist_reserve(&shifted, rl->count);
    if (err != NTFS_OK) {
        return err;
    }
    for (size_t i = 0; i < rl->count; i++) {
        if (rl->runs[i].vcn < lowest_vcn) {
            ntfs_runlist_free(&shifted);
            return NTFS_ERR_CORRUPT;
        }
        err = ntfs_runlist_append(&shifted, rl->runs[i].vcn - lowest_vcn,
                                  rl->runs[i].lcn, rl->runs[i].len);
        if (err != NTFS_OK) {
            ntfs_runlist_free(&shifted);
            return err;
        }
    }
    err = ntfs_runlist_encode(&shifted, 0, shifted.count, out_buf, out_cap, out_len);
    ntfs_runlist_free(&shifted);
    return err;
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
    err = encode_extent_runlist(rl, ah.lowest_vcn, NULL, 0, &mp_len);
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
    err = encode_extent_runlist(rl, ah.lowest_vcn,
                                frs + attr_off + ah.mapping_pairs_offset,
                                new_attr_len - ah.mapping_pairs_offset, &written);
    if (err != NTFS_OK) {
        return err;
    }

    ntfs_vcn_t new_highest = (rl->count == 0)
                           ? (ah.lowest_vcn - 1)
                           : (rl->runs[rl->count - 1].vcn + (ntfs_vcn_t)rl->runs[rl->count - 1].len - 1);
    ntfs_put_sle64(frs + attr_off + 0x18u, new_highest);

    uint32_t new_used = (uint32_t)((int64_t)bytes_in_use + delta);
    ntfs_put_le32(frs + 0x18u, new_used);
    return NTFS_OK;
}

static void rollback_replacement_runs(chkdsk_ctx_t *ctx, const ntfs_runlist_t *rep,
                                      bool marked_in_alloc) {
    for (size_t r = 0; r < rep->count; r++) {
        if (rep->runs[r].lcn == NTFS_LCN_HOLE) {
            continue;
        }
        for (uint64_t k = 0; k < rep->runs[r].len; k++) {
            chkdsk_bitmap_clear(&ctx->vol_bitmap, (uint64_t)rep->runs[r].lcn + k);
        }
        if (marked_in_alloc && ctx->vol->alloc != NULL) {
            (void)ntfs_bitmap_mark_range(ctx->vol->alloc, rep->runs[r].lcn, rep->runs[r].len, false);
        }
    }
}

/* Sync non-bad_bitmap clusters from vol->alloc (authoritative in-memory $Bitmap) into ctx->vol_bitmap */
static void sync_vol_bitmap_from_alloc(chkdsk_ctx_t *ctx) {
    if (ctx->vol->alloc != NULL) {
        for (uint64_t c = 0; c < ctx->vol_bitmap.nbits; c++) {
            if (!chkdsk_bitmap_get(&ctx->bad_bitmap, c)) {
                bool is_alloc = false;
                if (ntfs_bitmap_is_allocated(ctx->vol->alloc, (ntfs_lcn_t)c, &is_alloc) == NTFS_OK) {
                    if (is_alloc) {
                        chkdsk_bitmap_set(&ctx->vol_bitmap, c);
                    } else {
                        chkdsk_bitmap_clear(&ctx->vol_bitmap, c);
                    }
                }
            }
        }
        return;
    }
    ntfs_attr_handle_t bm_attr;
    if (ntfs_attr_open(ctx->vol, NTFS_MFT_BITMAP, NTFS_AT_DATA, NULL, 0, &bm_attr) != NTFS_OK) {
        return;
    }
    chkdsk_bitmap_t disk_bm;
    if (bm_attr.data_size >= ctx->vol_bitmap.nbytes &&
        chkdsk_bitmap_init(&disk_bm, ctx->vol_bitmap.nbits) == NTFS_OK) {
        size_t got = 0;
        if (disk_bm.nbytes > 0 &&
            ntfs_attr_pread(&bm_attr, disk_bm.bits, disk_bm.nbytes, 0, &got) == NTFS_OK &&
            got == disk_bm.nbytes) {
            for (uint64_t c = 0; c < ctx->vol_bitmap.nbits; c++) {
                if (!chkdsk_bitmap_get(&ctx->bad_bitmap, c)) {
                    if (chkdsk_bitmap_get(&disk_bm, c)) {
                        chkdsk_bitmap_set(&ctx->vol_bitmap, c);
                    } else {
                        chkdsk_bitmap_clear(&ctx->vol_bitmap, c);
                    }
                }
            }
        }
        chkdsk_bitmap_free(&disk_bm);
    }
    ntfs_attr_close(&bm_attr);
}

/* Refresh ctx->frs_info & ctx->mft_bitmap after ntfs_attr_persist_nonresident spills/expands MFT */
static void refresh_frs_info_after_spill(chkdsk_ctx_t *ctx, ntfs_mft_no_t base_no) {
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

    /* Clear old extension entries of base_no before re-marking surviving ones from live $ATTRIBUTE_LIST */
    for (ntfs_mft_no_t e = 0; e < ctx->total_mft_records; e++) {
        if (ctx->frs_info[e].in_use && !ctx->frs_info[e].is_base &&
            ctx->frs_info[e].base_frs == base_no) {
            ctx->frs_info[e].in_use = false;
            ctx->frs_info[e].base_frs = 0;
            ctx->frs_info[e].claimed_ext = false;
            chkdsk_bitmap_clear(&ctx->mft_bitmap, e);
        }
    }

    /* Re-read base_no's $ATTRIBUTE_LIST and mark all live referenced extension FRSs in frs_info */
    ntfs_attr_handle_t al_h;
    if (ntfs_attr_open(ctx->vol, base_no, NTFS_AT_ATTRIBUTE_LIST, NULL, 0, &al_h) == NTFS_OK) {
        if (base_no < ctx->total_mft_records) {
            ctx->frs_info[base_no].has_attr_list = true;
            ctx->frs_info[base_no].attr_list_verified = true;
        }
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
                    if (child_no != base_no && child_no < ctx->total_mft_records) {
                        ctx->frs_info[child_no].in_use = true;
                        ctx->frs_info[child_no].is_base = false;
                        ctx->frs_info[child_no].base_frs = base_no;
                        ctx->frs_info[child_no].seq_no = NTFS_MFT_SEQ(ref);
                        ctx->frs_info[child_no].claimed_ext = true;
                        chkdsk_bitmap_set(&ctx->mft_bitmap, child_no);
                    }
                    pos += elen;
                }
            }
            free(al_buf);
        }
        ntfs_attr_close(&al_h);
    }

    sync_vol_bitmap_from_alloc(ctx);
}

static ntfs_err_t resolve_crosslinks(chkdsk_ctx_t *ctx) {
    if (ctx->crosslink_count == 0) {
        return NTFS_OK;
    }

    uint32_t frs_size = ctx->boot.mft_record_size;
    uint32_t clus_size = ctx->boot.bytes_per_cluster;
    uint8_t *frs = (uint8_t *)malloc(frs_size);
    if (frs == NULL) {
        return NTFS_ERR_NOMEM;
    }

    uint64_t max_chunk_clus = (256u * 1024u) / clus_size;
    if (max_chunk_clus == 0) {
        max_chunk_clus = 1;
    }
    uint8_t *buf = (uint8_t *)malloc((size_t)(max_chunk_clus * clus_size));
    uint8_t *verify = (uint8_t *)malloc((size_t)(max_chunk_clus * clus_size));
    uint64_t alloc_cursor = 1ULL;

    for (size_t i = 0; i < ctx->crosslink_count; i++) {
        chkdsk_crosslink_t *cl = &ctx->crosslinks[i];
        if (cl->resolved) {
            continue;
        }
        if (cl->owner_frs == NTFS_MFT_BOOT && cl->vcn == 0) {
            chkdsk_add_finding(ctx, 1, CHKDSK_SEV_FATAL, false, NTFS_MFT_BOOT,
                               "Refusing to relocate $Boot VCN 0 off LCN 0.");
            continue;
        }

        if (!ctx->opts.fix) {
            chkdsk_add_finding(ctx, 1, CHKDSK_SEV_ERROR, false, cl->owner_frs,
                               "Cross-linked clusters [%lld..%lld) in FRS %llu (read-only: not resolved).",
                               (long long)cl->lcn, (long long)(cl->lcn + (ntfs_lcn_t)cl->len),
                               (unsigned long long)cl->owner_frs);
            continue;
        }

        bool resolved = false;
        uint64_t avail_free = count_free_ground_truth(ctx);

        if (avail_free >= cl->len && buf != NULL && verify != NULL) {
            /* Chunked multi-extent copy-on-resolve (works even on fragmented free space!) */
            ntfs_runlist_t replacement;
            ntfs_runlist_init(&replacement);
            bool copy_ok = true;
            uint64_t copied = 0;
            ntfs_lcn_t first_new_lcn = NTFS_LCN_HOLE;

            while (copied < cl->len) {
                uint64_t want = cl->len - copied;
                if (want > max_chunk_clus) {
                    want = max_chunk_clus;
                }
                ntfs_lcn_t dst_lcn = NTFS_LCN_HOLE;
                uint64_t got = alloc_chunk_from_ground_truth(ctx, want, &alloc_cursor, &dst_lcn);
                if (got == 0) {
                    copy_ok = false;
                    break;
                }
                if (first_new_lcn == NTFS_LCN_HOLE) {
                    first_new_lcn = dst_lcn;
                }
                size_t chunk_bytes = (size_t)(got * (uint64_t)clus_size);
                uint64_t src_off = (uint64_t)(cl->lcn + (ntfs_lcn_t)copied) * (uint64_t)clus_size;
                uint64_t dst_off = (uint64_t)dst_lcn * (uint64_t)clus_size;
                if (ntfs_io_pread(ctx->active_io, buf, chunk_bytes, src_off) != NTFS_OK ||
                    ntfs_io_pwrite(ctx->active_io, buf, chunk_bytes, dst_off) != NTFS_OK ||
                    ntfs_io_pread(ctx->active_io, verify, chunk_bytes, dst_off) != NTFS_OK ||
                    memcmp(buf, verify, chunk_bytes) != 0 ||
                    ntfs_runlist_append(&replacement, cl->vcn + (ntfs_vcn_t)copied, dst_lcn, got) != NTFS_OK) {
                    /* Release the failed chunk that wasn't appended to replacement */
                    for (uint64_t k = 0; k < got; k++) {
                        chkdsk_bitmap_clear(&ctx->vol_bitmap, (uint64_t)dst_lcn + k);
                    }
                    copy_ok = false;
                    break;
                }
                copied += got;
            }

            bool marked_in_alloc = false;
            bool tried_full_persist = false;
            bool already_truncated = false;
            ntfs_mft_no_t base_no = cl->base_frs;

            if (copy_ok) {
                /* Mark replacement clusters in vol->alloc BEFORE any spill/persist to prevent aliasing! */
                if (ctx->vol->alloc != NULL) {
                    for (size_t rr = 0; rr < replacement.count; rr++) {
                        if (replacement.runs[rr].lcn != NTFS_LCN_HOLE) {
                            (void)ntfs_bitmap_mark_range(ctx->vol->alloc,
                                                         replacement.runs[rr].lcn,
                                                         replacement.runs[rr].len, true);
                        }
                    }
                    marked_in_alloc = true;
                }

                bool need_full_persist = false;

                if (ntfs_mft_read_record(ctx->vol, cl->owner_frs, frs) == NTFS_OK) {
                    /* Verify owner_frs still belongs to immutable base_no (not reused after earlier spill) */
                    ntfs_mft_hdr_t ohdr;
                    bool owner_valid = (ntfs_mft_parse_hdr(frs, frs_size, &ohdr) == NTFS_OK) &&
                                       ((ohdr.flags & NTFS_MFT_REC_IN_USE) != 0) &&
                                       (cl->owner_frs == base_no
                                            ? (ohdr.base_mft_record == 0ULL)
                                            : (ohdr.base_mft_record != 0ULL &&
                                               NTFS_MFT_NO(ohdr.base_mft_record) == base_no));
                    ntfs_attr_hdr_t ah;
                    size_t aoff = 0;
                    if (!owner_valid) {
                        need_full_persist = true;
                    } else {
                        ntfs_err_t ferr = find_nonres_attr_for_vcn(
                            frs, frs_size, cl->attr_type,
                            cl->attr_name_len > 0 ? cl->attr_name : NULL,
                            cl->attr_name_len, cl->vcn, &ah, &aoff);
                        if (ferr == NTFS_OK) {
                            /* If cross-linked range crosses extent boundary after earlier repack, use full persist */
                            if (ah.highest_vcn >= ah.lowest_vcn &&
                                cl->vcn + (ntfs_vcn_t)cl->len - 1 > ah.highest_vcn) {
                                need_full_persist = true;
                            } else {
                                ntfs_runlist_t rl;
                                ntfs_runlist_init(&rl);
                                if (ntfs_runlist_decode(frs + aoff + ah.mapping_pairs_offset,
                                                        ah.length - ah.mapping_pairs_offset,
                                                        ah.lowest_vcn, ctx->boot.total_clusters,
                                                        &rl) == NTFS_OK &&
                                    ntfs_runlist_merge(&rl, &replacement) == NTFS_OK) {
                                    ntfs_err_t rw_err = rewrite_frs_attr_runlist(frs, frs_size, aoff, &rl);
                                    if (rw_err == NTFS_OK &&
                                        ntfs_mft_write_record(ctx->vol, cl->owner_frs, frs) == NTFS_OK) {
                                        resolved = true;
                                    } else if (rw_err == NTFS_ERR_NOSPC) {
                                        need_full_persist = true;
                                    }
                                }
                                ntfs_runlist_free(&rl);
                            }
                        } else if (ferr == NTFS_ERR_NOENT) {
                            need_full_persist = true;
                        }
                    }
                } else {
                    need_full_persist = true;
                }

                if (!resolved && need_full_persist) {
                    tried_full_persist = true;
                    ntfs_attr_handle_t full_attr;
                    if (ntfs_attr_open(ctx->vol, base_no, cl->attr_type,
                                       cl->attr_name_len > 0 ? cl->attr_name : NULL,
                                       cl->attr_name_len, &full_attr) == NTFS_OK) {
                        uint64_t cur_vcns = ntfs_runlist_total_clusters(&full_attr.runlist);
                        if ((uint64_t)cl->vcn >= cur_vcns) {
                            /* Already truncated away by an earlier disk-full fallback on this attr */
                            already_truncated = true;
                            resolved = true;
                        } else if (ntfs_runlist_merge(&full_attr.runlist, &replacement) == NTFS_OK &&
                                   ntfs_attr_persist_nonresident(&full_attr) == NTFS_OK) {
                            resolved = true;
                            refresh_frs_info_after_spill(ctx, base_no);
                        }
                        ntfs_attr_close(&full_attr);
                    }
                }

                if (resolved) {
                    cl->resolved = true;
                    if (already_truncated) {
                        rollback_replacement_runs(ctx, &replacement, marked_in_alloc);
                    } else {
                        ctx->stat_crosslinks_resolved++;
                    }
                    if (cl->attr_type == NTFS_AT_INDEX_ALLOCATION && ctx->vol->indx_cache != NULL) {
                        ntfs_indx_cache_invalidate_all(ctx->vol->indx_cache);
                    }
                }
            }

            if (!resolved) {
                rollback_replacement_runs(ctx, &replacement, marked_in_alloc);
                if (tried_full_persist) {
                    refresh_frs_info_after_spill(ctx, base_no);
                }
                chkdsk_add_finding(ctx, 1, CHKDSK_SEV_ERROR, false, base_no,
                                   "Failed to duplicate/remap cross-linked clusters [%lld..%lld) in FRS %llu.",
                                   (long long)cl->lcn, (long long)(cl->lcn + (ntfs_lcn_t)cl->len),
                                   (unsigned long long)base_no);
            } else if (!already_truncated) {
                chkdsk_add_finding(ctx, 1, CHKDSK_SEV_ERROR, true, base_no,
                                   "Cross-linked clusters [%lld..%lld) in FRS %llu duplicated to LCN %lld (zero data loss).",
                                   (long long)cl->lcn, (long long)(cl->lcn + (ntfs_lcn_t)cl->len),
                                   (unsigned long long)base_no, (long long)first_new_lcn);
            }
            ntfs_runlist_free(&replacement);
        } else {
            /* Disk-full fallback: truncate full attribute cleanly via ntfs_attr_persist_nonresident */
            ntfs_mft_no_t base_no = cl->base_frs;
            ntfs_attr_handle_t full_attr;
            if (ntfs_attr_open(ctx->vol, base_no, cl->attr_type,
                               cl->attr_name_len > 0 ? cl->attr_name : NULL,
                               cl->attr_name_len, &full_attr) == NTFS_OK && full_attr.non_resident) {
                uint64_t cur_vcns = ntfs_runlist_total_clusters(&full_attr.runlist);
                uint64_t new_total_vcns = (cl->vcn > 0) ? (uint64_t)cl->vcn : 0ULL;
                if (new_total_vcns >= cur_vcns) {
                    /* Already truncated below cl->vcn by an earlier cross-link */
                    resolved = true;
                    cl->resolved = true;
                } else if (ntfs_runlist_truncate(&full_attr.runlist, new_total_vcns) == NTFS_OK) {
                    uint64_t new_alloc = new_total_vcns * (uint64_t)clus_size;
                    full_attr.allocated_size = new_alloc;
                    if (full_attr.data_size > new_alloc) {
                        full_attr.data_size = new_alloc;
                    }
                    if (full_attr.initialized_size > full_attr.data_size) {
                        full_attr.initialized_size = full_attr.data_size;
                    }
                    full_attr.compressed_size =
                        ntfs_runlist_physical_clusters(&full_attr.runlist) * (uint64_t)clus_size;
                    ntfs_err_t perr = ntfs_attr_persist_nonresident(&full_attr);
                    refresh_frs_info_after_spill(ctx, base_no);
                    if (perr == NTFS_OK) {
                        resolved = true;
                        cl->resolved = true;
                        if (cl->attr_type == NTFS_AT_DATA && cl->attr_name_len == 0 &&
                            base_no < ctx->total_mft_records) {
                            ctx->frs_info[base_no].data_size = full_attr.data_size;
                            ctx->frs_info[base_no].alloc_size = full_attr.allocated_size;
                            ctx->frs_info[base_no].compressed_size = full_attr.compressed_size;
                        }
                    }
                }
                ntfs_attr_close(&full_attr);
            }
            chkdsk_add_finding(ctx, 1, CHKDSK_SEV_ERROR, resolved, base_no,
                               "Insufficient free space to duplicate cross-linked clusters in FRS %llu; truncated at VCN %lld.",
                               (unsigned long long)base_no, (long long)cl->vcn);
        }
    }

    free(verify);
    free(buf);
    free(frs);
    return NTFS_OK;
}

/* Read non-resident $ATTRIBUTE_LIST directly from in-memory attr header (before Pass-1A flush) */
static uint8_t *read_nonres_attr_list_direct(chkdsk_ctx_t *ctx, const uint8_t *frs,
                                             size_t al_off, const ntfs_attr_hdr_t *al_hdr,
                                             size_t *out_len) {
    *out_len = 0;
    if (al_hdr->data_size == 0 || al_hdr->data_size > 4u * 1024u * 1024u) {
        return NULL;
    }
    ntfs_runlist_t rl;
    ntfs_runlist_init(&rl);
    if (ntfs_runlist_decode(frs + al_off + al_hdr->mapping_pairs_offset,
                            al_hdr->length - al_hdr->mapping_pairs_offset,
                            al_hdr->lowest_vcn, ctx->boot.total_clusters, &rl) != NTFS_OK) {
        ntfs_runlist_free(&rl);
        return NULL;
    }

    size_t total = (size_t)al_hdr->data_size;
    uint8_t *buf = (uint8_t *)calloc(1, total);
    if (buf == NULL) {
        ntfs_runlist_free(&rl);
        return NULL;
    }

    uint32_t clus_sz = ctx->boot.bytes_per_cluster;
    size_t done = 0;
    bool ok = true;
    while (done < total) {
        ntfs_vcn_t vcn = (ntfs_vcn_t)(done / clus_sz);
        uint64_t in_c = done % clus_sz;
        ntfs_lcn_t lcn = NTFS_LCN_HOLE;
        uint64_t contig = 0;
        if (ntfs_runlist_vcn_to_lcn(&rl, vcn, &lcn, &contig) != NTFS_OK) {
            ok = false;
            break;
        }
        size_t chunk = total - done;
        uint64_t avail = clus_sz - in_c;
        if ((uint64_t)chunk > avail) {
            chunk = (size_t)avail;
        }
        if (lcn == NTFS_LCN_HOLE) {
            memset(buf + done, 0, chunk);
        } else {
            uint64_t disk_off = (uint64_t)lcn * (uint64_t)clus_sz + in_c;
            if (ntfs_io_pread(ctx->active_io, buf + done, chunk, disk_off) != NTFS_OK) {
                ok = false;
                break;
            }
        }
        done += chunk;
    }

    ntfs_runlist_free(&rl);
    if (!ok || done != total) {
        free(buf);
        return NULL;
    }
    *out_len = total;
    return buf;
}

/* Pass 1B helper: register clusters of one surviving FRS into vol_bitmap / bad_bitmap */
static void register_frs_clusters(chkdsk_ctx_t *ctx, ntfs_mft_no_t i, uint8_t *frs) {
    uint32_t frs_size = ctx->boot.mft_record_size;
    uint32_t clus_size = ctx->boot.bytes_per_cluster;
    const chkdsk_frs_info_t *info = &ctx->frs_info[i];
    if (!info->in_use) {
        return;
    }
    if (ntfs_mft_read_record(ctx->vol, i, frs) != NTFS_OK) {
        return;
    }
    ntfs_attr_iter_t it;
    if (ntfs_attr_iter_init(frs, frs_size, &it) != NTFS_OK) {
        return;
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
            bool is_badclus_bad = ((i == NTFS_MFT_BADCLUS || (!info->is_base && info->base_frs == NTFS_MFT_BADCLUS)) &&
                                   ah.type == NTFS_AT_DATA &&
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

    /* Pass 1A: Validate all FRS headers, USA fixups, and attributes */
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

        /* Validate attrs_offset before touching attributes so corrupt header never gets clobbered */
        size_t usa_end = (size_t)hdr.usa_offset + (size_t)hdr.usa_count * 2u;
        if (hdr.attrs_offset < usa_end || (hdr.attrs_offset & 7u) != 0 ||
            hdr.attrs_offset >= frs_size - 4u) {
            info->corrupt = true;
            bool fixed = false;
            if (i >= NTFS_FIRST_USER_MFT && ctx->opts.fix) {
                if (ntfs_mft_init_record(frs, frs_size, i, (uint16_t)(hdr.sequence_number + 1u), 0u, 0ULL) == NTFS_OK) {
                    ntfs_put_le16(frs + 0x16u, 0u);
                    if (ntfs_mft_write_record(ctx->vol, i, frs) == NTFS_OK) {
                        fixed = true;
                    }
                }
            }
            chkdsk_add_finding(ctx, 1, (i < 16u) ? CHKDSK_SEV_FATAL : CHKDSK_SEV_ERROR,
                               fixed, i, "FRS %llu has invalid attrs_offset (%u).",
                               (unsigned long long)i, (unsigned)hdr.attrs_offset);
            continue;
        }

        bool dirty = false;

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

        if (sort_frs_attributes(frs, frs_size, hdr.attrs_offset, &ctx->vol->upcase)) {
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

        /* Pre-scan directly from attrs_offset to NTFS_AT_END (independent of bytes_in_use!) */
        bool has_reparse_in_frs = false;
        bool has_al_in_frs = false;
        {
            size_t poff = hdr.attrs_offset;
            while (poff + 4u <= frs_size) {
                uint32_t ptype = ntfs_le32(frs + poff);
                if (ptype == NTFS_AT_END) {
                    break;
                }
                if (poff + 8u > frs_size) {
                    break;
                }
                uint32_t plen = ntfs_le32(frs + poff + 4u);
                if (plen < 16u || (plen & 7u) != 0 || poff + plen > frs_size - 4u) {
                    break;
                }
                if (ptype == NTFS_AT_REPARSE_POINT) {
                    has_reparse_in_frs = true;
                } else if (ptype == NTFS_AT_ATTRIBUTE_LIST) {
                    has_al_in_frs = true;
                }
                poff += plen;
            }
        }
        if (has_al_in_frs) {
            info->has_attr_list = true;
        }

        bool has_std_info = false;
        bool has_i30_root = false;
        bool has_view_idx = false;
        bool has_attr_list = false;
        size_t attr_list_off = 0;
        ntfs_attr_hdr_t attr_list_hdr;
        memset(&attr_list_hdr, 0, sizeof(attr_list_hdr));

        uint16_t max_inst = 0;
        bool true_dup_inst = false;
        bool inst_oob = false;
        uint16_t seen_inst[256];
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

            if (ah.instance >= hdr.next_attr_instance) {
                inst_oob = true;
            }
            for (size_t k = 0; k < seen_inst_cnt; k++) {
                if (seen_inst[k] == ah.instance) {
                    true_dup_inst = true;
                    break;
                }
            }
            if (seen_inst_cnt < 256u) {
                seen_inst[seen_inst_cnt++] = ah.instance;
            }
            if (ah.instance < UINT16_MAX && (uint16_t)(ah.instance + 1u) > max_inst) {
                max_inst = (uint16_t)(ah.instance + 1u);
            }

            const uint8_t *aname = (ah.name_length > 0 &&
                                    ntfs_range_ok(ah.name_offset, (size_t)ah.name_length * 2u, ah.length))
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
                    info->has_attr_list = true;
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
                    /* Preserve valid $EA + $REPARSE_POINT coexistence for WSL */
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
                    info->has_attr_list = true;
                    attr_list_off = off;
                    attr_list_hdr = ah;
                } else if (ah.type == NTFS_AT_REPARSE_POINT) {
                    info->has_reparse = true;
                }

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

                /* Size invariants on first extent (lowest_vcn == 0) */
                if (ah.lowest_vcn == 0) {
                    uint64_t alloc_sz = ah.allocated_size;
                    uint64_t data_sz = ah.data_size;
                    uint64_t init_sz = ah.initialized_size;

                    /*
                     * Never clamp data_size on WOF/CompactOS, cloud/reparse, sparse,
                     * compressed, $BadClus, or multi-extent ($ATTRIBUTE_LIST) streams,
                     * where allocated_size < data_size is completely valid on NTFS!
                     */
                    bool is_special_alloc =
                        ((ah.flags & (NTFS_ATTR_FLAG_SPARSE | NTFS_ATTR_FLAG_COMPRESSED)) != 0) ||
                        (ah.compression_unit > 0u) ||
                        (i == NTFS_MFT_BADCLUS) ||
                        (!info->is_base && info->base_frs == NTFS_MFT_BADCLUS) ||
                        has_al_in_frs ||
                        !info->is_base ||
                        has_reparse_in_frs;

                    if (!is_special_alloc && rl_err == NTFS_OK) {
                        bool size_fixed = false;
                        uint64_t run_alloc = ntfs_runlist_total_clusters(&rl) * (uint64_t)clus_size;
                        if (alloc_sz < run_alloc) {
                            /* Raise allocated_size to actual runlist span before clamping data_size */
                            alloc_sz = run_alloc;
                            ntfs_put_le64(frs + off + 0x28u, alloc_sz);
                            size_fixed = true;
                        }
                        if (data_sz > alloc_sz) {
                            data_sz = alloc_sz;
                            ntfs_put_le64(frs + off + 0x30u, data_sz);
                            size_fixed = true;
                        }
                        if (init_sz > data_sz) {
                            init_sz = data_sz;
                            ntfs_put_le64(frs + off + 0x38u, init_sz);
                            size_fixed = true;
                        }
                        if (size_fixed) {
                            dirty = true;
                            chkdsk_add_finding(ctx, 1, CHKDSK_SEV_ERROR, ctx->opts.fix, i,
                                               "FRS %llu attr 0x%x size invariant corrected.",
                                               (unsigned long long)i, (unsigned)ah.type);
                        }
                    } else if (init_sz > data_sz) {
                        init_sz = data_sz;
                        ntfs_put_le64(frs + off + 0x38u, init_sz);
                        dirty = true;
                        chkdsk_add_finding(ctx, 1, CHKDSK_SEV_ERROR, ctx->opts.fix, i,
                                           "FRS %llu attr 0x%x initialized_size > data_size clamped.",
                                           (unsigned long long)i, (unsigned)ah.type);
                    }

                    if (ah.type == NTFS_AT_DATA && ah.name_length == 0) {
                        info->data_size = data_sz;
                        info->alloc_size = alloc_sz;
                        info->non_resident_data = true;
                        info->has_compressed_size = ah.has_compressed_size;
                        info->compressed_size = ah.compressed_size;
                    }
                }

                ntfs_runlist_free(&rl);
            }

            off += ah.length;
        }

        /* Handle instance tags safely without corrupting base $ATTRIBUTE_LIST */
        if (true_dup_inst && info->is_base && !has_al_in_frs) {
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
                               "FRS %llu duplicate attribute instance tags renumbered.",
                               (unsigned long long)i);
        } else if (inst_oob && max_inst > hdr.next_attr_instance) {
            /* No duplicate: only bump next_attr_instance so $ATTRIBUTE_LIST stays intact */
            hdr.next_attr_instance = max_inst;
            (void)ntfs_mft_write_hdr(frs, frs_size, &hdr);
            dirty = true;
        }

        /* Base FRS checks */
        if (info->is_base) {
            if (!has_std_info && i >= NTFS_FIRST_USER_MFT) {
                info->corrupt = true;
                bool fixed = false;
                if (ctx->opts.fix) {
                    if (ntfs_mft_init_record(frs, frs_size, i, (uint16_t)(hdr.sequence_number + 1u), 0u, 0ULL) == NTFS_OK) {
                        ntfs_put_le16(frs + 0x16u, 0u);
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

            /* Scan $ATTRIBUTE_LIST to claim extension FRSs (reading directly from in-memory frs) */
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
                    al_buf = read_nonres_attr_list_direct(ctx, frs, attr_list_off, &attr_list_hdr, &al_len);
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
                    info->attr_list_verified = (pos == al_len);
                    if (pos != al_len) {
                        chkdsk_add_finding(ctx, 1, CHKDSK_SEV_ERROR, false, i,
                                           "Corrupt $ATTRIBUTE_LIST entry in FRS %llu at offset %zu/%zu.",
                                           (unsigned long long)i, pos, al_len);
                    }
                    free(al_buf);
                }
            }
        } else {
            /* Record $I30 presence on extension FRS too for propagation below */
            info->is_dir = has_i30_root;
            info->has_view_index = has_view_idx;
        }

        if (dirty && ctx->opts.fix) {
            (void)ntfs_mft_write_record(ctx->vol, i, frs);
        }
    }

    /* Post-scan 1A-1: Verify claimed extension FRSs & propagate summaries to base FRS */
    for (ntfs_mft_no_t i = 0; i < ctx->total_mft_records; i++) {
        chkdsk_frs_info_t *info = &ctx->frs_info[i];
        if (!info->in_use || info->is_base) {
            continue;
        }
        bool base_valid = (info->base_frs < ctx->total_mft_records &&
                           ctx->frs_info[info->base_frs].in_use &&
                           ctx->frs_info[info->base_frs].is_base);
        bool can_retire = !base_valid ||
                          (!info->claimed_ext &&
                           (!ctx->frs_info[info->base_frs].has_attr_list ||
                            ctx->frs_info[info->base_frs].attr_list_verified));

        if (!info->claimed_ext && can_retire) {
            bool fixed = false;
            if (ctx->opts.fix) {
                if (ntfs_mft_init_record(frs, frs_size, i, (uint16_t)(info->seq_no + 1u), 0u, 0ULL) == NTFS_OK) {
                    ntfs_put_le16(frs + 0x16u, 0u);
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
        } else if (base_valid) {
            /* Propagate extension FRS attribute summaries to base FRS */
            chkdsk_frs_info_t *base = &ctx->frs_info[info->base_frs];
            if (info->non_resident_data || (info->data_size > 0 && base->data_size == 0)) {
                base->data_size = info->data_size;
                base->alloc_size = info->alloc_size;
                base->non_resident_data = info->non_resident_data;
                base->has_compressed_size = info->has_compressed_size;
                base->compressed_size = info->compressed_size;
            }
            if (info->is_dir) {
                base->is_dir = true;
            }
            if (info->has_view_index) {
                base->has_view_index = true;
            }
            if (info->has_reparse) {
                base->has_reparse = true;
                if (info->reparse_tag != 0u) {
                    base->reparse_tag = info->reparse_tag;
                }
            }
            if (info->has_objid) {
                base->has_objid = true;
                memcpy(base->obj_id, info->obj_id, 16u);
            }
            if (info->has_ea) {
                base->has_ea = true;
                base->packed_ea_size = info->packed_ea_size;
            }
        }
    }

    /*
     * Pass 1B: Register clusters into vol_bitmap/bad_bitmap ONLY for surviving in-use FRSs.
     * Claim system files ($Boot, $MFT + extensions, FRS 1..15 + extensions) FIRST so
     * system metadata always has priority over user files on cross-links!
     */
    register_frs_clusters(ctx, NTFS_MFT_BOOT, frs);
    register_frs_clusters(ctx, NTFS_MFT_MFT, frs);
    for (ntfs_mft_no_t i = 0; i < ctx->total_mft_records; i++) {
        if (i == NTFS_MFT_BOOT || i == NTFS_MFT_MFT) {
            continue;
        }
        const chkdsk_frs_info_t *info = &ctx->frs_info[i];
        bool is_sys_rec = (i <= NTFS_MFT_RESERVED_END) ||
                          (!info->is_base && info->base_frs <= NTFS_MFT_RESERVED_END);
        if (is_sys_rec) {
            register_frs_clusters(ctx, i, frs);
        }
    }
    for (ntfs_mft_no_t i = NTFS_MFT_RESERVED_END + 1u; i < ctx->total_mft_records; i++) {
        const chkdsk_frs_info_t *info = &ctx->frs_info[i];
        bool is_sys_rec = (!info->is_base && info->base_frs <= NTFS_MFT_RESERVED_END);
        if (!is_sys_rec) {
            register_frs_clusters(ctx, i, frs);
        }
    }

    free(frs);

    /*
     * In /F mode, sync verified Stage 1 bitmaps & init vol->alloc BEFORE resolve_crosslinks
     * so any NOSPC spill via ntfs_attr_persist_nonresident allocates from verified bitmaps!
     */
    if (ctx->opts.fix) {
        err = chkdsk_sync_bitmaps(ctx, true);
        if (err != NTFS_OK) {
            return err;
        }
        /* Pick up any clusters allocated if $MFT:$BITMAP grew during chkdsk_sync_bitmaps */
        sync_vol_bitmap_from_alloc(ctx);
    }

    /* Post-scan 2: Copy-on-resolve cross-linked clusters */
    err = resolve_crosslinks(ctx);
    if (err != NTFS_OK) {
        return err;
    }

    if (ctx->opts.fix) {
        if (ctx->vol->alloc != NULL) {
            (void)ntfs_alloc_flush(ctx->vol->alloc);
        }
        /* Deferred on-disk $UpCase repair (now that vol->alloc is initialized from verified $Bitmap) */
        if (ctx->need_upcase_repair) {
            bool fixed = false;
            ntfs_attr_handle_t upcase_attr;
            if (ntfs_attr_open(ctx->vol, NTFS_MFT_UPCASE, NTFS_AT_DATA, NULL, 0, &upcase_attr) == NTFS_OK) {
                uint8_t *raw = (uint8_t *)malloc(NTFS_UPCASE_BYTES);
                if (raw != NULL) {
                    ntfs_upcase_serialize(&ctx->vol->upcase, raw);
                    size_t written = 0;
                    if (ntfs_attr_truncate(&upcase_attr, NTFS_UPCASE_BYTES) == NTFS_OK &&
                        ntfs_attr_pwrite(&upcase_attr, raw, NTFS_UPCASE_BYTES, 0, &written) == NTFS_OK &&
                        written == NTFS_UPCASE_BYTES) {
                        fixed = true;
                    }
                    free(raw);
                }
                ntfs_attr_close(&upcase_attr);
            }
            chkdsk_add_finding(ctx, 0, CHKDSK_SEV_ERROR, fixed, NTFS_MFT_UPCASE,
                               "$UpCase table was corrupt or wrong length; repaired with canonical NTFS 3.1 table.");
        }
    }

    chkdsk_report_progress(ctx, "  %llu file records processed.",
                           (unsigned long long)ctx->total_mft_records);
    return NTFS_OK;
}
