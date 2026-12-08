#include "ntfs/alloc.h"
#include "ntfs/attr.h"
#include "ntfs/endian.h"
#include "ntfs/mft.h"
#include "ntfs/volume.h"

#include <pthread.h>
#include <stdlib.h>
#include <string.h>

#define NTFS_BM_PAGE_SIZE      4096u
#define NTFS_ALLOC_NUM_BINS    16u
#define NTFS_ALLOC_BIN_CAP     64u

typedef struct ntfs_free_run {
    ntfs_lcn_t lcn;
    uint64_t   len;
} ntfs_free_run_t;

typedef struct ntfs_run_bin {
    ntfs_free_run_t runs[NTFS_ALLOC_BIN_CAP];
    size_t          count;
} ntfs_run_bin_t;

struct ntfs_alloc {
    ntfs_volume_t  *vol;
    pthread_mutex_t lock;

    uint8_t        *bitmap;
    size_t          bitmap_bytes;
    uint8_t        *dirty_pages;
    size_t          num_pages;

    uint64_t        total_clusters;
    uint64_t        free_clusters;

    uint32_t        mft_zone_tier;
    ntfs_lcn_t      mft_zone_start;
    ntfs_lcn_t      mft_zone_end;
    uint64_t        mft_zone_target_len;

    ntfs_lcn_t      cursor;
    ntfs_run_bin_t  bins[NTFS_ALLOC_NUM_BINS];
};

static inline uint32_t len_to_bin(uint64_t len) {
    if (len == 0) {
        return 0;
    }
    uint32_t b = 0;
    while ((len >> (b + 1u)) != 0 && b + 1u < NTFS_ALLOC_NUM_BINS) {
        b++;
    }
    return b;
}

static inline bool bm_test_bit(const uint8_t *bm, uint64_t bit) {
    return (((unsigned int)bm[bit >> 3] >> (bit & 7u)) & 1u) != 0;
}

static inline void bm_set_bit(uint8_t *bm, uint64_t bit) {
    bm[bit >> 3] |= (uint8_t)(1u << (bit & 7u));
}

static inline void bm_clear_bit(uint8_t *bm, uint64_t bit) {
    bm[bit >> 3] &= (uint8_t)~(1u << (bit & 7u));
}

static inline void mark_page_dirty(ntfs_alloc_t *a, uint64_t byte_off) {
    size_t pg = (size_t)(byte_off / NTFS_BM_PAGE_SIZE);
    if (pg < a->num_pages) {
        a->dirty_pages[pg >> 3] |= (uint8_t)(1u << (pg & 7u));
    }
}

static void bin_insert_run(ntfs_alloc_t *a, ntfs_lcn_t lcn, uint64_t len) {
    if (len == 0 || lcn < 0) {
        return;
    }
    uint32_t b = len_to_bin(len);
    ntfs_run_bin_t *bin = &a->bins[b];
    if (bin->count < NTFS_ALLOC_BIN_CAP) {
        bin->runs[bin->count].lcn = lcn;
        bin->runs[bin->count].len = len;
        bin->count++;
    } else {
        /* Replace shortest entry if this run is longer */
        size_t min_idx = 0;
        for (size_t i = 1; i < bin->count; ++i) {
            if (bin->runs[i].len < bin->runs[min_idx].len) {
                min_idx = i;
            }
        }
        if (len > bin->runs[min_idx].len) {
            bin->runs[min_idx].lcn = lcn;
            bin->runs[min_idx].len = len;
        }
    }
}

static void rebuild_free_bins(ntfs_alloc_t *a) {
    memset(a->bins, 0, sizeof(a->bins));
    uint64_t c = 0;
    while (c < a->total_clusters) {
        /* Skip MFT zone for general free-run cache */
        if (a->mft_zone_end > a->mft_zone_start &&
            (ntfs_lcn_t)c >= a->mft_zone_start &&
            (ntfs_lcn_t)c < a->mft_zone_end) {
            c = (uint64_t)a->mft_zone_end;
            continue;
        }
        /* Fast skip all-1 bytes */
        if ((c & 7u) == 0 && (c + 8u) <= a->total_clusters && a->bitmap[c >> 3] == 0xFFu) {
            c += 8u;
            continue;
        }
        if (bm_test_bit(a->bitmap, c)) {
            c++;
            continue;
        }
        uint64_t start = c;
        while (c < a->total_clusters) {
            if (a->mft_zone_end > a->mft_zone_start &&
                (ntfs_lcn_t)c == a->mft_zone_start) {
                break;
            }
            if ((c & 7u) == 0 && (c + 8u) <= a->total_clusters && a->bitmap[c >> 3] == 0x00u) {
                if (a->mft_zone_end > a->mft_zone_start &&
                    (ntfs_lcn_t)c < a->mft_zone_start &&
                    (ntfs_lcn_t)(c + 8u) > a->mft_zone_start) {
                    c++;
                    continue;
                }
                c += 8u;
                continue;
            }
            if (bm_test_bit(a->bitmap, c)) {
                break;
            }
            c++;
        }
        if (c > start) {
            bin_insert_run(a, (ntfs_lcn_t)start, c - start);
        }
    }
}

static void mark_range_locked(ntfs_alloc_t *a, uint64_t start, uint64_t count, bool alloc_flag) {
    for (uint64_t i = 0; i < count; ++i) {
        uint64_t bit = start + i;
        if (bit >= a->total_clusters) {
            break;
        }
        bool cur = bm_test_bit(a->bitmap, bit);
        if (alloc_flag && !cur) {
            bm_set_bit(a->bitmap, bit);
            mark_page_dirty(a, bit >> 3);
            if (a->free_clusters > 0) {
                a->free_clusters--;
            }
        } else if (!alloc_flag && cur) {
            bm_clear_bit(a->bitmap, bit);
            mark_page_dirty(a, bit >> 3);
            a->free_clusters++;
        }
    }
}

static bool range_is_free_locked(const ntfs_alloc_t *a, uint64_t start, uint64_t count,
                                 bool avoid_mft_zone) {
    if (count == 0 || start >= a->total_clusters || count > a->total_clusters - start) {
        return false;
    }
    uint64_t end = start + count;
    if (avoid_mft_zone && a->mft_zone_end > a->mft_zone_start) {
        if ((ntfs_lcn_t)start < a->mft_zone_end && (ntfs_lcn_t)end > a->mft_zone_start) {
            return false;
        }
    }
    for (uint64_t c = start; c < end; ) {
        if ((c & 7u) == 0 && c + 8u <= end) {
            if (a->bitmap[c >> 3] != 0x00u) {
                return false;
            }
            c += 8u;
        } else {
            if (bm_test_bit(a->bitmap, c)) {
                return false;
            }
            c++;
        }
    }
    return true;
}

/* Measure contiguous free clusters starting at `start` (up to `max_len`). */
static uint64_t measure_free_from_locked(const ntfs_alloc_t *a, uint64_t start,
                                         uint64_t max_len, bool avoid_mft_zone) {
    if (start >= a->total_clusters || max_len == 0) {
        return 0;
    }
    uint64_t limit = a->total_clusters;
    if (avoid_mft_zone && a->mft_zone_end > a->mft_zone_start) {
        if ((ntfs_lcn_t)start >= a->mft_zone_start && (ntfs_lcn_t)start < a->mft_zone_end) {
            return 0;
        }
        if ((ntfs_lcn_t)start < a->mft_zone_start && (uint64_t)a->mft_zone_start < limit) {
            limit = (uint64_t)a->mft_zone_start;
        }
    }
    uint64_t end = start + max_len;
    if (end > limit) {
        end = limit;
    }
    uint64_t c = start;
    while (c < end) {
        if ((c & 7u) == 0 && c + 8u <= end && a->bitmap[c >> 3] == 0x00u) {
            c += 8u;
            continue;
        }
        if (bm_test_bit(a->bitmap, c)) {
            break;
        }
        c++;
    }
    return c - start;
}

/* Find a contiguous free run of length `count` in [range_start, range_end). */
static bool find_contig_in_range_locked(const ntfs_alloc_t *a,
                                        uint64_t range_start, uint64_t range_end,
                                        uint64_t count, bool avoid_mft_zone,
                                        uint64_t *out_lcn) {
    if (range_end > a->total_clusters) {
        range_end = a->total_clusters;
    }
    if (range_start >= range_end || count == 0 || count > range_end - range_start) {
        return false;
    }
    uint64_t c = range_start;
    while (c + count <= range_end) {
        if (avoid_mft_zone && a->mft_zone_end > a->mft_zone_start &&
            (ntfs_lcn_t)c >= a->mft_zone_start && (ntfs_lcn_t)c < a->mft_zone_end) {
            c = (uint64_t)a->mft_zone_end;
            continue;
        }
        if ((c & 7u) == 0 && c + 8u <= range_end && a->bitmap[c >> 3] == 0xFFu) {
            c += 8u;
            continue;
        }
        if (bm_test_bit(a->bitmap, c)) {
            c++;
            continue;
        }
        uint64_t run = measure_free_from_locked(a, c, count, avoid_mft_zone);
        if (run >= count) {
            *out_lcn = c;
            return true;
        }
        c += (run > 0) ? run : 1u;
    }
    return false;
}

/* Search size-binned cache for a free run of at least `count` clusters outside MFT zone. */
static bool find_in_bins_locked(ntfs_alloc_t *a, uint64_t count, uint64_t *out_lcn) {
    uint32_t start_bin = len_to_bin(count);
    for (uint32_t b = start_bin; b < NTFS_ALLOC_NUM_BINS; ++b) {
        ntfs_run_bin_t *bin = &a->bins[b];
        for (size_t i = 0; i < bin->count; ) {
            ntfs_lcn_t lcn = bin->runs[i].lcn;
            uint64_t   len = bin->runs[i].len;
            if (len >= count && lcn >= 0 &&
                range_is_free_locked(a, (uint64_t)lcn, count, true)) {
                *out_lcn = (uint64_t)lcn;
                /* Shrink or remove cached entry */
                if (len > count) {
                    bin->runs[i].lcn = lcn + (ntfs_lcn_t)count;
                    bin->runs[i].len = len - count;
                    /* Move to appropriate bin if needed */
                    uint32_t nb = len_to_bin(bin->runs[i].len);
                    if (nb != b) {
                        ntfs_free_run_t rem = bin->runs[i];
                        bin->runs[i] = bin->runs[--bin->count];
                        bin_insert_run(a, rem.lcn, rem.len);
                    }
                } else {
                    bin->runs[i] = bin->runs[--bin->count];
                }
                return true;
            }
            /* Stale entry: validate or evict */
            if (lcn < 0 || !range_is_free_locked(a, (uint64_t)lcn, 1u, true)) {
                bin->runs[i] = bin->runs[--bin->count];
            } else {
                i++;
            }
        }
    }
    return false;
}

static void maybe_reestablish_mft_zone_locked(ntfs_alloc_t *a) {
    uint64_t cur_zone = (a->mft_zone_end > a->mft_zone_start)
        ? (uint64_t)(a->mft_zone_end - a->mft_zone_start)
        : 0u;
    if (cur_zone >= a->mft_zone_target_len / 2u || a->mft_zone_target_len == 0) {
        return;
    }
    if (a->free_clusters < a->mft_zone_target_len * 2u) {
        return;
    }
    /* Find a large free run to serve as the relocated MFT zone */
    uint64_t best_start = 0;
    uint64_t best_len = 0;
    uint64_t c = 0;
    while (c < a->total_clusters) {
        if ((c & 7u) == 0 && c + 8u <= a->total_clusters && a->bitmap[c >> 3] == 0xFFu) {
            c += 8u;
            continue;
        }
        if (bm_test_bit(a->bitmap, c)) {
            c++;
            continue;
        }
        uint64_t run = measure_free_from_locked(a, c, a->mft_zone_target_len, false);
        if (run > best_len) {
            best_start = c;
            best_len   = run;
            if (best_len >= a->mft_zone_target_len) {
                break;
            }
        }
        c += (run > 0) ? run : 1u;
    }
    if (best_len > cur_zone) {
        a->mft_zone_start = (ntfs_lcn_t)best_start;
        a->mft_zone_end   = (ntfs_lcn_t)(best_start + best_len);
    }
}

ntfs_err_t ntfs_alloc_init(ntfs_volume_t *vol, uint32_t mft_zone_tier,
                           ntfs_alloc_t **out_alloc) {
    if (vol == NULL || out_alloc == NULL) {
        return NTFS_ERR_INVAL;
    }
    *out_alloc = NULL;

    ntfs_attr_handle_t bm_attr;
    ntfs_err_t err = ntfs_attr_open(vol, NTFS_MFT_BITMAP, NTFS_AT_DATA, NULL, 0, &bm_attr);
    if (err != NTFS_OK) {
        return err;
    }

    uint64_t total_clusters = vol->boot.total_clusters;
    uint64_t min_bytes = (total_clusters + 7u) / 8u;
    uint64_t bm_bytes = (bm_attr.data_size > min_bytes) ? bm_attr.data_size : min_bytes;
    if (bm_bytes == 0 || bm_bytes > (uint64_t)SIZE_MAX) {
        ntfs_attr_close(&bm_attr);
        return NTFS_ERR_CORRUPT;
    }

    ntfs_alloc_t *a = (ntfs_alloc_t *)calloc(1, sizeof(*a));
    if (a == NULL) {
        ntfs_attr_close(&bm_attr);
        return NTFS_ERR_NOMEM;
    }

    if (pthread_mutex_init(&a->lock, NULL) != 0) {
        free(a);
        ntfs_attr_close(&bm_attr);
        return NTFS_ERR_NOMEM;
    }

    a->vol            = vol;
    a->total_clusters = total_clusters;
    a->bitmap_bytes   = (size_t)bm_bytes;
    a->bitmap         = (uint8_t *)malloc(a->bitmap_bytes);
    a->num_pages      = (a->bitmap_bytes + NTFS_BM_PAGE_SIZE - 1u) / NTFS_BM_PAGE_SIZE;
    a->dirty_pages    = (uint8_t *)calloc((a->num_pages + 7u) / 8u, 1);

    if (a->bitmap == NULL || a->dirty_pages == NULL) {
        free(a->bitmap);
        free(a->dirty_pages);
        pthread_mutex_destroy(&a->lock);
        free(a);
        ntfs_attr_close(&bm_attr);
        return NTFS_ERR_NOMEM;
    }

    /* Fill tail with 0xFF first, then read on-disk $Bitmap */
    memset(a->bitmap, 0xFF, a->bitmap_bytes);
    size_t to_read = (bm_attr.data_size < a->bitmap_bytes)
        ? (size_t)bm_attr.data_size
        : a->bitmap_bytes;
    size_t got = 0;
    err = ntfs_attr_pread(&bm_attr, a->bitmap, to_read, 0, &got);
    ntfs_attr_close(&bm_attr);
    if (err != NTFS_OK) {
        free(a->bitmap);
        free(a->dirty_pages);
        pthread_mutex_destroy(&a->lock);
        free(a);
        return err;
    }

    /* Enforce tail padding invariant: bits [total_clusters, bitmap_bytes*8) == 1 */
    uint64_t total_bits = (uint64_t)a->bitmap_bytes * 8u;
    for (uint64_t bit = total_clusters; bit < total_bits; ++bit) {
        bm_set_bit(a->bitmap, bit);
    }

    /* Count free clusters */
    uint64_t free_cnt = 0;
    uint64_t full_bytes = total_clusters >> 3;
    for (uint64_t i = 0; i < full_bytes; ++i) {
        uint8_t inv = (uint8_t)~a->bitmap[i];
        free_cnt += (uint64_t)__builtin_popcount((unsigned int)inv);
    }
    for (uint64_t bit = full_bytes << 3; bit < total_clusters; ++bit) {
        if (!bm_test_bit(a->bitmap, bit)) {
            free_cnt++;
        }
    }
    a->free_clusters = free_cnt;

    /* Setup MFT zone reservation (tier 0/1=12.5%, 2=25%, 3=37.5%, 4=50%) */
    uint32_t tier = (mft_zone_tier == 0) ? 1u : mft_zone_tier;
    if (tier > 4u) {
        tier = 4u;
    }
    a->mft_zone_tier       = tier;
    a->mft_zone_target_len = (total_clusters * (uint64_t)tier) / 8u;

    ntfs_lcn_t mft_end = (ntfs_lcn_t)vol->boot.mft_lcn;
    if (vol->mft_runlist.count > 0 && vol->mft_runlist.runs[0].lcn != NTFS_LCN_HOLE) {
        mft_end = vol->mft_runlist.runs[0].lcn + (ntfs_lcn_t)vol->mft_runlist.runs[0].len;
    }
    if (mft_end < 0 || (uint64_t)mft_end > total_clusters) {
        mft_end = 0;
    }
    a->mft_zone_start = mft_end;
    uint64_t zend = (uint64_t)mft_end + a->mft_zone_target_len;
    if (zend > total_clusters) {
        zend = total_clusters;
    }
    a->mft_zone_end = (ntfs_lcn_t)zend;
    a->cursor       = a->mft_zone_end;
    if ((uint64_t)a->cursor >= total_clusters) {
        a->cursor = 0;
    }

    rebuild_free_bins(a);

    *out_alloc = a;
    return NTFS_OK;
}

void ntfs_alloc_destroy(ntfs_alloc_t *alloc) {
    if (alloc == NULL) {
        return;
    }
    free(alloc->bitmap);
    free(alloc->dirty_pages);
    pthread_mutex_destroy(&alloc->lock);
    free(alloc);
}

ntfs_err_t ntfs_alloc_flush(ntfs_alloc_t *alloc) {
    if (alloc == NULL) {
        return NTFS_ERR_INVAL;
    }
    if (alloc->vol->opts.read_only) {
        return NTFS_OK;
    }

    /* Quick dirty check under lock */
    pthread_mutex_lock(&alloc->lock);
    bool any_dirty = false;
    size_t dp_bytes = (alloc->num_pages + 7u) / 8u;
    for (size_t i = 0; i < dp_bytes; ++i) {
        if (alloc->dirty_pages[i] != 0) {
            any_dirty = true;
            break;
        }
    }
    size_t num_pages    = alloc->num_pages;
    size_t bitmap_bytes = alloc->bitmap_bytes;
    pthread_mutex_unlock(&alloc->lock);

    if (!any_dirty) {
        return NTFS_OK;
    }

    ntfs_attr_handle_t bm_attr;
    ntfs_err_t err = ntfs_attr_open(alloc->vol, NTFS_MFT_BITMAP, NTFS_AT_DATA,
                                    NULL, 0, &bm_attr);
    if (err != NTFS_OK) {
        return err;
    }

    uint8_t page_buf[NTFS_BM_PAGE_SIZE];
    for (size_t pg = 0; pg < num_pages; ++pg) {
        uint64_t off = (uint64_t)pg * NTFS_BM_PAGE_SIZE;
        size_t len = NTFS_BM_PAGE_SIZE;

        /* Snapshot dirty page under lock, then unlock before I/O (prevents deadlock) */
        pthread_mutex_lock(&alloc->lock);
        bool is_dirty = ((((unsigned int)alloc->dirty_pages[pg >> 3] >> (pg & 7u)) & 1u) != 0);
        if (!is_dirty) {
            pthread_mutex_unlock(&alloc->lock);
            continue;
        }
        if (off >= bm_attr.data_size || off >= bitmap_bytes) {
            alloc->dirty_pages[pg >> 3] &= (uint8_t)~(1u << (pg & 7u));
            pthread_mutex_unlock(&alloc->lock);
            continue;
        }
        if (off + len > bm_attr.data_size) {
            len = (size_t)(bm_attr.data_size - off);
        }
        if (off + len > bitmap_bytes) {
            len = (size_t)(bitmap_bytes - off);
        }
        memcpy(page_buf, alloc->bitmap + off, len);
        alloc->dirty_pages[pg >> 3] &= (uint8_t)~(1u << (pg & 7u));
        pthread_mutex_unlock(&alloc->lock);

        size_t written = 0;
        err = ntfs_attr_pwrite(&bm_attr, page_buf, len, off, &written);
        if (err != NTFS_OK) {
            /* Restore dirty bit on write failure */
            pthread_mutex_lock(&alloc->lock);
            alloc->dirty_pages[pg >> 3] |= (uint8_t)(1u << (pg & 7u));
            pthread_mutex_unlock(&alloc->lock);
            ntfs_attr_close(&bm_attr);
            return err;
        }
    }

    ntfs_attr_close(&bm_attr);
    return NTFS_OK;
}

ntfs_err_t ntfs_alloc_clusters(ntfs_alloc_t *alloc, uint64_t count,
                               ntfs_lcn_t hint_lcn, ntfs_vcn_t start_vcn,
                               uint32_t flags, ntfs_runlist_t *out_rl) {
    if (alloc == NULL || out_rl == NULL) {
        return NTFS_ERR_INVAL;
    }
    if (count == 0) {
        return NTFS_OK;
    }
    if (alloc->vol->opts.read_only) {
        return NTFS_ERR_ROFS;
    }

    bool for_mft = (flags & NTFS_ALLOC_MFT) != 0;
    bool req_contig = (flags & NTFS_ALLOC_CONTIGUOUS) != 0;

    pthread_mutex_lock(&alloc->lock);

    if (count > alloc->free_clusters) {
        pthread_mutex_unlock(&alloc->lock);
        return NTFS_ERR_NOSPC;
    }

    ntfs_runlist_t temp;
    ntfs_runlist_init(&temp);
    uint64_t remaining = count;
    ntfs_vcn_t cur_vcn = start_vcn;

    /* Priority 1: Contiguous extension right at hint_lcn */
    if (hint_lcn > 0 && (uint64_t)hint_lcn < alloc->total_clusters) {
        bool avoid_zone = !for_mft;
        uint64_t avail = measure_free_from_locked(alloc, (uint64_t)hint_lcn,
                                                  remaining, avoid_zone);
        if (avail >= remaining || (!req_contig && avail > 0)) {
            uint64_t take = (avail >= remaining) ? remaining : avail;
            ntfs_err_t err = ntfs_runlist_append(&temp, cur_vcn, hint_lcn, take);
            if (err != NTFS_OK) {
                ntfs_runlist_free(&temp);
                pthread_mutex_unlock(&alloc->lock);
                return err;
            }
            mark_range_locked(alloc, (uint64_t)hint_lcn, take, true);
            cur_vcn   += (ntfs_vcn_t)take;
            remaining -= take;
        }
    }

    /* Priority 2: MFT allocation prefers MFT zone */
    if (remaining > 0 && for_mft && alloc->mft_zone_end > alloc->mft_zone_start) {
        uint64_t found = 0;
        if (find_contig_in_range_locked(alloc, (uint64_t)alloc->mft_zone_start,
                                        (uint64_t)alloc->mft_zone_end,
                                        remaining, false, &found)) {
            ntfs_err_t err = ntfs_runlist_append(&temp, cur_vcn, (ntfs_lcn_t)found, remaining);
            if (err != NTFS_OK) {
                goto rollback;
            }
            mark_range_locked(alloc, found, remaining, true);
            cur_vcn   += (ntfs_vcn_t)remaining;
            remaining  = 0;
        }
    }

    /* Priority 3-5: General allocation (with dynamic MFT zone shrink on retry) */
    while (remaining > 0) {
        bool avoid_zone = !for_mft && (alloc->mft_zone_end > alloc->mft_zone_start);
        uint64_t found = 0;

        /* 3a: Size-binned free-run cache (for general data) */
        if (!for_mft && find_in_bins_locked(alloc, remaining, &found)) {
            ntfs_err_t err = ntfs_runlist_append(&temp, cur_vcn, (ntfs_lcn_t)found, remaining);
            if (err != NTFS_OK) {
                goto rollback;
            }
            mark_range_locked(alloc, found, remaining, true);
            alloc->cursor = (ntfs_lcn_t)(found + remaining);
            if ((uint64_t)alloc->cursor >= alloc->total_clusters) {
                alloc->cursor = 0;
            }
            cur_vcn   += (ntfs_vcn_t)remaining;
            remaining  = 0;
            break;
        }

        /* 3b: Contiguous scan from cursor/hint */
        uint64_t search_start = (hint_lcn > 0 && (uint64_t)hint_lcn < alloc->total_clusters)
            ? (uint64_t)hint_lcn
            : (uint64_t)alloc->cursor;
        if (find_contig_in_range_locked(alloc, search_start, alloc->total_clusters,
                                        remaining, avoid_zone, &found) ||
            find_contig_in_range_locked(alloc, 0, search_start,
                                        remaining, avoid_zone, &found)) {
            ntfs_err_t err = ntfs_runlist_append(&temp, cur_vcn, (ntfs_lcn_t)found, remaining);
            if (err != NTFS_OK) {
                goto rollback;
            }
            mark_range_locked(alloc, found, remaining, true);
            alloc->cursor = (ntfs_lcn_t)(found + remaining);
            if ((uint64_t)alloc->cursor >= alloc->total_clusters) {
                alloc->cursor = 0;
            }
            cur_vcn   += (ntfs_vcn_t)remaining;
            remaining  = 0;
            break;
        }

        /* 4: Multi-extent greedy fallback */
        if (!req_contig) {
            uint64_t c = search_start;
            for (int pass = 0; pass < 2 && remaining > 0; ++pass) {
                uint64_t limit = (pass == 0) ? alloc->total_clusters : search_start;
                if (pass == 1) {
                    c = 0;
                }
                while (c < limit && remaining > 0) {
                    if (avoid_zone &&
                        (ntfs_lcn_t)c >= alloc->mft_zone_start &&
                        (ntfs_lcn_t)c < alloc->mft_zone_end) {
                        c = (uint64_t)alloc->mft_zone_end;
                        continue;
                    }
                    if ((c & 7u) == 0 && c + 8u <= limit && alloc->bitmap[c >> 3] == 0xFFu) {
                        c += 8u;
                        continue;
                    }
                    if (bm_test_bit(alloc->bitmap, c)) {
                        c++;
                        continue;
                    }
                    uint64_t run = measure_free_from_locked(alloc, c, remaining, avoid_zone);
                    if (run > 0) {
                        ntfs_err_t err = ntfs_runlist_append(&temp, cur_vcn, (ntfs_lcn_t)c, run);
                        if (err != NTFS_OK) {
                            goto rollback;
                        }
                        mark_range_locked(alloc, c, run, true);
                        cur_vcn   += (ntfs_vcn_t)run;
                        remaining -= run;
                        c         += run;
                        alloc->cursor = (ntfs_lcn_t)(c < alloc->total_clusters ? c : 0);
                    } else {
                        c++;
                    }
                }
            }
            if (remaining == 0) {
                break;
            }
        }

        /* 5: Shrink MFT zone by half and retry */
        if (avoid_zone && alloc->mft_zone_end > alloc->mft_zone_start) {
            uint64_t zlen = (uint64_t)(alloc->mft_zone_end - alloc->mft_zone_start);
            uint64_t new_zlen = zlen / 2u;
            alloc->mft_zone_end = alloc->mft_zone_start + (ntfs_lcn_t)new_zlen;
            continue;
        }

        /* Truly out of space (or no contiguous run of requested size) */
        goto rollback;
    }

    /* Reserve out_rl upfront so commit cannot partially fail */
    ntfs_err_t rerr = ntfs_runlist_reserve(out_rl, out_rl->count + temp.count);
    if (rerr != NTFS_OK) {
        for (size_t i = 0; i < temp.count; ++i) {
            if (temp.runs[i].lcn != NTFS_LCN_HOLE && temp.runs[i].lcn >= 0) {
                mark_range_locked(alloc, (uint64_t)temp.runs[i].lcn, temp.runs[i].len, false);
            }
        }
        ntfs_runlist_free(&temp);
        pthread_mutex_unlock(&alloc->lock);
        return rerr;
    }

    /* Commit temp runs into out_rl */
    size_t orig_count = out_rl->count;
    for (size_t i = 0; i < temp.count; ++i) {
        ntfs_err_t err = ntfs_runlist_append(out_rl, temp.runs[i].vcn,
                                             temp.runs[i].lcn, temp.runs[i].len);
        if (err != NTFS_OK) {
            out_rl->count = orig_count;
            for (size_t j = 0; j < temp.count; ++j) {
                if (temp.runs[j].lcn != NTFS_LCN_HOLE && temp.runs[j].lcn >= 0) {
                    mark_range_locked(alloc, (uint64_t)temp.runs[j].lcn, temp.runs[j].len, false);
                }
            }
            ntfs_runlist_free(&temp);
            pthread_mutex_unlock(&alloc->lock);
            return err;
        }
    }

    ntfs_runlist_free(&temp);
    pthread_mutex_unlock(&alloc->lock);
    return NTFS_OK;

rollback:
    for (size_t i = 0; i < temp.count; ++i) {
        if (temp.runs[i].lcn != NTFS_LCN_HOLE && temp.runs[i].lcn >= 0) {
            mark_range_locked(alloc, (uint64_t)temp.runs[i].lcn, temp.runs[i].len, false);
        }
    }
    ntfs_runlist_free(&temp);
    pthread_mutex_unlock(&alloc->lock);
    return NTFS_ERR_NOSPC;
}

ntfs_err_t ntfs_free_cluster_range(ntfs_alloc_t *alloc, ntfs_lcn_t lcn, uint64_t count) {
    if (alloc == NULL) {
        return NTFS_ERR_INVAL;
    }
    if (count == 0 || lcn == NTFS_LCN_HOLE) {
        return NTFS_OK;
    }
    if (lcn < 0 || (uint64_t)lcn >= alloc->total_clusters) {
        return NTFS_ERR_RANGE;
    }
    if (alloc->vol->opts.read_only) {
        return NTFS_ERR_ROFS;
    }

    pthread_mutex_lock(&alloc->lock);
    uint64_t clamped = count;
    if (clamped > alloc->total_clusters - (uint64_t)lcn) {
        clamped = alloc->total_clusters - (uint64_t)lcn;
    }
    mark_range_locked(alloc, (uint64_t)lcn, clamped, false);
    if (alloc->mft_zone_end <= alloc->mft_zone_start ||
        lcn >= alloc->mft_zone_end ||
        lcn + (ntfs_lcn_t)clamped <= alloc->mft_zone_start) {
        bin_insert_run(alloc, lcn, clamped);
    }
    maybe_reestablish_mft_zone_locked(alloc);
    pthread_mutex_unlock(&alloc->lock);
    return NTFS_OK;
}

ntfs_err_t ntfs_free_clusters(ntfs_alloc_t *alloc, const ntfs_runlist_t *rl) {
    if (alloc == NULL || rl == NULL) {
        return NTFS_ERR_INVAL;
    }
    for (size_t i = 0; i < rl->count; ++i) {
        if (rl->runs[i].lcn != NTFS_LCN_HOLE && rl->runs[i].len > 0) {
            ntfs_err_t err = ntfs_free_cluster_range(alloc, rl->runs[i].lcn, rl->runs[i].len);
            if (err != NTFS_OK) {
                return err;
            }
        }
    }
    return NTFS_OK;
}

ntfs_err_t ntfs_bitmap_is_allocated(ntfs_alloc_t *alloc, ntfs_lcn_t lcn, bool *out_alloc) {
    if (alloc == NULL || out_alloc == NULL) {
        return NTFS_ERR_INVAL;
    }
    if (lcn < 0 || (uint64_t)lcn >= alloc->total_clusters) {
        return NTFS_ERR_RANGE;
    }
    pthread_mutex_lock(&alloc->lock);
    *out_alloc = bm_test_bit(alloc->bitmap, (uint64_t)lcn);
    pthread_mutex_unlock(&alloc->lock);
    return NTFS_OK;
}

ntfs_err_t ntfs_bitmap_mark_range(ntfs_alloc_t *alloc, ntfs_lcn_t lcn,
                                  uint64_t count, bool allocated) {
    if (alloc == NULL) {
        return NTFS_ERR_INVAL;
    }
    if (count == 0) {
        return NTFS_OK;
    }
    if (lcn < 0 || (uint64_t)lcn >= alloc->total_clusters ||
        count > alloc->total_clusters - (uint64_t)lcn) {
        return NTFS_ERR_RANGE;
    }
    if (alloc->vol->opts.read_only) {
        return NTFS_ERR_ROFS;
    }
    pthread_mutex_lock(&alloc->lock);
    mark_range_locked(alloc, (uint64_t)lcn, count, allocated);
    if (!allocated) {
        bin_insert_run(alloc, lcn, count);
    }
    pthread_mutex_unlock(&alloc->lock);
    return NTFS_OK;
}

uint64_t ntfs_alloc_free_clusters(const ntfs_alloc_t *alloc) {
    if (alloc == NULL) {
        return 0;
    }
    pthread_mutex_t *mtx = (pthread_mutex_t *)&alloc->lock;
    pthread_mutex_lock(mtx);
    uint64_t v = alloc->free_clusters;
    pthread_mutex_unlock(mtx);
    return v;
}

void ntfs_alloc_mft_zone(const ntfs_alloc_t *alloc,
                         ntfs_lcn_t *out_start, ntfs_lcn_t *out_end) {
    if (alloc == NULL) {
        if (out_start != NULL) {
            *out_start = 0;
        }
        if (out_end != NULL) {
            *out_end = 0;
        }
        return;
    }
    pthread_mutex_t *mtx = (pthread_mutex_t *)&alloc->lock;
    pthread_mutex_lock(mtx);
    if (out_start != NULL) {
        *out_start = alloc->mft_zone_start;
    }
    if (out_end != NULL) {
        *out_end = alloc->mft_zone_end;
    }
    pthread_mutex_unlock(mtx);
}

/* ==========================================================================
 * Helper: Replace mapping pairs & sizes of a non-resident attribute in an FRS
 * ========================================================================== */
static ntfs_err_t update_nonres_attr_in_frs(uint8_t *frs, size_t frs_size,
                                            size_t attr_off,
                                            const ntfs_runlist_t *rl,
                                            uint32_t bytes_per_cluster,
                                            uint64_t allocated_size,
                                            uint64_t data_size,
                                            uint64_t initialized_size) {
    ntfs_mft_hdr_t mhdr;
    ntfs_err_t err = ntfs_mft_parse_hdr(frs, frs_size, &mhdr);
    if (err != NTFS_OK) {
        return err;
    }

    ntfs_attr_hdr_t ahdr;
    err = ntfs_attr_parse_hdr(frs + attr_off, frs_size - attr_off, &ahdr);
    if (err != NTFS_OK || ahdr.non_resident == 0) {
        return NTFS_ERR_CORRUPT;
    }

    size_t mp_len = 0;
    err = ntfs_runlist_encode(rl, 0, rl->count, NULL, 0, &mp_len);
    if (err != NTFS_OK) {
        return err;
    }

    size_t new_attr_len = NTFS_ALIGN8((size_t)ahdr.mapping_pairs_offset + mp_len);
    size_t old_attr_len = (size_t)ahdr.length;
    if (new_attr_len > old_attr_len) {
        size_t delta = new_attr_len - old_attr_len;
        if ((size_t)mhdr.bytes_in_use + delta > frs_size) {
            return NTFS_ERR_NOSPC;
        }
        size_t tail_off = attr_off + old_attr_len;
        size_t tail_len = (size_t)mhdr.bytes_in_use - tail_off;
        memmove(frs + attr_off + new_attr_len, frs + tail_off, tail_len);
        mhdr.bytes_in_use += (uint32_t)delta;
    } else if (new_attr_len < old_attr_len) {
        size_t delta = old_attr_len - new_attr_len;
        size_t tail_off = attr_off + old_attr_len;
        size_t tail_len = (size_t)mhdr.bytes_in_use - tail_off;
        memmove(frs + attr_off + new_attr_len, frs + tail_off, tail_len);
        mhdr.bytes_in_use -= (uint32_t)delta;
        memset(frs + mhdr.bytes_in_use, 0, delta);
    }

    uint8_t *a = frs + attr_off;
    ntfs_put_le32(a + 0x04, (uint32_t)new_attr_len);
    uint64_t total_vcn = ntfs_runlist_total_clusters(rl);
    ntfs_vcn_t highest_vcn = (total_vcn > 0) ? (ntfs_vcn_t)(total_vcn - 1u) : -1;
    ntfs_put_sle64(a + 0x10, 0);
    ntfs_put_sle64(a + 0x18, highest_vcn);
    ntfs_put_le64(a + 0x28, allocated_size);
    ntfs_put_le64(a + 0x30, data_size);
    ntfs_put_le64(a + 0x38, initialized_size);
    if (ahdr.has_compressed_size && ahdr.mapping_pairs_offset >= 0x48u) {
        uint64_t comp_bytes = ntfs_runlist_physical_clusters(rl) * (uint64_t)bytes_per_cluster;
        ntfs_put_le64(a + 0x40, comp_bytes);
    }

    memset(a + ahdr.mapping_pairs_offset, 0, new_attr_len - ahdr.mapping_pairs_offset);
    size_t encoded = 0;
    err = ntfs_runlist_encode(rl, 0, rl->count,
                              a + ahdr.mapping_pairs_offset,
                              new_attr_len - ahdr.mapping_pairs_offset,
                              &encoded);
    if (err != NTFS_OK) {
        return err;
    }

    return ntfs_mft_write_hdr(frs, frs_size, &mhdr);
}

/* ==========================================================================
 * $MFT Expansion & $MFT:$BITMAP
 * ========================================================================== */
ntfs_err_t ntfs_mft_expand(ntfs_volume_t *vol, uint64_t min_records) {
    if (vol == NULL || vol->alloc == NULL) {
        return NTFS_ERR_INVAL;
    }
    if (vol->opts.read_only) {
        return NTFS_ERR_ROFS;
    }

    uint32_t frs_size  = vol->boot.mft_record_size;
    uint32_t clus_size = vol->boot.bytes_per_cluster;
    uint64_t add_recs  = (min_records < 16u) ? 16u : NTFS_ALIGN_UP(min_records, 16u);
    uint64_t add_bytes = 0;
    if (!ntfs_mul_u64(add_recs, frs_size, &add_bytes)) {
        return NTFS_ERR_OVERFLOW;
    }
    uint64_t add_clusters = (add_bytes + clus_size - 1u) / clus_size;
    if (add_clusters == 0) {
        add_clusters = 1u;
    }
    uint64_t actual_bytes = add_clusters * clus_size;
    uint64_t actual_recs  = actual_bytes / frs_size;

    uint64_t old_data_size = vol->mft_data_size;
    uint64_t old_rec_count = vol->mft_record_count;
    uint64_t new_data_size = 0;
    if (!ntfs_add_u64(old_data_size, actual_bytes, &new_data_size)) {
        return NTFS_ERR_OVERFLOW;
    }

    uint64_t cur_total_clus  = ntfs_runlist_total_clusters(&vol->mft_runlist);
    uint64_t need_total_clus = (new_data_size + clus_size - 1u) / clus_size;
    uint64_t alloc_clus      = (need_total_clus > cur_total_clus)
                                   ? (need_total_clus - cur_total_clus)
                                   : 0u;

    ntfs_runlist_t new_runs;
    ntfs_runlist_init(&new_runs);
    ntfs_err_t err = NTFS_OK;

    if (alloc_clus > 0) {
        ntfs_lcn_t hint_lcn = 0;
        if (vol->mft_runlist.count > 0) {
            const ntfs_run_t *last = &vol->mft_runlist.runs[vol->mft_runlist.count - 1u];
            if (last->lcn != NTFS_LCN_HOLE) {
                hint_lcn = last->lcn + (ntfs_lcn_t)last->len;
            }
        }
        err = ntfs_alloc_clusters(vol->alloc, alloc_clus, hint_lcn,
                                  (ntfs_vcn_t)cur_total_clus,
                                  NTFS_ALLOC_MFT, &new_runs);
        if (err != NTFS_OK) {
            ntfs_runlist_free(&new_runs);
            return err;
        }
    }

    ntfs_runlist_t merged;
    ntfs_runlist_init(&merged);
    for (size_t i = 0; i < vol->mft_runlist.count; ++i) {
        err = ntfs_runlist_append(&merged, vol->mft_runlist.runs[i].vcn,
                                  vol->mft_runlist.runs[i].lcn,
                                  vol->mft_runlist.runs[i].len);
        if (err != NTFS_OK) {
            break;
        }
    }
    if (err == NTFS_OK && new_runs.count > 0) {
        err = ntfs_runlist_merge(&merged, &new_runs);
    }
    if (err != NTFS_OK) {
        ntfs_runlist_free(&merged);
        (void)ntfs_free_clusters(vol->alloc, &new_runs);
        ntfs_runlist_free(&new_runs);
        return err;
    }

    /* Zero the ENTIRE new byte range [old_data_size, new_data_size) (including any
     * preallocated gap) on disk BEFORE exposing the new FRS slots in $MFT:$DATA. */
    uint8_t *zero_clus = (uint8_t *)calloc(1, clus_size);
    if (zero_clus == NULL) {
        ntfs_runlist_free(&merged);
        (void)ntfs_free_clusters(vol->alloc, &new_runs);
        ntfs_runlist_free(&new_runs);
        return NTFS_ERR_NOMEM;
    }
    uint64_t zoff = old_data_size;
    while (zoff < new_data_size) {
        ntfs_vcn_t vcn = (ntfs_vcn_t)(zoff / clus_size);
        uint32_t in_c  = (uint32_t)(zoff % clus_size);
        size_t take    = clus_size - in_c;
        if (zoff + take > new_data_size) {
            take = (size_t)(new_data_size - zoff);
        }
        ntfs_lcn_t lcn = NTFS_LCN_HOLE;
        uint64_t contig = 0;
        err = ntfs_runlist_vcn_to_lcn(&merged, vcn, &lcn, &contig);
        if (err != NTFS_OK || lcn == NTFS_LCN_HOLE) {
            err = (err == NTFS_OK) ? NTFS_ERR_CORRUPT : err;
            break;
        }
        err = ntfs_io_pwrite(vol->io, zero_clus, take, (uint64_t)lcn * clus_size + in_c);
        if (err != NTFS_OK) {
            break;
        }
        zoff += take;
    }
    free(zero_clus);
    if (err != NTFS_OK) {
        ntfs_runlist_free(&merged);
        (void)ntfs_free_clusters(vol->alloc, &new_runs);
        ntfs_runlist_free(&new_runs);
        return err;
    }

    /* Flush $Bitmap before committing new $MFT:$DATA runs */
    err = ntfs_alloc_flush(vol->alloc);
    if (err != NTFS_OK) {
        ntfs_runlist_free(&merged);
        (void)ntfs_free_clusters(vol->alloc, &new_runs);
        ntfs_runlist_free(&new_runs);
        return err;
    }

    /* Persist $MFT:$DATA via multi-extent ntfs_attr_persist_nonresident */
    ntfs_attr_handle_t mft_data;
    err = ntfs_attr_open(vol, NTFS_MFT_MFT, NTFS_AT_DATA, NULL, 0, &mft_data);
    if (err == NTFS_OK) {
        ntfs_runlist_free(&mft_data.runlist);
        mft_data.runlist = merged;
        ntfs_runlist_init(&merged);
        mft_data.allocated_size   = ntfs_runlist_total_clusters(&mft_data.runlist) * clus_size;
        mft_data.data_size        = new_data_size;
        mft_data.initialized_size = new_data_size;
        err = ntfs_attr_persist_nonresident(&mft_data);
        if (err == NTFS_OK) {
            pthread_rwlock_wrlock(&vol->mft_runlist_lock);
            ntfs_runlist_free(&vol->mft_runlist);
            vol->mft_runlist      = mft_data.runlist;
            ntfs_runlist_init(&mft_data.runlist);
            vol->mft_data_size    = new_data_size;
            vol->mft_record_count = old_rec_count + actual_recs;
            pthread_rwlock_unlock(&vol->mft_runlist_lock);
        }
        ntfs_attr_close(&mft_data);
    }
    ntfs_runlist_free(&merged);

    if (err != NTFS_OK) {
        (void)ntfs_free_clusters(vol->alloc, &new_runs);
        ntfs_runlist_free(&new_runs);
        return err;
    }
    ntfs_runlist_free(&new_runs);

    /* Expand $MFT:$BITMAP if needed (in 8-byte / 64-record increments) */
    uint64_t needed_bm_bytes = NTFS_ALIGN8((vol->mft_record_count + 7u) / 8u);
    ntfs_attr_handle_t mft_bm;
    err = ntfs_attr_open(vol, NTFS_MFT_MFT, NTFS_AT_BITMAP, NULL, 0, &mft_bm);
    if (err == NTFS_OK) {
        if (needed_bm_bytes > mft_bm.data_size) {
            size_t extra = (size_t)(needed_bm_bytes - mft_bm.data_size);
            uint8_t *zeros = (uint8_t *)calloc(1, extra);
            if (zeros != NULL) {
                size_t wr = 0;
                err = ntfs_attr_pwrite(&mft_bm, zeros, extra, mft_bm.data_size, &wr);
                free(zeros);
            } else {
                err = NTFS_ERR_NOMEM;
            }
        }
        ntfs_attr_close(&mft_bm);
    }

    if (err != NTFS_OK) {
        /* Clamp mft_record_count to bitmap capacity so allocs don't loop-expand */
        pthread_rwlock_wrlock(&vol->mft_runlist_lock);
        vol->mft_record_count = old_rec_count;
        pthread_rwlock_unlock(&vol->mft_runlist_lock);
        return err;
    }

    (void)ntfs_mft_sync_mirror(vol);
    return NTFS_OK;
}

/* ==========================================================================
 * $BadClus (MFT #8, "$Bad" stream) Management
 * ========================================================================== */
static const uint8_t NTFS_BAD_STREAM_UTF16LE[8] = {
    '$', 0, 'B', 0, 'a', 0, 'd', 0
};

ntfs_err_t ntfs_badclus_is_bad(ntfs_volume_t *vol, ntfs_lcn_t lcn, bool *out_is_bad) {
    if (vol == NULL || out_is_bad == NULL) {
        return NTFS_ERR_INVAL;
    }
    *out_is_bad = false;
    if (lcn < 0 || (uint64_t)lcn >= vol->boot.total_clusters) {
        return NTFS_ERR_RANGE;
    }

    ntfs_attr_handle_t bad;
    ntfs_err_t err = ntfs_attr_open(vol, NTFS_MFT_BADCLUS, NTFS_AT_DATA,
                                    NTFS_BAD_STREAM_UTF16LE, 4, &bad);
    if (err == NTFS_ERR_NOENT) {
        return NTFS_OK;
    }
    if (err != NTFS_OK) {
        return err;
    }

    ntfs_lcn_t mapped = NTFS_LCN_HOLE;
    uint64_t contig = 0;
    err = ntfs_runlist_vcn_to_lcn(&bad.runlist, (ntfs_vcn_t)lcn, &mapped, &contig);
    ntfs_attr_close(&bad);
    if (err == NTFS_ERR_NOENT) {
        *out_is_bad = false;
        return NTFS_OK;
    }
    if (err != NTFS_OK) {
        return err;
    }
    *out_is_bad = (mapped != NTFS_LCN_HOLE);
    return NTFS_OK;
}

ntfs_err_t ntfs_badclus_mark(ntfs_volume_t *vol, ntfs_lcn_t lcn, uint64_t count) {
    if (vol == NULL) {
        return NTFS_ERR_INVAL;
    }
    if (count == 0) {
        return NTFS_OK;
    }
    if (lcn < 0 || (uint64_t)lcn >= vol->boot.total_clusters ||
        count > vol->boot.total_clusters - (uint64_t)lcn) {
        return NTFS_ERR_RANGE;
    }
    if (vol->opts.read_only) {
        return NTFS_ERR_ROFS;
    }

    if (vol->alloc != NULL) {
        ntfs_err_t berr = ntfs_bitmap_mark_range(vol->alloc, lcn, count, true);
        if (berr != NTFS_OK) {
            return berr;
        }
    }

    ntfs_attr_handle_t bad;
    ntfs_err_t err = ntfs_attr_open(vol, NTFS_MFT_BADCLUS, NTFS_AT_DATA,
                                    NTFS_BAD_STREAM_UTF16LE, 4, &bad);
    if (err != NTFS_OK) {
        return err;
    }

    /* Ensure bad.runlist spans [0, total_clusters) with sparse holes before merging patch */
    if (bad.runlist.count == 0) {
        err = ntfs_runlist_append(&bad.runlist, 0, NTFS_LCN_HOLE, vol->boot.total_clusters);
    } else {
        if (bad.runlist.runs[0].vcn > 0) {
            ntfs_runlist_t lead;
            ntfs_runlist_init(&lead);
            err = ntfs_runlist_append(&lead, 0, NTFS_LCN_HOLE, (uint64_t)bad.runlist.runs[0].vcn);
            if (err == NTFS_OK) {
                err = ntfs_runlist_merge(&lead, &bad.runlist);
            }
            if (err == NTFS_OK) {
                ntfs_runlist_free(&bad.runlist);
                bad.runlist = lead;
            } else {
                ntfs_runlist_free(&lead);
            }
        }
        uint64_t cur_end = ntfs_runlist_total_clusters(&bad.runlist);
        if (err == NTFS_OK && cur_end < vol->boot.total_clusters) {
            err = ntfs_runlist_append(&bad.runlist, (ntfs_vcn_t)cur_end, NTFS_LCN_HOLE,
                                      vol->boot.total_clusters - cur_end);
        }
    }
    if (err != NTFS_OK) {
        ntfs_attr_close(&bad);
        return err;
    }

    ntfs_runlist_t patch;
    ntfs_runlist_init(&patch);
    err = ntfs_runlist_append(&patch, (ntfs_vcn_t)lcn, lcn, count);
    if (err == NTFS_OK) {
        err = ntfs_runlist_merge(&bad.runlist, &patch);
    }
    ntfs_runlist_free(&patch);
    if (err != NTFS_OK) {
        ntfs_attr_close(&bad);
        return err;
    }

    uint32_t frs_size = vol->boot.mft_record_size;
    uint8_t *frs = (uint8_t *)malloc(frs_size);
    if (frs == NULL) {
        ntfs_attr_close(&bad);
        return NTFS_ERR_NOMEM;
    }
    err = ntfs_mft_read_record(vol, NTFS_MFT_BADCLUS, frs);
    if (err == NTFS_OK) {
        ntfs_attr_hdr_t hdr;
        size_t off = 0;
        err = ntfs_frs_find_attr(frs, frs_size, NTFS_AT_DATA,
                                 NTFS_BAD_STREAM_UTF16LE, 4, &hdr, &off);
        if (err == NTFS_OK) {
            uint64_t total_bytes = vol->boot.total_clusters * vol->boot.bytes_per_cluster;
            err = update_nonres_attr_in_frs(frs, frs_size, off, &bad.runlist,
                                            vol->boot.bytes_per_cluster,
                                            total_bytes, total_bytes, 0);
            if (err == NTFS_OK) {
                err = ntfs_mft_write_record(vol, NTFS_MFT_BADCLUS, frs);
            }
        }
    }
    free(frs);
    ntfs_attr_close(&bad);
    return err;
}

ntfs_err_t ntfs_badclus_clear_all(ntfs_volume_t *vol) {
    if (vol == NULL) {
        return NTFS_ERR_INVAL;
    }
    if (vol->opts.read_only) {
        return NTFS_ERR_ROFS;
    }

    uint32_t frs_size = vol->boot.mft_record_size;
    uint8_t *frs = (uint8_t *)malloc(frs_size);
    if (frs == NULL) {
        return NTFS_ERR_NOMEM;
    }
    ntfs_err_t err = ntfs_mft_read_record(vol, NTFS_MFT_BADCLUS, frs);
    if (err == NTFS_OK) {
        ntfs_attr_hdr_t hdr;
        size_t off = 0;
        err = ntfs_frs_find_attr(frs, frs_size, NTFS_AT_DATA,
                                 NTFS_BAD_STREAM_UTF16LE, 4, &hdr, &off);
        if (err == NTFS_OK) {
            ntfs_runlist_t empty;
            ntfs_runlist_init(&empty);
            err = ntfs_runlist_append(&empty, 0, NTFS_LCN_HOLE, vol->boot.total_clusters);
            if (err == NTFS_OK) {
                uint64_t total_bytes = vol->boot.total_clusters * vol->boot.bytes_per_cluster;
                err = update_nonres_attr_in_frs(frs, frs_size, off, &empty,
                                                vol->boot.bytes_per_cluster,
                                                total_bytes, total_bytes, 0);
                if (err == NTFS_OK) {
                    err = ntfs_mft_write_record(vol, NTFS_MFT_BADCLUS, frs);
                }
            }
            ntfs_runlist_free(&empty);
        }
    }
    free(frs);
    return err;
}
