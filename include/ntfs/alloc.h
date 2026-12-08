#ifndef NTFS_ALLOC_H
#define NTFS_ALLOC_H

#include "ntfs/runlist.h"
#include "ntfs/types.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Cluster allocation policy flags */
enum {
    NTFS_ALLOC_DATA         = 0x0000u, /* General data: avoid MFT zone unless shrunk */
    NTFS_ALLOC_MFT          = 0x0001u, /* $MFT expansion: prefer MFT zone */
    NTFS_ALLOC_CONTIGUOUS   = 0x0002u  /* Require single contiguous run */
};

/* Opaque volume cluster allocator ($Bitmap + MFT zone + CachedRuns) */
typedef struct ntfs_alloc ntfs_alloc_t;

/* Initialize allocator by loading $Bitmap (MFT #6) and setting up MFT zone (tier 0..4). */
ntfs_err_t ntfs_alloc_init(ntfs_volume_t *vol, uint32_t mft_zone_tier,
                           ntfs_alloc_t **out_alloc);
void       ntfs_alloc_destroy(ntfs_alloc_t *alloc);

/* Flush dirty $Bitmap pages to disk. */
ntfs_err_t ntfs_alloc_flush(ntfs_alloc_t *alloc);

/*
 * Allocate count clusters starting near hint_lcn (0 = auto cursor).
 * Appends allocated run(s) starting at start_vcn to out_rl.
 */
ntfs_err_t ntfs_alloc_clusters(ntfs_alloc_t *alloc, uint64_t count,
                               ntfs_lcn_t hint_lcn, ntfs_vcn_t start_vcn,
                               uint32_t flags, ntfs_runlist_t *out_rl);

/* Free clusters described by a runlist (skips sparse holes). */
ntfs_err_t ntfs_free_clusters(ntfs_alloc_t *alloc, const ntfs_runlist_t *rl);

/* Free a single contiguous cluster range [lcn, lcn + count). */
ntfs_err_t ntfs_free_cluster_range(ntfs_alloc_t *alloc, ntfs_lcn_t lcn, uint64_t count);

/* Direct $Bitmap bit query/mutation (used by allocator & chkdsk). */
ntfs_err_t ntfs_bitmap_is_allocated(ntfs_alloc_t *alloc, ntfs_lcn_t lcn, bool *out_alloc);
ntfs_err_t ntfs_bitmap_mark_range(ntfs_alloc_t *alloc, ntfs_lcn_t lcn,
                                  uint64_t count, bool allocated);

/* Query free cluster statistics (for statfs). */
uint64_t   ntfs_alloc_free_clusters(const ntfs_alloc_t *alloc);
void       ntfs_alloc_mft_zone(const ntfs_alloc_t *alloc,
                               ntfs_lcn_t *out_start, ntfs_lcn_t *out_end);

/* Expand $MFT:$DATA and $MFT:$BITMAP by at least min_records (rounded to 16-record chunks). */
ntfs_err_t ntfs_mft_expand(ntfs_volume_t *vol, uint64_t min_records);

/* $BadClus (MFT #8) management */
ntfs_err_t ntfs_badclus_mark(ntfs_volume_t *vol, ntfs_lcn_t lcn, uint64_t count);
ntfs_err_t ntfs_badclus_is_bad(ntfs_volume_t *vol, ntfs_lcn_t lcn, bool *out_is_bad);
ntfs_err_t ntfs_badclus_clear_all(ntfs_volume_t *vol); /* For chkdsk /B */

#ifdef __cplusplus
}
#endif

#endif /* NTFS_ALLOC_H */
