#ifndef NTFS_RUNLIST_H
#define NTFS_RUNLIST_H

#include "ntfs/types.h"

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Decoded NTFS Mapping Pairs (Data Runs / MCB Extent List).
 * Sorted contiguous array of (vcn, lcn, len) runs where lcn == NTFS_LCN_HOLE (-1)
 * represents a sparse (unallocated) run.
 */
typedef struct ntfs_run {
    ntfs_vcn_t vcn; /* Starting VCN */
    ntfs_lcn_t lcn; /* Starting LCN, or NTFS_LCN_HOLE (-1) for sparse run */
    uint64_t   len; /* Run length in clusters (> 0) */
} ntfs_run_t;

typedef struct ntfs_runlist {
    ntfs_run_t *runs;
    size_t      count;
    size_t      capacity;
    size_t      last_hint; /* O(1) sequential-access lookup cursor */
} ntfs_runlist_t;

void       ntfs_runlist_init(ntfs_runlist_t *rl);
void       ntfs_runlist_free(ntfs_runlist_t *rl);
ntfs_err_t ntfs_runlist_reserve(ntfs_runlist_t *rl, size_t cap);
ntfs_err_t ntfs_runlist_append(ntfs_runlist_t *rl, ntfs_vcn_t vcn,
                               ntfs_lcn_t lcn, uint64_t len);

/*
 * Decode on-disk mapping pairs starting at lowest_vcn.
 * Validates len_size (1..8), off_size (0..8), no VCN overflow, and LCN bounds
 * against total_clusters (pass 0 to skip upper-bound check during bootstrap).
 */
ntfs_err_t ntfs_runlist_decode(const uint8_t *mp, size_t mp_len,
                               ntfs_vcn_t lowest_vcn, uint64_t total_clusters,
                               ntfs_runlist_t *out_rl);

/*
 * Encode runs [start_idx .. start_idx + run_count) into minimal NTFS mapping
 * pairs (terminated by 0x00). If out_buf is NULL, computes exact byte size in *out_len.
 */
ntfs_err_t ntfs_runlist_encode(const ntfs_runlist_t *rl,
                               size_t start_idx, size_t run_count,
                               uint8_t *out_buf, size_t out_cap,
                               size_t *out_len);

/*
 * Lookup VCN in runlist (O(1) sequential hint, O(log N) binary search).
 * Outputs mapped LCN (or NTFS_LCN_HOLE) and remaining contiguous clusters from vcn.
 * Returns NTFS_ERR_NOENT if vcn is beyond the end of the runlist.
 */
ntfs_err_t ntfs_runlist_vcn_to_lcn(ntfs_runlist_t *rl, ntfs_vcn_t vcn,
                                   ntfs_lcn_t *out_lcn, uint64_t *out_contig);

/* Truncate runlist to at most new_total_clusters VCNs (splitting the final run if needed). */
ntfs_err_t ntfs_runlist_truncate(ntfs_runlist_t *rl, uint64_t new_total_clusters);

/* Merge two adjacent/overlapping runlists (b overwrites overlapping VCNs in a). */
ntfs_err_t ntfs_runlist_merge(ntfs_runlist_t *dst, const ntfs_runlist_t *src);

/* Compute total logical clusters and total physical (non-sparse) clusters. */
uint64_t   ntfs_runlist_total_clusters(const ntfs_runlist_t *rl);
uint64_t   ntfs_runlist_physical_clusters(const ntfs_runlist_t *rl);

#ifdef __cplusplus
}
#endif

#endif /* NTFS_RUNLIST_H */
