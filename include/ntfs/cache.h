#ifndef NTFS_CACHE_H
#define NTFS_CACHE_H

#include "ntfs/types.h"

#ifdef __cplusplus
extern "C" {
#endif

/* ==========================================================================
 * Sharded RW-Locked Metadata LRU Caches (MFT Records & INDX Blocks)
 * Tracks per-entry dirty state and oldest_lsn/newest_lsn for WAL ordering.
 * Per docs/spec/ntfs-runtime.md §4.2
 * ========================================================================== */

typedef struct ntfs_mft_cache  ntfs_mft_cache_t;
typedef struct ntfs_indx_cache ntfs_indx_cache_t;

/* Callback invoked when evicting or flushing a dirty cached record/block */
typedef ntfs_err_t (*ntfs_mft_flush_cb)(void *ctx, ntfs_mft_no_t mft_no,
                                        const uint8_t *data, size_t len);
typedef ntfs_err_t (*ntfs_indx_flush_cb)(void *ctx, ntfs_mft_no_t dir_mft_no,
                                         ntfs_vcn_t vcn, const uint8_t *data,
                                         size_t len);

/* MFT Record Cache */
ntfs_err_t ntfs_mft_cache_create(size_t max_entries, size_t record_size,
                                 ntfs_mft_flush_cb flush_cb, void *flush_ctx,
                                 ntfs_mft_cache_t **out_cache);
void       ntfs_mft_cache_destroy(ntfs_mft_cache_t *cache);

bool       ntfs_mft_cache_get(ntfs_mft_cache_t *cache, ntfs_mft_no_t mft_no,
                              uint8_t *out_buf);
ntfs_err_t ntfs_mft_cache_put(ntfs_mft_cache_t *cache, ntfs_mft_no_t mft_no,
                              const uint8_t *buf, bool dirty, ntfs_lsn_t lsn);
void       ntfs_mft_cache_invalidate(ntfs_mft_cache_t *cache, ntfs_mft_no_t mft_no);
void       ntfs_mft_cache_invalidate_all(ntfs_mft_cache_t *cache);
ntfs_err_t ntfs_mft_cache_flush_to_lsn(ntfs_mft_cache_t *cache, ntfs_lsn_t max_lsn);
ntfs_err_t ntfs_mft_cache_flush_all(ntfs_mft_cache_t *cache);

/* INDX Block Cache */
ntfs_err_t ntfs_indx_cache_create(size_t max_entries, size_t block_size,
                                  ntfs_indx_flush_cb flush_cb, void *flush_ctx,
                                  ntfs_indx_cache_t **out_cache);
void       ntfs_indx_cache_destroy(ntfs_indx_cache_t *cache);

bool       ntfs_indx_cache_get(ntfs_indx_cache_t *cache, ntfs_mft_no_t dir_mft_no,
                               ntfs_vcn_t vcn, uint8_t *out_buf);
ntfs_err_t ntfs_indx_cache_put(ntfs_indx_cache_t *cache, ntfs_mft_no_t dir_mft_no,
                               ntfs_vcn_t vcn, const uint8_t *buf,
                               bool dirty, ntfs_lsn_t lsn);
void       ntfs_indx_cache_invalidate_dir(ntfs_indx_cache_t *cache,
                                          ntfs_mft_no_t dir_mft_no);
void       ntfs_indx_cache_invalidate_all(ntfs_indx_cache_t *cache);
ntfs_err_t ntfs_indx_cache_flush_all(ntfs_indx_cache_t *cache);

#ifdef __cplusplus
}
#endif

#endif /* NTFS_CACHE_H */
