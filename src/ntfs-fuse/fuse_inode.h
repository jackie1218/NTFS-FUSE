#ifndef NTFS_FUSE_INODE_H
#define NTFS_FUSE_INODE_H

#ifndef FUSE_USE_VERSION
#define FUSE_USE_VERSION 312
#endif

#include "ntfs/types.h"

#include <fuse3/fuse_lowlevel.h>

#include <pthread.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <time.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ==========================================================================
 * Bijective Mapping: FUSE Inode ID <-> NTFS 48-bit MFT Record Number
 *   FUSE_ROOT_ID (1) <-> NTFS_MFT_ROOT (5)
 * ========================================================================== */
static inline fuse_ino_t ntfs_mft_to_ino(ntfs_mft_no_t mft_no) {
    if (mft_no == NTFS_MFT_ROOT) {
        return FUSE_ROOT_ID;
    }
    if (mft_no == FUSE_ROOT_ID) {
        return (fuse_ino_t)NTFS_MFT_ROOT;
    }
    if (mft_no == 0) {
        return (fuse_ino_t)NTFS_MFT_NO_MASK;
    }
    return (fuse_ino_t)mft_no;
}

static inline ntfs_mft_no_t ntfs_ino_to_mft(fuse_ino_t ino) {
    if (ino == FUSE_ROOT_ID) {
        return NTFS_MFT_ROOT;
    }
    if (ino == (fuse_ino_t)NTFS_MFT_ROOT) {
        return FUSE_ROOT_ID;
    }
    if (ino == (fuse_ino_t)NTFS_MFT_NO_MASK) {
        return 0;
    }
    return (ntfs_mft_no_t)ino;
}

/* ==========================================================================
 * Inode Entry & Sharded Hash Table
 * ========================================================================== */
#define NTFS_INODE_SHARDS       64u
#define NTFS_INODE_BUCKETS      64u /* Per shard (4096 total buckets) */

typedef struct ntfs_fuse_inode {
    fuse_ino_t               ino;
    ntfs_mft_no_t            mft_no;
    uint16_t                 seq_no;

    uint64_t                 lookup_refcount;
    uint32_t                 pin_count;
    uint32_t                 open_count;

    pthread_rwlock_t         rwlock;

    /* Metadata snapshot for keep_cache coherency on open() / opendir() */
    bool                     has_cached_meta;
    uint64_t                 cached_size;
    struct timespec          cached_mtime;

    /* Set when unlinked/overwritten while open_count > 0; reclaimed on last close */
    bool                     pending_reclaim;

    struct ntfs_fuse_inode  *next;
} ntfs_fuse_inode_t;

typedef struct ntfs_inode_shard {
    pthread_mutex_t          lock;
    ntfs_fuse_inode_t       *buckets[NTFS_INODE_BUCKETS];
} ntfs_inode_shard_t;

typedef struct ntfs_inode_table {
    ntfs_inode_shard_t       shards[NTFS_INODE_SHARDS];
    _Atomic uint64_t         active_inodes;
} ntfs_inode_table_t;

/* Initialize inode table and pre-populate FUSE_ROOT_ID -> MFT #5. */
ntfs_err_t ntfs_inode_table_init(ntfs_inode_table_t *tbl, uint16_t root_seq_no);

/* Destroy all remaining inodes and locks (call after FUSE session ends). */
void ntfs_inode_table_destroy(ntfs_inode_table_t *tbl);

/*
 * Lookup or insert an inode by (mft_no, seq_no).
 * If add_lookup_ref is true, increments FUSE lookup_refcount by 1.
 * Always increments pin_count by 1; caller MUST call ntfs_inode_unpin().
 */
ntfs_fuse_inode_t *ntfs_inode_lookup_or_create(ntfs_inode_table_t *tbl,
                                               ntfs_mft_no_t mft_no,
                                               uint16_t seq_no,
                                               bool add_lookup_ref);

/*
 * Lookup an existing inode by FUSE inode ID and increment pin_count.
 * Returns NULL if not present in the table.
 * Caller MUST call ntfs_inode_unpin().
 */
ntfs_fuse_inode_t *ntfs_inode_get(ntfs_inode_table_t *tbl, fuse_ino_t ino);

/* Decrement pin_count and reclaim inode if all refcounts reach zero. */
void ntfs_inode_unpin(ntfs_inode_table_t *tbl, ntfs_fuse_inode_t *inode);

/* Decrement FUSE lookup_refcount by nlookup and reclaim if zero. */
void ntfs_inode_forget(ntfs_inode_table_t *tbl, fuse_ino_t ino, uint64_t nlookup);

/* Batch forget handler for FUSE forget_multi(). */
void ntfs_inode_forget_multi(ntfs_inode_table_t *tbl, size_t count,
                             const struct fuse_forget_data *forgets);

/* Per-inode RW lock helpers */
static inline void ntfs_inode_rdlock(ntfs_fuse_inode_t *inode) {
    pthread_rwlock_rdlock(&inode->rwlock);
}

static inline void ntfs_inode_wrlock(ntfs_fuse_inode_t *inode) {
    pthread_rwlock_wrlock(&inode->rwlock);
}

static inline void ntfs_inode_unlock(ntfs_fuse_inode_t *inode) {
    pthread_rwlock_unlock(&inode->rwlock);
}

/* Deadlock-free ordered write-locking of 2..4 inodes (ascending mft_no). */
void ntfs_inode_wrlock_pair(ntfs_fuse_inode_t *a, ntfs_fuse_inode_t *b);
void ntfs_inode_unlock_pair(ntfs_fuse_inode_t *a, ntfs_fuse_inode_t *b);
void ntfs_inode_wrlock_sorted(ntfs_fuse_inode_t **inodes, size_t count);
void ntfs_inode_unlock_sorted(ntfs_fuse_inode_t **inodes, size_t count);

/* Thread-safe metadata cache & deferred-reclaim helpers (under inode shard lock). */
void     ntfs_inode_update_meta(ntfs_inode_table_t *tbl, ntfs_fuse_inode_t *inode,
                                uint64_t size, struct timespec mtime);
void     ntfs_inode_invalidate_meta(ntfs_inode_table_t *tbl, ntfs_fuse_inode_t *inode);
bool     ntfs_inode_check_and_update_meta(ntfs_inode_table_t *tbl,
                                          ntfs_fuse_inode_t *inode,
                                          uint64_t size, struct timespec mtime,
                                          bool allow_keep_cache);
uint32_t ntfs_inode_get_open_count(ntfs_inode_table_t *tbl, ntfs_fuse_inode_t *inode);
void     ntfs_inode_set_pending_reclaim(ntfs_inode_table_t *tbl,
                                        ntfs_fuse_inode_t *inode, bool pending);
bool     ntfs_inode_take_reclaim_if_closed(ntfs_inode_table_t *tbl,
                                           ntfs_fuse_inode_t *inode);
void     ntfs_inode_drain_pending_reclaim(ntfs_inode_table_t *tbl,
                                          void (*reclaim_cb)(ntfs_mft_no_t mft_no, void *ctx),
                                          void *ctx);

/* ==========================================================================
 * Open File / Directory Handle Table (ntfs_fh_t)
 * ========================================================================== */
#define NTFS_FH_SHARDS          16u
#define NTFS_FH_BUCKETS         64u

typedef struct ntfs_fh {
    uint64_t                 fh_id;
    fuse_ino_t               ino;
    ntfs_mft_no_t            mft_no;
    ntfs_fuse_inode_t       *inode;
    uint32_t                 refcount; /* Protected by owning fh shard lock */
    int                      open_flags;
    bool                     is_dir;
    bool                     dirty;
    pthread_mutex_t          lock;
    struct ntfs_fh          *next;
} ntfs_fh_t;

typedef struct ntfs_fh_shard {
    pthread_mutex_t          lock;
    ntfs_fh_t               *buckets[NTFS_FH_BUCKETS];
} ntfs_fh_shard_t;

typedef struct ntfs_fh_table {
    ntfs_fh_shard_t          shards[NTFS_FH_SHARDS];
    _Atomic uint64_t         next_id;
    _Atomic uint64_t         open_handles;
} ntfs_fh_table_t;

ntfs_err_t ntfs_fh_table_init(ntfs_fh_table_t *tbl);
void       ntfs_fh_table_destroy(ntfs_fh_table_t *tbl, ntfs_inode_table_t *ino_tbl);

/* Allocate and register a new open handle (increments inode->open_count). */
ntfs_err_t ntfs_fh_open(ntfs_fh_table_t *fh_tbl, ntfs_inode_table_t *ino_tbl,
                        ntfs_fuse_inode_t *inode, int open_flags, bool is_dir,
                        ntfs_fh_t **out_fh);

/*
 * Lookup an open handle by fh_id and increment its refcount (returns NULL if invalid).
 * Caller MUST call ntfs_fh_put() when finished using the handle.
 */
ntfs_fh_t *ntfs_fh_get(ntfs_fh_table_t *fh_tbl, uint64_t fh_id);

/* Drop a reference acquired via ntfs_fh_get(); frees handle if refcount reaches 0. */
void       ntfs_fh_put(ntfs_fh_table_t *fh_tbl, ntfs_inode_table_t *ino_tbl,
                       ntfs_fh_t *fh);

/* Unlink handle from table and drop table reference (frees when last ref drops). */
void       ntfs_fh_close(ntfs_fh_table_t *fh_tbl, ntfs_inode_table_t *ino_tbl,
                         uint64_t fh_id);

#ifdef __cplusplus
}
#endif

#endif /* NTFS_FUSE_INODE_H */
