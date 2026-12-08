#include "fuse_inode.h"

#include <stdlib.h>
#include <string.h>

/* SplitMix64 hash for uniform distribution across shards and buckets */
static inline uint64_t hash_u64(uint64_t x) {
    x += 0x9E3779B97F4A7C15ULL;
    x = (x ^ (x >> 30)) * 0xBF58476D1CE4E5B9ULL;
    x = (x ^ (x >> 27)) * 0x94D049BB133111EBULL;
    return x ^ (x >> 31);
}

static inline size_t inode_shard_idx(fuse_ino_t ino) {
    return (size_t)(hash_u64((uint64_t)ino) & (NTFS_INODE_SHARDS - 1u));
}

static inline size_t inode_bucket_idx(fuse_ino_t ino) {
    return (size_t)((hash_u64((uint64_t)ino) >> 16) & (NTFS_INODE_BUCKETS - 1u));
}

static inline size_t fh_shard_idx(uint64_t fh_id) {
    return (size_t)(hash_u64(fh_id) & (NTFS_FH_SHARDS - 1u));
}

static inline size_t fh_bucket_idx(uint64_t fh_id) {
    return (size_t)((hash_u64(fh_id) >> 16) & (NTFS_FH_BUCKETS - 1u));
}

static void inode_free(ntfs_fuse_inode_t *inode) {
    if (inode == NULL) {
        return;
    }
    pthread_rwlock_destroy(&inode->rwlock);
    free(inode);
}

/* Must be called with shard->lock held. Unlinks and returns inode if reclaimable. */
static ntfs_fuse_inode_t *inode_try_unlink_locked(ntfs_inode_table_t *tbl,
                                                  ntfs_inode_shard_t *shard,
                                                  size_t bkt,
                                                  ntfs_fuse_inode_t *target) {
    if (target->ino == FUSE_ROOT_ID) {
        return NULL;
    }
    if (target->lookup_refcount != 0 || target->pin_count != 0 ||
        target->open_count != 0 || target->pending_reclaim) {
        return NULL;
    }
    ntfs_fuse_inode_t **pp = &shard->buckets[bkt];
    while (*pp != NULL) {
        if (*pp == target) {
            *pp = target->next;
            target->next = NULL;
            atomic_fetch_sub_explicit(&tbl->active_inodes, 1u, memory_order_relaxed);
            return target;
        }
        pp = &(*pp)->next;
    }
    return NULL;
}

ntfs_err_t ntfs_inode_table_init(ntfs_inode_table_t *tbl, uint16_t root_seq_no) {
    if (tbl == NULL) {
        return NTFS_ERR_INVAL;
    }
    memset(tbl, 0, sizeof(*tbl));
    atomic_init(&tbl->active_inodes, 0u);

    for (size_t i = 0; i < NTFS_INODE_SHARDS; i++) {
        if (pthread_mutex_init(&tbl->shards[i].lock, NULL) != 0) {
            for (size_t j = 0; j < i; j++) {
                pthread_mutex_destroy(&tbl->shards[j].lock);
            }
            return NTFS_ERR_NOMEM;
        }
    }

    /* Pre-insert root inode (FUSE_ROOT_ID = 1 -> MFT #5) with lookup_refcount = 1 */
    ntfs_fuse_inode_t *root = ntfs_inode_lookup_or_create(tbl, NTFS_MFT_ROOT, root_seq_no, true);
    if (root == NULL) {
        ntfs_inode_table_destroy(tbl);
        return NTFS_ERR_NOMEM;
    }
    ntfs_inode_unpin(tbl, root);
    return NTFS_OK;
}

void ntfs_inode_table_destroy(ntfs_inode_table_t *tbl) {
    if (tbl == NULL) {
        return;
    }
    for (size_t i = 0; i < NTFS_INODE_SHARDS; i++) {
        ntfs_inode_shard_t *shard = &tbl->shards[i];
        pthread_mutex_lock(&shard->lock);
        for (size_t b = 0; b < NTFS_INODE_BUCKETS; b++) {
            ntfs_fuse_inode_t *cur = shard->buckets[b];
            shard->buckets[b] = NULL;
            while (cur != NULL) {
                ntfs_fuse_inode_t *next = cur->next;
                inode_free(cur);
                cur = next;
            }
        }
        pthread_mutex_unlock(&shard->lock);
        pthread_mutex_destroy(&shard->lock);
    }
    atomic_store_explicit(&tbl->active_inodes, 0u, memory_order_relaxed);
}

ntfs_fuse_inode_t *ntfs_inode_lookup_or_create(ntfs_inode_table_t *tbl,
                                               ntfs_mft_no_t mft_no,
                                               uint16_t seq_no,
                                               bool add_lookup_ref) {
    if (tbl == NULL) {
        return NULL;
    }
    fuse_ino_t ino = ntfs_mft_to_ino(mft_no);
    size_t sidx = inode_shard_idx(ino);
    size_t bidx = inode_bucket_idx(ino);
    ntfs_inode_shard_t *shard = &tbl->shards[sidx];

    pthread_mutex_lock(&shard->lock);
    for (ntfs_fuse_inode_t *cur = shard->buckets[bidx]; cur != NULL; cur = cur->next) {
        if (cur->ino == ino) {
            if (cur->seq_no != seq_no) {
                cur->seq_no = seq_no;
                cur->has_cached_meta = false;
            }
            if (add_lookup_ref) {
                cur->lookup_refcount++;
            }
            cur->pin_count++;
            pthread_mutex_unlock(&shard->lock);
            return cur;
        }
    }

    ntfs_fuse_inode_t *node = calloc(1u, sizeof(*node));
    if (node == NULL) {
        pthread_mutex_unlock(&shard->lock);
        return NULL;
    }
    if (pthread_rwlock_init(&node->rwlock, NULL) != 0) {
        free(node);
        pthread_mutex_unlock(&shard->lock);
        return NULL;
    }

    node->ino             = ino;
    node->mft_no          = mft_no;
    node->seq_no          = seq_no;
    node->lookup_refcount = add_lookup_ref ? 1u : 0u;
    node->pin_count       = 1u;
    node->open_count      = 0u;
    node->next            = shard->buckets[bidx];
    shard->buckets[bidx]  = node;
    atomic_fetch_add_explicit(&tbl->active_inodes, 1u, memory_order_relaxed);

    pthread_mutex_unlock(&shard->lock);
    return node;
}

ntfs_fuse_inode_t *ntfs_inode_get(ntfs_inode_table_t *tbl, fuse_ino_t ino) {
    if (tbl == NULL || ino == 0) {
        return NULL;
    }
    size_t sidx = inode_shard_idx(ino);
    size_t bidx = inode_bucket_idx(ino);
    ntfs_inode_shard_t *shard = &tbl->shards[sidx];

    pthread_mutex_lock(&shard->lock);
    for (ntfs_fuse_inode_t *cur = shard->buckets[bidx]; cur != NULL; cur = cur->next) {
        if (cur->ino == ino) {
            cur->pin_count++;
            pthread_mutex_unlock(&shard->lock);
            return cur;
        }
    }
    pthread_mutex_unlock(&shard->lock);
    return NULL;
}

void ntfs_inode_unpin(ntfs_inode_table_t *tbl, ntfs_fuse_inode_t *inode) {
    if (tbl == NULL || inode == NULL) {
        return;
    }
    fuse_ino_t ino = inode->ino;
    size_t sidx = inode_shard_idx(ino);
    size_t bidx = inode_bucket_idx(ino);
    ntfs_inode_shard_t *shard = &tbl->shards[sidx];

    pthread_mutex_lock(&shard->lock);
    if (inode->pin_count > 0) {
        inode->pin_count--;
    }
    ntfs_fuse_inode_t *to_free = inode_try_unlink_locked(tbl, shard, bidx, inode);
    pthread_mutex_unlock(&shard->lock);

    inode_free(to_free);
}

void ntfs_inode_forget(ntfs_inode_table_t *tbl, fuse_ino_t ino, uint64_t nlookup) {
    if (tbl == NULL || ino == 0 || ino == FUSE_ROOT_ID) {
        return;
    }
    size_t sidx = inode_shard_idx(ino);
    size_t bidx = inode_bucket_idx(ino);
    ntfs_inode_shard_t *shard = &tbl->shards[sidx];

    ntfs_fuse_inode_t *to_free = NULL;
    pthread_mutex_lock(&shard->lock);
    for (ntfs_fuse_inode_t *cur = shard->buckets[bidx]; cur != NULL; cur = cur->next) {
        if (cur->ino == ino) {
            if (nlookup >= cur->lookup_refcount) {
                cur->lookup_refcount = 0;
            } else {
                cur->lookup_refcount -= nlookup;
            }
            to_free = inode_try_unlink_locked(tbl, shard, bidx, cur);
            break;
        }
    }
    pthread_mutex_unlock(&shard->lock);

    inode_free(to_free);
}

void ntfs_inode_forget_multi(ntfs_inode_table_t *tbl, size_t count,
                             const struct fuse_forget_data *forgets) {
    if (tbl == NULL || forgets == NULL) {
        return;
    }
    for (size_t i = 0; i < count; i++) {
        ntfs_inode_forget(tbl, forgets[i].ino, forgets[i].nlookup);
    }
}

void ntfs_inode_wrlock_pair(ntfs_fuse_inode_t *a, ntfs_fuse_inode_t *b) {
    if (a == b) {
        ntfs_inode_wrlock(a);
        return;
    }
    if (a->mft_no < b->mft_no) {
        ntfs_inode_wrlock(a);
        ntfs_inode_wrlock(b);
    } else {
        ntfs_inode_wrlock(b);
        ntfs_inode_wrlock(a);
    }
}

void ntfs_inode_unlock_pair(ntfs_fuse_inode_t *a, ntfs_fuse_inode_t *b) {
    if (a == b) {
        ntfs_inode_unlock(a);
        return;
    }
    if (a->mft_no < b->mft_no) {
        ntfs_inode_unlock(b);
        ntfs_inode_unlock(a);
    } else {
        ntfs_inode_unlock(a);
        ntfs_inode_unlock(b);
    }
}

void ntfs_inode_wrlock_sorted(ntfs_fuse_inode_t **inodes, size_t count) {
    /* Insertion sort ascending by mft_no (count <= 4) */
    for (size_t i = 1u; i < count; i++) {
        ntfs_fuse_inode_t *key = inodes[i];
        size_t j = i;
        while (j > 0u && inodes[j - 1u]->mft_no > key->mft_no) {
            inodes[j] = inodes[j - 1u];
            j--;
        }
        inodes[j] = key;
    }
    for (size_t i = 0u; i < count; i++) {
        if (i == 0u || inodes[i] != inodes[i - 1u]) {
            ntfs_inode_wrlock(inodes[i]);
        }
    }
}

void ntfs_inode_unlock_sorted(ntfs_fuse_inode_t **inodes, size_t count) {
    for (size_t i = count; i > 0u; i--) {
        size_t idx = i - 1u;
        if (idx == 0u || inodes[idx] != inodes[idx - 1u]) {
            ntfs_inode_unlock(inodes[idx]);
        }
    }
}

void ntfs_inode_update_meta(ntfs_inode_table_t *tbl, ntfs_fuse_inode_t *inode,
                            uint64_t size, struct timespec mtime) {
    if (tbl == NULL || inode == NULL) {
        return;
    }
    size_t sidx = inode_shard_idx(inode->ino);
    pthread_mutex_lock(&tbl->shards[sidx].lock);
    inode->cached_size     = size;
    inode->cached_mtime    = mtime;
    inode->has_cached_meta = true;
    pthread_mutex_unlock(&tbl->shards[sidx].lock);
}

void ntfs_inode_invalidate_meta(ntfs_inode_table_t *tbl, ntfs_fuse_inode_t *inode) {
    if (tbl == NULL || inode == NULL) {
        return;
    }
    size_t sidx = inode_shard_idx(inode->ino);
    pthread_mutex_lock(&tbl->shards[sidx].lock);
    inode->has_cached_meta = false;
    pthread_mutex_unlock(&tbl->shards[sidx].lock);
}

bool ntfs_inode_check_and_update_meta(ntfs_inode_table_t *tbl,
                                      ntfs_fuse_inode_t *inode,
                                      uint64_t size, struct timespec mtime,
                                      bool allow_keep_cache) {
    if (tbl == NULL || inode == NULL) {
        return false;
    }
    size_t sidx = inode_shard_idx(inode->ino);
    pthread_mutex_lock(&tbl->shards[sidx].lock);
    bool keep = false;
    if (allow_keep_cache &&
        inode->has_cached_meta &&
        inode->cached_size == size &&
        inode->cached_mtime.tv_sec == mtime.tv_sec &&
        inode->cached_mtime.tv_nsec == mtime.tv_nsec) {
        keep = true;
    }
    inode->cached_size     = size;
    inode->cached_mtime    = mtime;
    inode->has_cached_meta = true;
    pthread_mutex_unlock(&tbl->shards[sidx].lock);
    return keep;
}

uint32_t ntfs_inode_get_open_count(ntfs_inode_table_t *tbl, ntfs_fuse_inode_t *inode) {
    if (tbl == NULL || inode == NULL) {
        return 0u;
    }
    size_t sidx = inode_shard_idx(inode->ino);
    pthread_mutex_lock(&tbl->shards[sidx].lock);
    uint32_t count = inode->open_count;
    pthread_mutex_unlock(&tbl->shards[sidx].lock);
    return count;
}

void ntfs_inode_set_pending_reclaim(ntfs_inode_table_t *tbl,
                                    ntfs_fuse_inode_t *inode, bool pending) {
    if (tbl == NULL || inode == NULL) {
        return;
    }
    size_t sidx = inode_shard_idx(inode->ino);
    pthread_mutex_lock(&tbl->shards[sidx].lock);
    inode->pending_reclaim = pending;
    pthread_mutex_unlock(&tbl->shards[sidx].lock);
}

bool ntfs_inode_take_reclaim_if_closed(ntfs_inode_table_t *tbl,
                                       ntfs_fuse_inode_t *inode) {
    if (tbl == NULL || inode == NULL) {
        return false;
    }
    size_t sidx = inode_shard_idx(inode->ino);
    pthread_mutex_lock(&tbl->shards[sidx].lock);
    bool should_reclaim = (inode->pending_reclaim && inode->open_count == 0u);
    if (should_reclaim) {
        inode->pending_reclaim = false;
    }
    pthread_mutex_unlock(&tbl->shards[sidx].lock);
    return should_reclaim;
}

void ntfs_inode_drain_pending_reclaim(ntfs_inode_table_t *tbl,
                                      void (*reclaim_cb)(ntfs_mft_no_t mft_no, void *ctx),
                                      void *ctx) {
    if (tbl == NULL || reclaim_cb == NULL) {
        return;
    }
    ntfs_mft_no_t *list = NULL;
    size_t count = 0u;
    size_t cap = 0u;

    for (size_t i = 0; i < NTFS_INODE_SHARDS; i++) {
        ntfs_inode_shard_t *shard = &tbl->shards[i];
        pthread_mutex_lock(&shard->lock);
        for (size_t b = 0; b < NTFS_INODE_BUCKETS; b++) {
            for (ntfs_fuse_inode_t *cur = shard->buckets[b]; cur != NULL; cur = cur->next) {
                if (cur->pending_reclaim) {
                    if (count == cap) {
                        size_t new_cap = (cap == 0u) ? 16u : (cap * 2u);
                        ntfs_mft_no_t *grown = realloc(list, new_cap * sizeof(ntfs_mft_no_t));
                        if (grown == NULL) {
                            continue;
                        }
                        list = grown;
                        cap = new_cap;
                    }
                    cur->pending_reclaim = false;
                    list[count++] = cur->mft_no;
                }
            }
        }
        pthread_mutex_unlock(&shard->lock);
    }

    for (size_t i = 0; i < count; i++) {
        reclaim_cb(list[i], ctx);
    }
    free(list);
}

/* ==========================================================================
 * Open File Handle Table Implementation
 * ========================================================================== */

ntfs_err_t ntfs_fh_table_init(ntfs_fh_table_t *tbl) {
    if (tbl == NULL) {
        return NTFS_ERR_INVAL;
    }
    memset(tbl, 0, sizeof(*tbl));
    atomic_init(&tbl->next_id, 1u);
    atomic_init(&tbl->open_handles, 0u);

    for (size_t i = 0; i < NTFS_FH_SHARDS; i++) {
        if (pthread_mutex_init(&tbl->shards[i].lock, NULL) != 0) {
            for (size_t j = 0; j < i; j++) {
                pthread_mutex_destroy(&tbl->shards[j].lock);
            }
            return NTFS_ERR_NOMEM;
        }
    }
    return NTFS_OK;
}

void ntfs_fh_table_destroy(ntfs_fh_table_t *tbl, ntfs_inode_table_t *ino_tbl) {
    if (tbl == NULL) {
        return;
    }
    for (size_t i = 0; i < NTFS_FH_SHARDS; i++) {
        ntfs_fh_shard_t *shard = &tbl->shards[i];
        pthread_mutex_lock(&shard->lock);
        for (size_t b = 0; b < NTFS_FH_BUCKETS; b++) {
            ntfs_fh_t *cur = shard->buckets[b];
            shard->buckets[b] = NULL;
            while (cur != NULL) {
                ntfs_fh_t *next = cur->next;
                if (ino_tbl != NULL && cur->inode != NULL) {
                    fuse_ino_t ino = cur->inode->ino;
                    size_t isidx = inode_shard_idx(ino);
                    size_t ibidx = inode_bucket_idx(ino);
                    ntfs_inode_shard_t *ishard = &ino_tbl->shards[isidx];
                    pthread_mutex_lock(&ishard->lock);
                    if (cur->inode->open_count > 0) {
                        cur->inode->open_count--;
                    }
                    ntfs_fuse_inode_t *to_free =
                        inode_try_unlink_locked(ino_tbl, ishard, ibidx, cur->inode);
                    pthread_mutex_unlock(&ishard->lock);
                    inode_free(to_free);
                }
                pthread_mutex_destroy(&cur->lock);
                free(cur);
                cur = next;
            }
        }
        pthread_mutex_unlock(&shard->lock);
        pthread_mutex_destroy(&shard->lock);
    }
    atomic_store_explicit(&tbl->open_handles, 0u, memory_order_relaxed);
}

ntfs_err_t ntfs_fh_open(ntfs_fh_table_t *fh_tbl, ntfs_inode_table_t *ino_tbl,
                        ntfs_fuse_inode_t *inode, int open_flags, bool is_dir,
                        ntfs_fh_t **out_fh) {
    if (fh_tbl == NULL || ino_tbl == NULL || inode == NULL || out_fh == NULL) {
        return NTFS_ERR_INVAL;
    }

    ntfs_fh_t *fh = calloc(1u, sizeof(*fh));
    if (fh == NULL) {
        return NTFS_ERR_NOMEM;
    }
    if (pthread_mutex_init(&fh->lock, NULL) != 0) {
        free(fh);
        return NTFS_ERR_NOMEM;
    }

    uint64_t id = atomic_fetch_add_explicit(&fh_tbl->next_id, 1u, memory_order_relaxed);
    if (id == 0) {
        id = atomic_fetch_add_explicit(&fh_tbl->next_id, 1u, memory_order_relaxed);
    }

    fh->fh_id      = id;
    fh->ino        = inode->ino;
    fh->mft_no     = inode->mft_no;
    fh->inode      = inode;
    fh->refcount   = 1u; /* Owned by table until ntfs_fh_close() */
    fh->open_flags = open_flags;
    fh->is_dir     = is_dir;
    fh->dirty      = false;

    /* Increment inode->open_count under its shard lock */
    size_t isidx = inode_shard_idx(inode->ino);
    pthread_mutex_lock(&ino_tbl->shards[isidx].lock);
    inode->open_count++;
    pthread_mutex_unlock(&ino_tbl->shards[isidx].lock);

    /* Insert into FH table */
    size_t sidx = fh_shard_idx(id);
    size_t bidx = fh_bucket_idx(id);
    ntfs_fh_shard_t *shard = &fh_tbl->shards[sidx];
    pthread_mutex_lock(&shard->lock);
    fh->next = shard->buckets[bidx];
    shard->buckets[bidx] = fh;
    atomic_fetch_add_explicit(&fh_tbl->open_handles, 1u, memory_order_relaxed);
    pthread_mutex_unlock(&shard->lock);

    *out_fh = fh;
    return NTFS_OK;
}

static void fh_destroy_unlocked(ntfs_inode_table_t *ino_tbl, ntfs_fh_t *target) {
    if (target == NULL) {
        return;
    }
    if (ino_tbl != NULL && target->inode != NULL) {
        fuse_ino_t ino = target->inode->ino;
        size_t isidx = inode_shard_idx(ino);
        size_t ibidx = inode_bucket_idx(ino);
        ntfs_inode_shard_t *ishard = &ino_tbl->shards[isidx];
        pthread_mutex_lock(&ishard->lock);
        if (target->inode->open_count > 0) {
            target->inode->open_count--;
        }
        ntfs_fuse_inode_t *to_free =
            inode_try_unlink_locked(ino_tbl, ishard, ibidx, target->inode);
        pthread_mutex_unlock(&ishard->lock);
        inode_free(to_free);
    }

    pthread_mutex_destroy(&target->lock);
    free(target);
}

ntfs_fh_t *ntfs_fh_get(ntfs_fh_table_t *fh_tbl, uint64_t fh_id) {
    if (fh_tbl == NULL || fh_id == 0) {
        return NULL;
    }
    size_t sidx = fh_shard_idx(fh_id);
    size_t bidx = fh_bucket_idx(fh_id);
    ntfs_fh_shard_t *shard = &fh_tbl->shards[sidx];

    pthread_mutex_lock(&shard->lock);
    ntfs_fh_t *found = NULL;
    for (ntfs_fh_t *cur = shard->buckets[bidx]; cur != NULL; cur = cur->next) {
        if (cur->fh_id == fh_id) {
            cur->refcount++;
            found = cur;
            break;
        }
    }
    pthread_mutex_unlock(&shard->lock);
    return found;
}

void ntfs_fh_put(ntfs_fh_table_t *fh_tbl, ntfs_inode_table_t *ino_tbl,
                 ntfs_fh_t *fh) {
    if (fh_tbl == NULL || fh == NULL) {
        return;
    }
    size_t sidx = fh_shard_idx(fh->fh_id);
    ntfs_fh_shard_t *shard = &fh_tbl->shards[sidx];

    bool should_free = false;
    pthread_mutex_lock(&shard->lock);
    if (fh->refcount > 0u) {
        fh->refcount--;
    }
    if (fh->refcount == 0u) {
        should_free = true;
    }
    pthread_mutex_unlock(&shard->lock);

    if (should_free) {
        fh_destroy_unlocked(ino_tbl, fh);
    }
}

void ntfs_fh_close(ntfs_fh_table_t *fh_tbl, ntfs_inode_table_t *ino_tbl, uint64_t fh_id) {
    if (fh_tbl == NULL || fh_id == 0) {
        return;
    }
    size_t sidx = fh_shard_idx(fh_id);
    size_t bidx = fh_bucket_idx(fh_id);
    ntfs_fh_shard_t *shard = &fh_tbl->shards[sidx];

    ntfs_fh_t *target = NULL;
    bool should_free = false;
    pthread_mutex_lock(&shard->lock);
    ntfs_fh_t **pp = &shard->buckets[bidx];
    while (*pp != NULL) {
        if ((*pp)->fh_id == fh_id) {
            target = *pp;
            *pp = target->next;
            target->next = NULL;
            atomic_fetch_sub_explicit(&fh_tbl->open_handles, 1u, memory_order_relaxed);
            if (target->refcount > 0u) {
                target->refcount--;
            }
            if (target->refcount == 0u) {
                should_free = true;
            }
            break;
        }
        pp = &(*pp)->next;
    }
    pthread_mutex_unlock(&shard->lock);

    if (should_free) {
        fh_destroy_unlocked(ino_tbl, target);
    }
}
