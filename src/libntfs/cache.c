#include "ntfs/cache.h"

#include <pthread.h>
#include <stdlib.h>
#include <string.h>

#define NTFS_CACHE_SHARDS 32u

static inline uint64_t ntfs_hash_u64(uint64_t x) {
    x += 0x9E3779B97F4A7C15ULL;
    x = (x ^ (x >> 30)) * 0xBF58476D1CE4E5B9ULL;
    x = (x ^ (x >> 27)) * 0x94D049BB133111EBULL;
    return x ^ (x >> 31);
}

static size_t ntfs_next_pow2(size_t v) {
    size_t p = 16u;
    while (p < v && p < (SIZE_MAX / 2u)) {
        p <<= 1u;
    }
    return p;
}

/* ==========================================================================
 * Sharded MFT Record LRU Cache
 * ========================================================================== */

typedef struct ntfs_mft_entry {
    ntfs_mft_no_t          mft_no;
    uint8_t               *data;
    bool                   dirty;
    ntfs_lsn_t             oldest_lsn;
    ntfs_lsn_t             newest_lsn;
    struct ntfs_mft_entry *hnext;
    struct ntfs_mft_entry *lru_prev;
    struct ntfs_mft_entry *lru_next;
} ntfs_mft_entry_t;

typedef struct ntfs_mft_shard {
    pthread_mutex_t    lock;
    ntfs_mft_entry_t **buckets;
    size_t             bucket_count;
    size_t             count;
    size_t             max_entries;
    ntfs_mft_entry_t  *lru_head; /* Most recently used */
    ntfs_mft_entry_t  *lru_tail; /* Least recently used */
} ntfs_mft_shard_t;

struct ntfs_mft_cache {
    size_t            record_size;
    size_t            max_entries;
    uint32_t          num_shards;
    ntfs_mft_flush_cb flush_cb;
    void             *flush_ctx;
    ntfs_mft_shard_t  shards[NTFS_CACHE_SHARDS];
};

static void mft_lru_remove(ntfs_mft_shard_t *s, ntfs_mft_entry_t *e) {
    if (e->lru_prev != NULL) {
        e->lru_prev->lru_next = e->lru_next;
    } else {
        s->lru_head = e->lru_next;
    }
    if (e->lru_next != NULL) {
        e->lru_next->lru_prev = e->lru_prev;
    } else {
        s->lru_tail = e->lru_prev;
    }
    e->lru_prev = NULL;
    e->lru_next = NULL;
}

static void mft_lru_push_front(ntfs_mft_shard_t *s, ntfs_mft_entry_t *e) {
    e->lru_prev = NULL;
    e->lru_next = s->lru_head;
    if (s->lru_head != NULL) {
        s->lru_head->lru_prev = e;
    } else {
        s->lru_tail = e;
    }
    s->lru_head = e;
}

static ntfs_mft_entry_t *mft_shard_find(const ntfs_mft_shard_t *s,
                                        ntfs_mft_no_t mft_no,
                                        size_t bucket_idx) {
    ntfs_mft_entry_t *e = s->buckets[bucket_idx];
    while (e != NULL) {
        if (e->mft_no == mft_no) {
            return e;
        }
        e = e->hnext;
    }
    return NULL;
}

static void mft_shard_unlink(ntfs_mft_shard_t *s, ntfs_mft_entry_t *target,
                             size_t bucket_idx) {
    ntfs_mft_entry_t **pp = &s->buckets[bucket_idx];
    while (*pp != NULL) {
        if (*pp == target) {
            *pp = target->hnext;
            break;
        }
        pp = &(*pp)->hnext;
    }
    target->hnext = NULL;
    mft_lru_remove(s, target);
    s->count--;
}

ntfs_err_t ntfs_mft_cache_create(size_t max_entries, size_t record_size,
                                 ntfs_mft_flush_cb flush_cb, void *flush_ctx,
                                 ntfs_mft_cache_t **out_cache) {
    if (out_cache == NULL || record_size == 0) {
        return NTFS_ERR_INVAL;
    }
    *out_cache = NULL;

    ntfs_mft_cache_t *cache = (ntfs_mft_cache_t *)calloc(1, sizeof(*cache));
    if (cache == NULL) {
        return NTFS_ERR_NOMEM;
    }
    cache->record_size = record_size;
    cache->max_entries = max_entries;
    cache->num_shards  = (max_entries < 64u) ? 1u : NTFS_CACHE_SHARDS;
    cache->flush_cb    = flush_cb;
    cache->flush_ctx   = flush_ctx;

    size_t per_shard = (max_entries == 0)
        ? 0u
        : (max_entries + cache->num_shards - 1u) / cache->num_shards;
    size_t nbuckets = (per_shard == 0) ? 16u : ntfs_next_pow2(per_shard * 2u);

    for (uint32_t i = 0; i < cache->num_shards; ++i) {
        ntfs_mft_shard_t *s = &cache->shards[i];
        if (pthread_mutex_init(&s->lock, NULL) != 0) {
            for (uint32_t j = 0; j < i; ++j) {
                free(cache->shards[j].buckets);
                pthread_mutex_destroy(&cache->shards[j].lock);
            }
            free(cache);
            return NTFS_ERR_NOMEM;
        }
        s->buckets = (ntfs_mft_entry_t **)calloc(nbuckets, sizeof(ntfs_mft_entry_t *));
        if (s->buckets == NULL) {
            pthread_mutex_destroy(&s->lock);
            for (uint32_t j = 0; j < i; ++j) {
                free(cache->shards[j].buckets);
                pthread_mutex_destroy(&cache->shards[j].lock);
            }
            free(cache);
            return NTFS_ERR_NOMEM;
        }
        s->bucket_count = nbuckets;
        s->max_entries  = per_shard;
    }

    *out_cache = cache;
    return NTFS_OK;
}

void ntfs_mft_cache_destroy(ntfs_mft_cache_t *cache) {
    if (cache == NULL) {
        return;
    }
    for (uint32_t i = 0; i < cache->num_shards; ++i) {
        ntfs_mft_shard_t *s = &cache->shards[i];
        pthread_mutex_lock(&s->lock);
        ntfs_mft_entry_t *e = s->lru_head;
        while (e != NULL) {
            ntfs_mft_entry_t *next = e->lru_next;
            free(e->data);
            free(e);
            e = next;
        }
        free(s->buckets);
        s->buckets = NULL;
        s->lru_head = NULL;
        s->lru_tail = NULL;
        s->count = 0;
        pthread_mutex_unlock(&s->lock);
        pthread_mutex_destroy(&s->lock);
    }
    free(cache);
}

bool ntfs_mft_cache_get(ntfs_mft_cache_t *cache, ntfs_mft_no_t mft_no,
                        uint8_t *out_buf) {
    if (cache == NULL || out_buf == NULL || cache->max_entries == 0) {
        return false;
    }
    uint64_t h = ntfs_hash_u64(mft_no);
    ntfs_mft_shard_t *s = &cache->shards[h & (cache->num_shards - 1u)];
    size_t bidx = (size_t)((h >> 5) & (s->bucket_count - 1u));

    pthread_mutex_lock(&s->lock);
    ntfs_mft_entry_t *e = mft_shard_find(s, mft_no, bidx);
    if (e == NULL) {
        pthread_mutex_unlock(&s->lock);
        return false;
    }
    memcpy(out_buf, e->data, cache->record_size);
    if (e != s->lru_head) {
        mft_lru_remove(s, e);
        mft_lru_push_front(s, e);
    }
    pthread_mutex_unlock(&s->lock);
    return true;
}

ntfs_err_t ntfs_mft_cache_put(ntfs_mft_cache_t *cache, ntfs_mft_no_t mft_no,
                              const uint8_t *buf, bool dirty, ntfs_lsn_t lsn) {
    if (cache == NULL || buf == NULL) {
        return NTFS_ERR_INVAL;
    }
    if (cache->max_entries == 0) {
        if (dirty && cache->flush_cb != NULL) {
            return cache->flush_cb(cache->flush_ctx, mft_no, buf, cache->record_size);
        }
        return NTFS_OK;
    }

    uint64_t h = ntfs_hash_u64(mft_no);
    ntfs_mft_shard_t *s = &cache->shards[h & (cache->num_shards - 1u)];
    size_t bidx = (size_t)((h >> 5) & (s->bucket_count - 1u));

    pthread_mutex_lock(&s->lock);
    ntfs_mft_entry_t *e = mft_shard_find(s, mft_no, bidx);
    if (e != NULL) {
        memcpy(e->data, buf, cache->record_size);
        if (dirty) {
            if (!e->dirty) {
                e->dirty = true;
                e->oldest_lsn = lsn;
                e->newest_lsn = lsn;
            } else {
                if (lsn > 0 && (e->oldest_lsn == 0 || lsn < e->oldest_lsn)) {
                    e->oldest_lsn = lsn;
                }
                if (lsn > e->newest_lsn) {
                    e->newest_lsn = lsn;
                }
            }
        }
        if (e != s->lru_head) {
            mft_lru_remove(s, e);
            mft_lru_push_front(s, e);
        }
        pthread_mutex_unlock(&s->lock);
        return NTFS_OK;
    }

    /* Evict LRU tail if shard is at capacity */
    if (s->count >= s->max_entries && s->lru_tail != NULL) {
        ntfs_mft_entry_t *victim = s->lru_tail;
        if (victim->dirty && cache->flush_cb != NULL) {
            ntfs_err_t ferr = cache->flush_cb(cache->flush_ctx, victim->mft_no,
                                              victim->data, cache->record_size);
            if (ferr != NTFS_OK) {
                pthread_mutex_unlock(&s->lock);
                return ferr;
            }
            victim->dirty = false;
            victim->oldest_lsn = 0;
            victim->newest_lsn = 0;
        }
        uint64_t vh = ntfs_hash_u64(victim->mft_no);
        size_t vbidx = (size_t)((vh >> 5) & (s->bucket_count - 1u));
        mft_shard_unlink(s, victim, vbidx);
        /* Reuse victim allocation */
        e = victim;
    } else {
        e = (ntfs_mft_entry_t *)calloc(1, sizeof(*e));
        if (e == NULL) {
            pthread_mutex_unlock(&s->lock);
            return NTFS_ERR_NOMEM;
        }
        e->data = (uint8_t *)malloc(cache->record_size);
        if (e->data == NULL) {
            free(e);
            pthread_mutex_unlock(&s->lock);
            return NTFS_ERR_NOMEM;
        }
    }

    e->mft_no = mft_no;
    memcpy(e->data, buf, cache->record_size);
    e->dirty      = dirty;
    e->oldest_lsn = dirty ? lsn : 0;
    e->newest_lsn = dirty ? lsn : 0;
    e->hnext      = s->buckets[bidx];
    s->buckets[bidx] = e;
    mft_lru_push_front(s, e);
    s->count++;

    pthread_mutex_unlock(&s->lock);
    return NTFS_OK;
}

void ntfs_mft_cache_invalidate(ntfs_mft_cache_t *cache, ntfs_mft_no_t mft_no) {
    if (cache == NULL || cache->max_entries == 0) {
        return;
    }
    uint64_t h = ntfs_hash_u64(mft_no);
    ntfs_mft_shard_t *s = &cache->shards[h & (cache->num_shards - 1u)];
    size_t bidx = (size_t)((h >> 5) & (s->bucket_count - 1u));

    pthread_mutex_lock(&s->lock);
    ntfs_mft_entry_t *e = mft_shard_find(s, mft_no, bidx);
    if (e != NULL) {
        mft_shard_unlink(s, e, bidx);
        free(e->data);
        free(e);
    }
    pthread_mutex_unlock(&s->lock);
}

void ntfs_mft_cache_invalidate_all(ntfs_mft_cache_t *cache) {
    if (cache == NULL) {
        return;
    }
    for (uint32_t i = 0; i < cache->num_shards; ++i) {
        ntfs_mft_shard_t *s = &cache->shards[i];
        pthread_mutex_lock(&s->lock);
        ntfs_mft_entry_t *e = s->lru_head;
        while (e != NULL) {
            ntfs_mft_entry_t *next = e->lru_next;
            free(e->data);
            free(e);
            e = next;
        }
        memset(s->buckets, 0, s->bucket_count * sizeof(ntfs_mft_entry_t *));
        s->lru_head = NULL;
        s->lru_tail = NULL;
        s->count    = 0;
        pthread_mutex_unlock(&s->lock);
    }
}

ntfs_err_t ntfs_mft_cache_flush_to_lsn(ntfs_mft_cache_t *cache, ntfs_lsn_t max_lsn) {
    if (cache == NULL) {
        return NTFS_ERR_INVAL;
    }
    if (cache->flush_cb == NULL) {
        return NTFS_OK;
    }
    ntfs_err_t first_err = NTFS_OK;
    for (uint32_t i = 0; i < cache->num_shards; ++i) {
        ntfs_mft_shard_t *s = &cache->shards[i];
        pthread_mutex_lock(&s->lock);
        for (ntfs_mft_entry_t *e = s->lru_tail; e != NULL; e = e->lru_prev) {
            if (e->dirty && e->oldest_lsn <= max_lsn) {
                ntfs_err_t err = cache->flush_cb(cache->flush_ctx, e->mft_no,
                                                 e->data, cache->record_size);
                if (err != NTFS_OK) {
                    if (first_err == NTFS_OK) {
                        first_err = err;
                    }
                } else {
                    e->dirty      = false;
                    e->oldest_lsn = 0;
                    e->newest_lsn = 0;
                }
            }
        }
        pthread_mutex_unlock(&s->lock);
    }
    return first_err;
}

ntfs_err_t ntfs_mft_cache_flush_all(ntfs_mft_cache_t *cache) {
    return ntfs_mft_cache_flush_to_lsn(cache, INT64_MAX);
}

/* ==========================================================================
 * Sharded INDX Block LRU Cache
 * ========================================================================== */

typedef struct ntfs_indx_entry {
    ntfs_mft_no_t           dir_mft_no;
    ntfs_vcn_t              vcn;
    uint8_t                *data;
    bool                    dirty;
    ntfs_lsn_t              oldest_lsn;
    ntfs_lsn_t              newest_lsn;
    struct ntfs_indx_entry *hnext;
    struct ntfs_indx_entry *lru_prev;
    struct ntfs_indx_entry *lru_next;
} ntfs_indx_entry_t;

typedef struct ntfs_indx_shard {
    pthread_mutex_t     lock;
    ntfs_indx_entry_t **buckets;
    size_t              bucket_count;
    size_t              count;
    size_t              max_entries;
    ntfs_indx_entry_t  *lru_head;
    ntfs_indx_entry_t  *lru_tail;
} ntfs_indx_shard_t;

struct ntfs_indx_cache {
    size_t             block_size;
    size_t             max_entries;
    uint32_t           num_shards;
    ntfs_indx_flush_cb flush_cb;
    void              *flush_ctx;
    ntfs_indx_shard_t  shards[NTFS_CACHE_SHARDS];
};

static inline uint64_t ntfs_hash_indx(ntfs_mft_no_t dir_mft_no, ntfs_vcn_t vcn) {
    uint64_t h1 = ntfs_hash_u64(dir_mft_no);
    uint64_t h2 = ntfs_hash_u64((uint64_t)vcn);
    return h1 ^ (h2 * 0x9E3779B97F4A7C15ULL + (h1 << 6) + (h1 >> 2));
}

static void indx_lru_remove(ntfs_indx_shard_t *s, ntfs_indx_entry_t *e) {
    if (e->lru_prev != NULL) {
        e->lru_prev->lru_next = e->lru_next;
    } else {
        s->lru_head = e->lru_next;
    }
    if (e->lru_next != NULL) {
        e->lru_next->lru_prev = e->lru_prev;
    } else {
        s->lru_tail = e->lru_prev;
    }
    e->lru_prev = NULL;
    e->lru_next = NULL;
}

static void indx_lru_push_front(ntfs_indx_shard_t *s, ntfs_indx_entry_t *e) {
    e->lru_prev = NULL;
    e->lru_next = s->lru_head;
    if (s->lru_head != NULL) {
        s->lru_head->lru_prev = e;
    } else {
        s->lru_tail = e;
    }
    s->lru_head = e;
}

static ntfs_indx_entry_t *indx_shard_find(const ntfs_indx_shard_t *s,
                                          ntfs_mft_no_t dir_mft_no,
                                          ntfs_vcn_t vcn,
                                          size_t bucket_idx) {
    ntfs_indx_entry_t *e = s->buckets[bucket_idx];
    while (e != NULL) {
        if (e->dir_mft_no == dir_mft_no && e->vcn == vcn) {
            return e;
        }
        e = e->hnext;
    }
    return NULL;
}

static void indx_shard_unlink(ntfs_indx_shard_t *s, ntfs_indx_entry_t *target,
                              size_t bucket_idx) {
    ntfs_indx_entry_t **pp = &s->buckets[bucket_idx];
    while (*pp != NULL) {
        if (*pp == target) {
            *pp = target->hnext;
            break;
        }
        pp = &(*pp)->hnext;
    }
    target->hnext = NULL;
    indx_lru_remove(s, target);
    s->count--;
}

ntfs_err_t ntfs_indx_cache_create(size_t max_entries, size_t block_size,
                                  ntfs_indx_flush_cb flush_cb, void *flush_ctx,
                                  ntfs_indx_cache_t **out_cache) {
    if (out_cache == NULL || block_size == 0) {
        return NTFS_ERR_INVAL;
    }
    *out_cache = NULL;

    ntfs_indx_cache_t *cache = (ntfs_indx_cache_t *)calloc(1, sizeof(*cache));
    if (cache == NULL) {
        return NTFS_ERR_NOMEM;
    }
    cache->block_size  = block_size;
    cache->max_entries = max_entries;
    cache->num_shards  = (max_entries < 64u) ? 1u : NTFS_CACHE_SHARDS;
    cache->flush_cb    = flush_cb;
    cache->flush_ctx   = flush_ctx;

    size_t per_shard = (max_entries == 0)
        ? 0u
        : (max_entries + cache->num_shards - 1u) / cache->num_shards;
    size_t nbuckets = (per_shard == 0) ? 16u : ntfs_next_pow2(per_shard * 2u);

    for (uint32_t i = 0; i < cache->num_shards; ++i) {
        ntfs_indx_shard_t *s = &cache->shards[i];
        if (pthread_mutex_init(&s->lock, NULL) != 0) {
            for (uint32_t j = 0; j < i; ++j) {
                free(cache->shards[j].buckets);
                pthread_mutex_destroy(&cache->shards[j].lock);
            }
            free(cache);
            return NTFS_ERR_NOMEM;
        }
        s->buckets = (ntfs_indx_entry_t **)calloc(nbuckets, sizeof(ntfs_indx_entry_t *));
        if (s->buckets == NULL) {
            pthread_mutex_destroy(&s->lock);
            for (uint32_t j = 0; j < i; ++j) {
                free(cache->shards[j].buckets);
                pthread_mutex_destroy(&cache->shards[j].lock);
            }
            free(cache);
            return NTFS_ERR_NOMEM;
        }
        s->bucket_count = nbuckets;
        s->max_entries  = per_shard;
    }

    *out_cache = cache;
    return NTFS_OK;
}

void ntfs_indx_cache_destroy(ntfs_indx_cache_t *cache) {
    if (cache == NULL) {
        return;
    }
    for (uint32_t i = 0; i < cache->num_shards; ++i) {
        ntfs_indx_shard_t *s = &cache->shards[i];
        pthread_mutex_lock(&s->lock);
        ntfs_indx_entry_t *e = s->lru_head;
        while (e != NULL) {
            ntfs_indx_entry_t *next = e->lru_next;
            free(e->data);
            free(e);
            e = next;
        }
        free(s->buckets);
        s->buckets  = NULL;
        s->lru_head = NULL;
        s->lru_tail = NULL;
        s->count    = 0;
        pthread_mutex_unlock(&s->lock);
        pthread_mutex_destroy(&s->lock);
    }
    free(cache);
}

bool ntfs_indx_cache_get(ntfs_indx_cache_t *cache, ntfs_mft_no_t dir_mft_no,
                         ntfs_vcn_t vcn, uint8_t *out_buf) {
    if (cache == NULL || out_buf == NULL || cache->max_entries == 0) {
        return false;
    }
    uint64_t h = ntfs_hash_indx(dir_mft_no, vcn);
    ntfs_indx_shard_t *s = &cache->shards[h & (cache->num_shards - 1u)];
    size_t bidx = (size_t)((h >> 5) & (s->bucket_count - 1u));

    pthread_mutex_lock(&s->lock);
    ntfs_indx_entry_t *e = indx_shard_find(s, dir_mft_no, vcn, bidx);
    if (e == NULL) {
        pthread_mutex_unlock(&s->lock);
        return false;
    }
    memcpy(out_buf, e->data, cache->block_size);
    if (e != s->lru_head) {
        indx_lru_remove(s, e);
        indx_lru_push_front(s, e);
    }
    pthread_mutex_unlock(&s->lock);
    return true;
}

ntfs_err_t ntfs_indx_cache_put(ntfs_indx_cache_t *cache, ntfs_mft_no_t dir_mft_no,
                               ntfs_vcn_t vcn, const uint8_t *buf,
                               bool dirty, ntfs_lsn_t lsn) {
    if (cache == NULL || buf == NULL) {
        return NTFS_ERR_INVAL;
    }
    if (cache->max_entries == 0) {
        if (dirty && cache->flush_cb != NULL) {
            return cache->flush_cb(cache->flush_ctx, dir_mft_no, vcn,
                                   buf, cache->block_size);
        }
        return NTFS_OK;
    }

    uint64_t h = ntfs_hash_indx(dir_mft_no, vcn);
    ntfs_indx_shard_t *s = &cache->shards[h & (cache->num_shards - 1u)];
    size_t bidx = (size_t)((h >> 5) & (s->bucket_count - 1u));

    pthread_mutex_lock(&s->lock);
    ntfs_indx_entry_t *e = indx_shard_find(s, dir_mft_no, vcn, bidx);
    if (e != NULL) {
        memcpy(e->data, buf, cache->block_size);
        if (dirty) {
            if (!e->dirty) {
                e->dirty      = true;
                e->oldest_lsn = lsn;
                e->newest_lsn = lsn;
            } else {
                if (lsn > 0 && (e->oldest_lsn == 0 || lsn < e->oldest_lsn)) {
                    e->oldest_lsn = lsn;
                }
                if (lsn > e->newest_lsn) {
                    e->newest_lsn = lsn;
                }
            }
        }
        if (e != s->lru_head) {
            indx_lru_remove(s, e);
            indx_lru_push_front(s, e);
        }
        pthread_mutex_unlock(&s->lock);
        return NTFS_OK;
    }

    if (s->count >= s->max_entries && s->lru_tail != NULL) {
        ntfs_indx_entry_t *victim = s->lru_tail;
        if (victim->dirty && cache->flush_cb != NULL) {
            ntfs_err_t ferr = cache->flush_cb(cache->flush_ctx, victim->dir_mft_no,
                                              victim->vcn, victim->data,
                                              cache->block_size);
            if (ferr != NTFS_OK) {
                pthread_mutex_unlock(&s->lock);
                return ferr;
            }
            victim->dirty      = false;
            victim->oldest_lsn = 0;
            victim->newest_lsn = 0;
        }
        uint64_t vh = ntfs_hash_indx(victim->dir_mft_no, victim->vcn);
        size_t vbidx = (size_t)((vh >> 5) & (s->bucket_count - 1u));
        indx_shard_unlink(s, victim, vbidx);
        e = victim;
    } else {
        e = (ntfs_indx_entry_t *)calloc(1, sizeof(*e));
        if (e == NULL) {
            pthread_mutex_unlock(&s->lock);
            return NTFS_ERR_NOMEM;
        }
        e->data = (uint8_t *)malloc(cache->block_size);
        if (e->data == NULL) {
            free(e);
            pthread_mutex_unlock(&s->lock);
            return NTFS_ERR_NOMEM;
        }
    }

    e->dir_mft_no = dir_mft_no;
    e->vcn        = vcn;
    memcpy(e->data, buf, cache->block_size);
    e->dirty      = dirty;
    e->oldest_lsn = dirty ? lsn : 0;
    e->newest_lsn = dirty ? lsn : 0;
    e->hnext      = s->buckets[bidx];
    s->buckets[bidx] = e;
    indx_lru_push_front(s, e);
    s->count++;

    pthread_mutex_unlock(&s->lock);
    return NTFS_OK;
}

void ntfs_indx_cache_invalidate_dir(ntfs_indx_cache_t *cache,
                                    ntfs_mft_no_t dir_mft_no) {
    if (cache == NULL || cache->max_entries == 0) {
        return;
    }
    for (uint32_t i = 0; i < cache->num_shards; ++i) {
        ntfs_indx_shard_t *s = &cache->shards[i];
        pthread_mutex_lock(&s->lock);
        ntfs_indx_entry_t *e = s->lru_head;
        while (e != NULL) {
            ntfs_indx_entry_t *next = e->lru_next;
            if (e->dir_mft_no == dir_mft_no) {
                uint64_t h = ntfs_hash_indx(e->dir_mft_no, e->vcn);
                size_t bidx = (size_t)((h >> 5) & (s->bucket_count - 1u));
                indx_shard_unlink(s, e, bidx);
                free(e->data);
                free(e);
            }
            e = next;
        }
        pthread_mutex_unlock(&s->lock);
    }
}

void ntfs_indx_cache_invalidate_all(ntfs_indx_cache_t *cache) {
    if (cache == NULL) {
        return;
    }
    for (uint32_t i = 0; i < cache->num_shards; ++i) {
        ntfs_indx_shard_t *s = &cache->shards[i];
        pthread_mutex_lock(&s->lock);
        ntfs_indx_entry_t *e = s->lru_head;
        while (e != NULL) {
            ntfs_indx_entry_t *next = e->lru_next;
            free(e->data);
            free(e);
            e = next;
        }
        memset(s->buckets, 0, s->bucket_count * sizeof(ntfs_indx_entry_t *));
        s->lru_head = NULL;
        s->lru_tail = NULL;
        s->count    = 0;
        pthread_mutex_unlock(&s->lock);
    }
}

ntfs_err_t ntfs_indx_cache_flush_all(ntfs_indx_cache_t *cache) {
    if (cache == NULL) {
        return NTFS_ERR_INVAL;
    }
    if (cache->flush_cb == NULL) {
        return NTFS_OK;
    }
    ntfs_err_t first_err = NTFS_OK;
    for (uint32_t i = 0; i < cache->num_shards; ++i) {
        ntfs_indx_shard_t *s = &cache->shards[i];
        pthread_mutex_lock(&s->lock);
        for (ntfs_indx_entry_t *e = s->lru_tail; e != NULL; e = e->lru_prev) {
            if (e->dirty) {
                ntfs_err_t err = cache->flush_cb(cache->flush_ctx, e->dir_mft_no,
                                                 e->vcn, e->data,
                                                 cache->block_size);
                if (err != NTFS_OK) {
                    if (first_err == NTFS_OK) {
                        first_err = err;
                    }
                } else {
                    e->dirty      = false;
                    e->oldest_lsn = 0;
                    e->newest_lsn = 0;
                }
            }
        }
        pthread_mutex_unlock(&s->lock);
    }
    return first_err;
}
