#include "ntfs/io.h"

#include <errno.h>
#include <fcntl.h>
#include <linux/fs.h>
#include <pthread.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <unistd.h>

/* ==========================================================================
 * Helpers
 * ========================================================================== */

static ntfs_err_t errno_to_ntfs(int err) {
    if (err <= 0) {
        return NTFS_ERR_IO;
    }
    return -(ntfs_err_t)err;
}

static bool ranges_overlap(uint64_t a_start, uint64_t a_len,
                           uint64_t b_start, uint64_t b_len) {
    if (a_len == 0 || b_len == 0) {
        return false;
    }
    uint64_t a_end = 0;
    uint64_t b_end = 0;
    if (!ntfs_add_u64(a_start, a_len, &a_end)) {
        a_end = UINT64_MAX;
    }
    if (!ntfs_add_u64(b_start, b_len, &b_end)) {
        b_end = UINT64_MAX;
    }
    return a_start < b_end && b_start < a_end;
}

/* ==========================================================================
 * Backend 1: POSIX File / Block Device
 * ========================================================================== */

typedef struct ntfs_posix_priv {
    int      fd;
    bool     is_blk;
    bool     locked;
    uint32_t sector_size;
    uint64_t size;
} ntfs_posix_priv_t;

static ntfs_err_t posix_pread(ntfs_io_t *io, void *buf, size_t len, uint64_t offset) {
    ntfs_posix_priv_t *p = (ntfs_posix_priv_t *)io->priv;
    uint64_t end = 0;
    if (!ntfs_add_u64(offset, (uint64_t)len, &end) || end > (uint64_t)INT64_MAX) {
        return NTFS_ERR_OVERFLOW;
    }

    uint8_t *dst = (uint8_t *)buf;
    size_t remaining = len;
    uint64_t cur = offset;

    while (remaining > 0) {
        ssize_t r = pread(p->fd, dst, remaining, (off_t)cur);
        if (r < 0) {
            if (errno == EINTR) {
                continue;
            }
            return errno_to_ntfs(errno);
        }
        if (r == 0) {
            return NTFS_ERR_IO;
        }
        dst += (size_t)r;
        cur += (uint64_t)r;
        remaining -= (size_t)r;
    }
    return NTFS_OK;
}

static ntfs_err_t posix_pwrite(ntfs_io_t *io, const void *buf, size_t len, uint64_t offset) {
    if (io->read_only) {
        return NTFS_ERR_ROFS;
    }
    ntfs_posix_priv_t *p = (ntfs_posix_priv_t *)io->priv;
    uint64_t end = 0;
    if (!ntfs_add_u64(offset, (uint64_t)len, &end) || end > (uint64_t)INT64_MAX) {
        return NTFS_ERR_OVERFLOW;
    }

    const uint8_t *src = (const uint8_t *)buf;
    size_t remaining = len;
    uint64_t cur = offset;

    while (remaining > 0) {
        ssize_t w = pwrite(p->fd, src, remaining, (off_t)cur);
        if (w < 0) {
            if (errno == EINTR) {
                continue;
            }
            return errno_to_ntfs(errno);
        }
        if (w == 0) {
            return NTFS_ERR_IO;
        }
        src += (size_t)w;
        cur += (uint64_t)w;
        remaining -= (size_t)w;
    }

    if (!p->is_blk && end > p->size) {
        p->size = end;
    }
    return NTFS_OK;
}

static ntfs_err_t posix_sync(ntfs_io_t *io) {
    if (io->read_only) {
        return NTFS_OK;
    }
    ntfs_posix_priv_t *p = (ntfs_posix_priv_t *)io->priv;
    while (fdatasync(p->fd) != 0) {
        if (errno == EINTR) {
            continue;
        }
        if (errno == EINVAL || errno == EROFS) {
            return NTFS_OK;
        }
        return errno_to_ntfs(errno);
    }
    return NTFS_OK;
}

static ntfs_err_t posix_discard(ntfs_io_t *io, uint64_t offset, uint64_t len) {
    if (io->read_only) {
        return NTFS_ERR_ROFS;
    }
    if (len == 0) {
        return NTFS_OK;
    }
    ntfs_posix_priv_t *p = (ntfs_posix_priv_t *)io->priv;
    uint64_t end = 0;
    if (!ntfs_add_u64(offset, len, &end) || end > (uint64_t)INT64_MAX) {
        return NTFS_ERR_OVERFLOW;
    }

    if (p->is_blk) {
        uint64_t range[2] = { offset, len };
        if (ioctl(p->fd, BLKDISCARD, range) != 0) {
            if (errno == EOPNOTSUPP || errno == ENOTTY) {
                return NTFS_ERR_NOTSUP;
            }
            return errno_to_ntfs(errno);
        }
        return NTFS_OK;
    }

#ifdef FALLOC_FL_PUNCH_HOLE
    if (fallocate(p->fd, FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE,
                  (off_t)offset, (off_t)len) != 0) {
        if (errno == EOPNOTSUPP || errno == ENOSYS) {
            return NTFS_ERR_NOTSUP;
        }
        return errno_to_ntfs(errno);
    }
    return NTFS_OK;
#else
    NTFS_UNUSED(p);
    return NTFS_ERR_NOTSUP;
#endif
}

static ntfs_err_t posix_get_size(ntfs_io_t *io, uint64_t *out_size) {
    ntfs_posix_priv_t *p = (ntfs_posix_priv_t *)io->priv;
    if (p->is_blk) {
        uint64_t sz = 0;
        if (ioctl(p->fd, BLKGETSIZE64, &sz) == 0) {
            p->size = sz;
        }
        *out_size = p->size;
        return NTFS_OK;
    }
    struct stat st;
    if (fstat(p->fd, &st) != 0) {
        return errno_to_ntfs(errno);
    }
    if (st.st_size < 0) {
        return NTFS_ERR_IO;
    }
    p->size = (uint64_t)st.st_size;
    *out_size = p->size;
    return NTFS_OK;
}

static ntfs_err_t posix_get_sector_size(ntfs_io_t *io, uint32_t *out_sector_size) {
    ntfs_posix_priv_t *p = (ntfs_posix_priv_t *)io->priv;
    *out_sector_size = p->sector_size;
    return NTFS_OK;
}

static void posix_close(ntfs_io_t *io) {
    ntfs_posix_priv_t *p = (ntfs_posix_priv_t *)io->priv;
    if (p != NULL) {
        if (p->fd >= 0) {
            if (p->locked) {
                (void)flock(p->fd, LOCK_UN);
            }
            (void)close(p->fd);
        }
        free(p);
    }
    free(io);
}

static const ntfs_io_ops_t g_posix_ops = {
    .pread           = posix_pread,
    .pwrite          = posix_pwrite,
    .sync            = posix_sync,
    .discard         = posix_discard,
    .get_size        = posix_get_size,
    .get_sector_size = posix_get_sector_size,
    .close           = posix_close,
};

ntfs_err_t ntfs_io_open_posix(const char *path, uint32_t flags, ntfs_io_t **out_io) {
    if (path == NULL || out_io == NULL) {
        return NTFS_ERR_INVAL;
    }
    *out_io = NULL;

    bool read_only = ((flags & NTFS_IO_RDONLY) != 0u) || ((flags & NTFS_IO_RDWR) == 0u);
    int oflags = (read_only ? O_RDONLY : O_RDWR) | O_CLOEXEC;
    int fd = -1;

#ifdef O_DIRECT
    if ((flags & NTFS_IO_DIRECT) != 0u) {
        fd = open(path, oflags | O_DIRECT);
        if (fd < 0 && errno == EINVAL) {
            fd = open(path, oflags);
        }
    } else
#endif
    {
        fd = open(path, oflags);
    }

    if (fd < 0) {
        return errno_to_ntfs(errno);
    }

    struct stat st;
    if (fstat(fd, &st) != 0) {
        int saved = errno;
        (void)close(fd);
        return errno_to_ntfs(saved);
    }

    bool is_blk = S_ISBLK(st.st_mode);
    if (!is_blk && !S_ISREG(st.st_mode)) {
        (void)close(fd);
        return NTFS_ERR_INVAL;
    }

    bool locked = false;
    if ((flags & NTFS_IO_EXCL) != 0u) {
        if (flock(fd, LOCK_EX | LOCK_NB) != 0) {
            int saved = errno;
            (void)close(fd);
            return (saved == EWOULDBLOCK || saved == EAGAIN) ? NTFS_ERR_BUSY
                                                             : errno_to_ntfs(saved);
        }
        locked = true;
    }

    uint64_t size = 0;
    uint32_t sector_size = 512u;
    if (is_blk) {
        if (ioctl(fd, BLKGETSIZE64, &size) != 0) {
            int saved = errno;
            if (locked) {
                (void)flock(fd, LOCK_UN);
            }
            (void)close(fd);
            return errno_to_ntfs(saved);
        }
        int ssz = 0;
        if (ioctl(fd, BLKSSZGET, &ssz) == 0 && ssz >= 512 && ssz <= 4096 &&
            NTFS_IS_POW2((uint32_t)ssz)) {
            sector_size = (uint32_t)ssz;
        }
    } else {
        if (st.st_size < 0) {
            if (locked) {
                (void)flock(fd, LOCK_UN);
            }
            (void)close(fd);
            return NTFS_ERR_IO;
        }
        size = (uint64_t)st.st_size;
    }

    ntfs_io_t *io = (ntfs_io_t *)calloc(1, sizeof(*io));
    ntfs_posix_priv_t *priv = (ntfs_posix_priv_t *)calloc(1, sizeof(*priv));
    if (io == NULL || priv == NULL) {
        free(io);
        free(priv);
        if (locked) {
            (void)flock(fd, LOCK_UN);
        }
        (void)close(fd);
        return NTFS_ERR_NOMEM;
    }

    priv->fd = fd;
    priv->is_blk = is_blk;
    priv->locked = locked;
    priv->sector_size = sector_size;
    priv->size = size;

    io->ops = &g_posix_ops;
    io->priv = priv;
    io->read_only = read_only;
    *out_io = io;
    return NTFS_OK;
}

/* ==========================================================================
 * Backend 2: In-Memory Buffer
 * ========================================================================== */

typedef struct ntfs_mem_priv {
    uint8_t *data;
    uint64_t size;
    uint32_t sector_size;
} ntfs_mem_priv_t;

static ntfs_err_t mem_pread(ntfs_io_t *io, void *buf, size_t len, uint64_t offset) {
    ntfs_mem_priv_t *p = (ntfs_mem_priv_t *)io->priv;
    uint64_t end = 0;
    if (!ntfs_add_u64(offset, (uint64_t)len, &end) || end > p->size) {
        return NTFS_ERR_IO;
    }
    memcpy(buf, p->data + (size_t)offset, len);
    return NTFS_OK;
}

static ntfs_err_t mem_pwrite(ntfs_io_t *io, const void *buf, size_t len, uint64_t offset) {
    if (io->read_only) {
        return NTFS_ERR_ROFS;
    }
    ntfs_mem_priv_t *p = (ntfs_mem_priv_t *)io->priv;
    uint64_t end = 0;
    if (!ntfs_add_u64(offset, (uint64_t)len, &end) || end > p->size) {
        return NTFS_ERR_IO;
    }
    memcpy(p->data + (size_t)offset, buf, len);
    return NTFS_OK;
}

static ntfs_err_t mem_sync(ntfs_io_t *io) {
    NTFS_UNUSED(io);
    return NTFS_OK;
}

static ntfs_err_t mem_discard(ntfs_io_t *io, uint64_t offset, uint64_t len) {
    if (io->read_only) {
        return NTFS_ERR_ROFS;
    }
    ntfs_mem_priv_t *p = (ntfs_mem_priv_t *)io->priv;
    uint64_t end = 0;
    if (!ntfs_add_u64(offset, len, &end) || end > p->size) {
        return NTFS_ERR_IO;
    }
    if (len > 0) {
        memset(p->data + (size_t)offset, 0, (size_t)len);
    }
    return NTFS_OK;
}

static ntfs_err_t mem_get_size(ntfs_io_t *io, uint64_t *out_size) {
    ntfs_mem_priv_t *p = (ntfs_mem_priv_t *)io->priv;
    *out_size = p->size;
    return NTFS_OK;
}

static ntfs_err_t mem_get_sector_size(ntfs_io_t *io, uint32_t *out_sector_size) {
    ntfs_mem_priv_t *p = (ntfs_mem_priv_t *)io->priv;
    *out_sector_size = p->sector_size;
    return NTFS_OK;
}

static void mem_close(ntfs_io_t *io) {
    ntfs_mem_priv_t *p = (ntfs_mem_priv_t *)io->priv;
    if (p != NULL) {
        free(p->data);
        free(p);
    }
    free(io);
}

static const ntfs_io_ops_t g_mem_ops = {
    .pread           = mem_pread,
    .pwrite          = mem_pwrite,
    .sync            = mem_sync,
    .discard         = mem_discard,
    .get_size        = mem_get_size,
    .get_sector_size = mem_get_sector_size,
    .close           = mem_close,
};

ntfs_err_t ntfs_io_open_mem(uint64_t size, uint32_t sector_size,
                            const void *initial_data, bool read_only,
                            ntfs_io_t **out_io) {
    if (out_io == NULL) {
        return NTFS_ERR_INVAL;
    }
    *out_io = NULL;

    if (sector_size == 0) {
        sector_size = 512u;
    }
    if (sector_size < 512u || sector_size > 4096u || !NTFS_IS_POW2(sector_size)) {
        return NTFS_ERR_INVAL;
    }
    if (size > (uint64_t)SIZE_MAX) {
        return NTFS_ERR_NOMEM;
    }

    ntfs_io_t *io = (ntfs_io_t *)calloc(1, sizeof(*io));
    ntfs_mem_priv_t *priv = (ntfs_mem_priv_t *)calloc(1, sizeof(*priv));
    uint8_t *data = (uint8_t *)calloc(1, (size > 0) ? (size_t)size : 1u);
    if (io == NULL || priv == NULL || data == NULL) {
        free(io);
        free(priv);
        free(data);
        return NTFS_ERR_NOMEM;
    }

    if (initial_data != NULL && size > 0) {
        memcpy(data, initial_data, (size_t)size);
    }

    priv->data = data;
    priv->size = size;
    priv->sector_size = sector_size;

    io->ops = &g_mem_ops;
    io->priv = priv;
    io->read_only = read_only;
    *out_io = io;
    return NTFS_OK;
}

/* ==========================================================================
 * Backend 3: In-Memory Copy-on-Write Overlay
 * ========================================================================== */

#define COW_HASH_BUCKETS 1024u

typedef struct ntfs_cow_page {
    uint64_t              page_idx;
    uint8_t              *data;
    struct ntfs_cow_page *next;
} ntfs_cow_page_t;

typedef struct ntfs_cow_priv {
    ntfs_io_t        *base;
    uint32_t          page_size;
    uint32_t          sector_size;
    uint64_t          size;
    pthread_rwlock_t  lock;
    ntfs_cow_page_t  *buckets[COW_HASH_BUCKETS];
} ntfs_cow_priv_t;

static size_t cow_hash(uint64_t page_idx) {
    uint64_t h = page_idx * 11400714819323198485ULL;
    return (size_t)(h & (COW_HASH_BUCKETS - 1u));
}

static ntfs_cow_page_t *cow_find_page_locked(ntfs_cow_priv_t *p, uint64_t page_idx) {
    size_t b = cow_hash(page_idx);
    for (ntfs_cow_page_t *cur = p->buckets[b]; cur != NULL; cur = cur->next) {
        if (cur->page_idx == page_idx) {
            return cur;
        }
    }
    return NULL;
}

static ntfs_err_t cow_get_or_alloc_page_locked(ntfs_cow_priv_t *p, uint64_t page_idx,
                                               ntfs_cow_page_t **out_page) {
    ntfs_cow_page_t *existing = cow_find_page_locked(p, page_idx);
    if (existing != NULL) {
        *out_page = existing;
        return NTFS_OK;
    }

    uint64_t page_off = 0;
    if (!ntfs_mul_u64(page_idx, (uint64_t)p->page_size, &page_off)) {
        return NTFS_ERR_OVERFLOW;
    }

    ntfs_cow_page_t *pg = (ntfs_cow_page_t *)calloc(1, sizeof(*pg));
    uint8_t *buf = (uint8_t *)calloc(1, p->page_size);
    if (pg == NULL || buf == NULL) {
        free(pg);
        free(buf);
        return NTFS_ERR_NOMEM;
    }

    if (page_off < p->size) {
        uint64_t avail = p->size - page_off;
        size_t to_read = (avail < (uint64_t)p->page_size) ? (size_t)avail : (size_t)p->page_size;
        ntfs_err_t err = ntfs_io_pread(p->base, buf, to_read, page_off);
        if (err != NTFS_OK) {
            free(pg);
            free(buf);
            return err;
        }
    }

    pg->page_idx = page_idx;
    pg->data = buf;
    size_t b = cow_hash(page_idx);
    pg->next = p->buckets[b];
    p->buckets[b] = pg;
    *out_page = pg;
    return NTFS_OK;
}

static ntfs_err_t cow_pread(ntfs_io_t *io, void *buf, size_t len, uint64_t offset) {
    ntfs_cow_priv_t *p = (ntfs_cow_priv_t *)io->priv;
    uint64_t end = 0;
    if (!ntfs_add_u64(offset, (uint64_t)len, &end) || end > p->size) {
        return NTFS_ERR_IO;
    }

    uint8_t *dst = (uint8_t *)buf;
    size_t remaining = len;
    uint64_t cur = offset;

    pthread_rwlock_rdlock(&p->lock);
    ntfs_err_t err = NTFS_OK;
    while (remaining > 0) {
        uint64_t page_idx = cur / p->page_size;
        size_t in_page = (size_t)(cur % p->page_size);
        size_t chunk = p->page_size - in_page;
        if (chunk > remaining) {
            chunk = remaining;
        }

        ntfs_cow_page_t *pg = cow_find_page_locked(p, page_idx);
        if (pg != NULL) {
            memcpy(dst, pg->data + in_page, chunk);
        } else {
            err = ntfs_io_pread(p->base, dst, chunk, cur);
            if (err != NTFS_OK) {
                break;
            }
        }
        dst += chunk;
        cur += chunk;
        remaining -= chunk;
    }
    pthread_rwlock_unlock(&p->lock);
    return err;
}

static ntfs_err_t cow_pwrite(ntfs_io_t *io, const void *buf, size_t len, uint64_t offset) {
    if (io->read_only) {
        return NTFS_ERR_ROFS;
    }
    ntfs_cow_priv_t *p = (ntfs_cow_priv_t *)io->priv;
    uint64_t end = 0;
    if (!ntfs_add_u64(offset, (uint64_t)len, &end) || end > p->size) {
        return NTFS_ERR_IO;
    }

    const uint8_t *src = (const uint8_t *)buf;
    size_t remaining = len;
    uint64_t cur = offset;

    pthread_rwlock_wrlock(&p->lock);
    ntfs_err_t err = NTFS_OK;
    while (remaining > 0) {
        uint64_t page_idx = cur / p->page_size;
        size_t in_page = (size_t)(cur % p->page_size);
        size_t chunk = p->page_size - in_page;
        if (chunk > remaining) {
            chunk = remaining;
        }

        ntfs_cow_page_t *pg = NULL;
        err = cow_get_or_alloc_page_locked(p, page_idx, &pg);
        if (err != NTFS_OK) {
            break;
        }
        memcpy(pg->data + in_page, src, chunk);
        src += chunk;
        cur += chunk;
        remaining -= chunk;
    }
    pthread_rwlock_unlock(&p->lock);
    return err;
}

static ntfs_err_t cow_sync(ntfs_io_t *io) {
    NTFS_UNUSED(io);
    return NTFS_OK;
}

static ntfs_err_t cow_discard(ntfs_io_t *io, uint64_t offset, uint64_t len) {
    if (io->read_only) {
        return NTFS_ERR_ROFS;
    }
    ntfs_cow_priv_t *p = (ntfs_cow_priv_t *)io->priv;
    uint64_t end = 0;
    if (!ntfs_add_u64(offset, len, &end) || end > p->size) {
        return NTFS_ERR_IO;
    }

    uint64_t remaining = len;
    uint64_t cur = offset;

    pthread_rwlock_wrlock(&p->lock);
    ntfs_err_t err = NTFS_OK;
    while (remaining > 0) {
        uint64_t page_idx = cur / p->page_size;
        size_t in_page = (size_t)(cur % p->page_size);
        uint64_t chunk = (uint64_t)(p->page_size - in_page);
        if (chunk > remaining) {
            chunk = remaining;
        }

        ntfs_cow_page_t *pg = NULL;
        err = cow_get_or_alloc_page_locked(p, page_idx, &pg);
        if (err != NTFS_OK) {
            break;
        }
        memset(pg->data + in_page, 0, (size_t)chunk);
        cur += chunk;
        remaining -= chunk;
    }
    pthread_rwlock_unlock(&p->lock);
    return err;
}

static ntfs_err_t cow_get_size(ntfs_io_t *io, uint64_t *out_size) {
    ntfs_cow_priv_t *p = (ntfs_cow_priv_t *)io->priv;
    *out_size = p->size;
    return NTFS_OK;
}

static ntfs_err_t cow_get_sector_size(ntfs_io_t *io, uint32_t *out_sector_size) {
    ntfs_cow_priv_t *p = (ntfs_cow_priv_t *)io->priv;
    *out_sector_size = p->sector_size;
    return NTFS_OK;
}

static void cow_close(ntfs_io_t *io) {
    ntfs_cow_priv_t *p = (ntfs_cow_priv_t *)io->priv;
    if (p != NULL) {
        for (size_t i = 0; i < COW_HASH_BUCKETS; ++i) {
            ntfs_cow_page_t *cur = p->buckets[i];
            while (cur != NULL) {
                ntfs_cow_page_t *next = cur->next;
                free(cur->data);
                free(cur);
                cur = next;
            }
        }
        pthread_rwlock_destroy(&p->lock);
        free(p);
    }
    free(io);
}

static const ntfs_io_ops_t g_cow_ops = {
    .pread           = cow_pread,
    .pwrite          = cow_pwrite,
    .sync            = cow_sync,
    .discard         = cow_discard,
    .get_size        = cow_get_size,
    .get_sector_size = cow_get_sector_size,
    .close           = cow_close,
};

ntfs_err_t ntfs_io_open_cow_overlay(ntfs_io_t *base, uint32_t page_size,
                                    ntfs_io_t **out_io) {
    if (base == NULL || out_io == NULL) {
        return NTFS_ERR_INVAL;
    }
    *out_io = NULL;

    if (page_size == 0) {
        page_size = 4096u;
    }
    if (page_size < 512u || !NTFS_IS_POW2(page_size)) {
        return NTFS_ERR_INVAL;
    }

    uint64_t size = 0;
    uint32_t sector_size = 512u;
    ntfs_err_t err = ntfs_io_size(base, &size);
    if (err != NTFS_OK) {
        return err;
    }
    err = ntfs_io_sector_size(base, &sector_size);
    if (err != NTFS_OK) {
        return err;
    }

    ntfs_io_t *io = (ntfs_io_t *)calloc(1, sizeof(*io));
    ntfs_cow_priv_t *priv = (ntfs_cow_priv_t *)calloc(1, sizeof(*priv));
    if (io == NULL || priv == NULL) {
        free(io);
        free(priv);
        return NTFS_ERR_NOMEM;
    }

    if (pthread_rwlock_init(&priv->lock, NULL) != 0) {
        free(io);
        free(priv);
        return NTFS_ERR_NOMEM;
    }

    priv->base = base;
    priv->page_size = page_size;
    priv->sector_size = sector_size;
    priv->size = size;

    io->ops = &g_cow_ops;
    io->priv = priv;
    io->read_only = false;
    *out_io = io;
    return NTFS_OK;
}

/* ==========================================================================
 * Backend 4: Fault-Injection Wrapper
 * ========================================================================== */

typedef struct ntfs_fault_priv {
    ntfs_io_t        *base;
    ntfs_fault_cfg_t  cfg;
    uint64_t          write_count;
    bool              torn_emitted;
    pthread_mutex_t   lock;
} ntfs_fault_priv_t;

static ntfs_err_t fault_pread(ntfs_io_t *io, void *buf, size_t len, uint64_t offset) {
    ntfs_fault_priv_t *p = (ntfs_fault_priv_t *)io->priv;

    pthread_mutex_lock(&p->lock);
    bool fail = p->cfg.fail_reads_in_bad_range &&
                ranges_overlap(offset, (uint64_t)len,
                               p->cfg.bad_range_start, p->cfg.bad_range_len);
    pthread_mutex_unlock(&p->lock);

    if (fail) {
        return NTFS_ERR_IO;
    }
    return ntfs_io_pread(p->base, buf, len, offset);
}

static ntfs_err_t fault_pwrite(ntfs_io_t *io, const void *buf, size_t len, uint64_t offset) {
    if (io->read_only) {
        return NTFS_ERR_ROFS;
    }
    ntfs_fault_priv_t *p = (ntfs_fault_priv_t *)io->priv;

    pthread_mutex_lock(&p->lock);
    if (p->cfg.fail_writes_in_bad_range &&
        ranges_overlap(offset, (uint64_t)len,
                       p->cfg.bad_range_start, p->cfg.bad_range_len)) {
        pthread_mutex_unlock(&p->lock);
        return NTFS_ERR_IO;
    }

    if (p->cfg.fail_write_after_ops > 0 && p->write_count >= p->cfg.fail_write_after_ops) {
        size_t torn_len = 0;
        if (!p->torn_emitted && p->cfg.torn_write_bytes > 0) {
            p->torn_emitted = true;
            torn_len = (p->cfg.torn_write_bytes < (uint64_t)len)
                           ? (size_t)p->cfg.torn_write_bytes
                           : len;
        }
        pthread_mutex_unlock(&p->lock);
        if (torn_len > 0) {
            (void)ntfs_io_pwrite(p->base, buf, torn_len, offset);
        }
        return NTFS_ERR_IO;
    }

    p->write_count++;
    pthread_mutex_unlock(&p->lock);

    return ntfs_io_pwrite(p->base, buf, len, offset);
}

static ntfs_err_t fault_sync(ntfs_io_t *io) {
    ntfs_fault_priv_t *p = (ntfs_fault_priv_t *)io->priv;
    return ntfs_io_sync(p->base);
}

static ntfs_err_t fault_discard(ntfs_io_t *io, uint64_t offset, uint64_t len) {
    if (io->read_only) {
        return NTFS_ERR_ROFS;
    }
    ntfs_fault_priv_t *p = (ntfs_fault_priv_t *)io->priv;
    return ntfs_io_discard(p->base, offset, len);
}

static ntfs_err_t fault_get_size(ntfs_io_t *io, uint64_t *out_size) {
    ntfs_fault_priv_t *p = (ntfs_fault_priv_t *)io->priv;
    return ntfs_io_size(p->base, out_size);
}

static ntfs_err_t fault_get_sector_size(ntfs_io_t *io, uint32_t *out_sector_size) {
    ntfs_fault_priv_t *p = (ntfs_fault_priv_t *)io->priv;
    return ntfs_io_sector_size(p->base, out_sector_size);
}

static void fault_close(ntfs_io_t *io) {
    ntfs_fault_priv_t *p = (ntfs_fault_priv_t *)io->priv;
    if (p != NULL) {
        pthread_mutex_destroy(&p->lock);
        free(p);
    }
    free(io);
}

static const ntfs_io_ops_t g_fault_ops = {
    .pread           = fault_pread,
    .pwrite          = fault_pwrite,
    .sync            = fault_sync,
    .discard         = fault_discard,
    .get_size        = fault_get_size,
    .get_sector_size = fault_get_sector_size,
    .close           = fault_close,
};

ntfs_err_t ntfs_io_open_fault(ntfs_io_t *base, const ntfs_fault_cfg_t *cfg,
                              ntfs_io_t **out_io) {
    if (base == NULL || cfg == NULL || out_io == NULL) {
        return NTFS_ERR_INVAL;
    }
    *out_io = NULL;

    ntfs_io_t *io = (ntfs_io_t *)calloc(1, sizeof(*io));
    ntfs_fault_priv_t *priv = (ntfs_fault_priv_t *)calloc(1, sizeof(*priv));
    if (io == NULL || priv == NULL) {
        free(io);
        free(priv);
        return NTFS_ERR_NOMEM;
    }

    if (pthread_mutex_init(&priv->lock, NULL) != 0) {
        free(io);
        free(priv);
        return NTFS_ERR_NOMEM;
    }

    priv->base = base;
    priv->cfg = *cfg;
    priv->write_count = 0;
    priv->torn_emitted = false;

    io->ops = &g_fault_ops;
    io->priv = priv;
    io->read_only = base->read_only;
    *out_io = io;
    return NTFS_OK;
}

ntfs_err_t ntfs_io_fault_update(ntfs_io_t *fault_io, const ntfs_fault_cfg_t *cfg) {
    if (fault_io == NULL || cfg == NULL || fault_io->ops != &g_fault_ops) {
        return NTFS_ERR_INVAL;
    }
    ntfs_fault_priv_t *p = (ntfs_fault_priv_t *)fault_io->priv;
    pthread_mutex_lock(&p->lock);
    p->cfg = *cfg;
    p->torn_emitted = false;
    pthread_mutex_unlock(&p->lock);
    return NTFS_OK;
}

uint64_t ntfs_io_fault_write_count(const ntfs_io_t *fault_io) {
    if (fault_io == NULL || fault_io->ops != &g_fault_ops) {
        return 0;
    }
    ntfs_fault_priv_t *p = (ntfs_fault_priv_t *)fault_io->priv;
    pthread_mutex_lock(&p->lock);
    uint64_t cnt = p->write_count;
    pthread_mutex_unlock(&p->lock);
    return cnt;
}

/* ==========================================================================
 * Core I/O Dispatch Helpers
 * ========================================================================== */

ntfs_err_t ntfs_io_pread(ntfs_io_t *io, void *buf, size_t len, uint64_t offset) {
    if (io == NULL || io->ops == NULL || io->ops->pread == NULL) {
        return NTFS_ERR_INVAL;
    }
    if (len == 0) {
        return NTFS_OK;
    }
    if (buf == NULL) {
        return NTFS_ERR_INVAL;
    }
    ntfs_err_t err = io->ops->pread(io, buf, len, offset);
    if (err == NTFS_OK) {
        __atomic_fetch_add(&io->bytes_read, (uint64_t)len, __ATOMIC_RELAXED);
    }
    return err;
}

ntfs_err_t ntfs_io_pwrite(ntfs_io_t *io, const void *buf, size_t len, uint64_t offset) {
    if (io == NULL || io->ops == NULL || io->ops->pwrite == NULL) {
        return NTFS_ERR_INVAL;
    }
    if (io->read_only) {
        return NTFS_ERR_ROFS;
    }
    if (len == 0) {
        return NTFS_OK;
    }
    if (buf == NULL) {
        return NTFS_ERR_INVAL;
    }
    ntfs_err_t err = io->ops->pwrite(io, buf, len, offset);
    if (err == NTFS_OK) {
        __atomic_fetch_add(&io->bytes_written, (uint64_t)len, __ATOMIC_RELAXED);
    }
    return err;
}

ntfs_err_t ntfs_io_sync(ntfs_io_t *io) {
    if (io == NULL || io->ops == NULL || io->ops->sync == NULL) {
        return NTFS_ERR_INVAL;
    }
    return io->ops->sync(io);
}

ntfs_err_t ntfs_io_discard(ntfs_io_t *io, uint64_t offset, uint64_t len) {
    if (io == NULL || io->ops == NULL || io->ops->discard == NULL) {
        return NTFS_ERR_INVAL;
    }
    if (io->read_only) {
        return NTFS_ERR_ROFS;
    }
    if (len == 0) {
        return NTFS_OK;
    }
    return io->ops->discard(io, offset, len);
}

ntfs_err_t ntfs_io_size(ntfs_io_t *io, uint64_t *out_size) {
    if (io == NULL || io->ops == NULL || io->ops->get_size == NULL || out_size == NULL) {
        return NTFS_ERR_INVAL;
    }
    return io->ops->get_size(io, out_size);
}

ntfs_err_t ntfs_io_sector_size(ntfs_io_t *io, uint32_t *out_sector_size) {
    if (io == NULL || io->ops == NULL || io->ops->get_sector_size == NULL ||
        out_sector_size == NULL) {
        return NTFS_ERR_INVAL;
    }
    return io->ops->get_sector_size(io, out_sector_size);
}

void ntfs_io_close(ntfs_io_t *io) {
    if (io == NULL) {
        return;
    }
    if (io->ops != NULL && io->ops->close != NULL) {
        io->ops->close(io);
    } else {
        free(io);
    }
}
