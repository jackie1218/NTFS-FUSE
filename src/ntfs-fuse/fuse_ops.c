#include "fuse_ops.h"

#include "ntfs/ops.h"
#include "ntfs/reparse.h"

#include <errno.h>
#include <fcntl.h>
#include <linux/fs.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <time.h>
#include <unistd.h>

#ifndef SEEK_DATA
#define SEEK_DATA 3
#endif
#ifndef SEEK_HOLE
#define SEEK_HOLE 4
#endif

/* ==========================================================================
 * Helpers
 * ========================================================================== */

static inline ntfs_fuse_ctx_t *req_ctx(fuse_req_t req) {
    return (ntfs_fuse_ctx_t *)fuse_req_userdata(req);
}

static void ntfs_stat_to_posix(const ntfs_volume_t *vol, const ntfs_stat_t *ns,
                               struct stat *st) {
    memset(st, 0, sizeof(*st));
    st->st_ino     = ntfs_mft_to_ino(ns->mft_no);
    st->st_mode    = ns->mode;
    st->st_nlink   = ns->nlink;
    st->st_uid     = ns->uid;
    st->st_gid     = ns->gid;
    st->st_rdev    = ns->rdev;
    st->st_size    = (off_t)ns->size;
    st->st_blksize = (blksize_t)((vol != NULL && vol->boot.bytes_per_cluster > 0)
                                     ? vol->boot.bytes_per_cluster
                                     : 4096u);
    st->st_blocks  = (blkcnt_t)((ns->allocated_bytes + 511u) / 512u);
    st->st_atim    = ns->atime;
    st->st_mtim    = ns->mtime;
    st->st_ctim    = ns->ctime;
}

static void fill_entry_param(const ntfs_fuse_ctx_t *ctx,
                             const ntfs_stat_t *ns,
                             bool dir_case_sensitive,
                             struct fuse_entry_param *e) {
    memset(e, 0, sizeof(*e));
    e->ino           = ntfs_mft_to_ino(ns->mft_no);
    e->generation    = (uint64_t)ns->seq_no;
    e->attr_timeout  = ctx->opts.attr_timeout;
    e->entry_timeout = dir_case_sensitive ? ctx->opts.entry_timeout : 0.0;
    ntfs_stat_to_posix(ctx->vol, ns, &e->attr);
}

static void reclaim_pending_cb(ntfs_mft_no_t mft_no, void *user) {
    ntfs_volume_t *vol = (ntfs_volume_t *)user;
    if (vol != NULL && !vol->opts.read_only) {
        (void)ntfs_op_reclaim_inode(vol, mft_no);
    }
}

/*
 * Close fh_id and, if inode's open_count has reached 0 while pending_reclaim
 * is set, reclaim its on-disk MFT record & clusters under inode write lock.
 * Caller must keep inode pinned (if non-NULL) across this call.
 */
static void close_fh_and_maybe_reclaim(ntfs_fuse_ctx_t *ctx,
                                       ntfs_fuse_inode_t *inode,
                                       uint64_t fh_id) {
    if (fh_id != 0) {
        ntfs_fh_close(&ctx->fhs, &ctx->inodes, fh_id);
    }
    if (inode != NULL) {
        ntfs_inode_wrlock(inode);
        if (ntfs_inode_take_reclaim_if_closed(&ctx->inodes, inode)) {
            if (!ctx->opts.ntfs.read_only) {
                (void)ntfs_op_reclaim_inode(ctx->vol, inode->mft_no);
            }
            ntfs_inode_invalidate_meta(&ctx->inodes, inode);
        }
        ntfs_inode_unlock(inode);
    }
}

/*
 * Resolve an inode from the table; if absent (e.g., after table miss on root or
 * stale handle), fall back to pinning by MFT number if valid.
 */
static ntfs_fuse_inode_t *resolve_inode(ntfs_fuse_ctx_t *ctx, fuse_ino_t ino) {
    ntfs_fuse_inode_t *inode = ntfs_inode_get(&ctx->inodes, ino);
    if (inode != NULL) {
        return inode;
    }
    if (ino == 0) {
        return NULL;
    }
    ntfs_mft_no_t mft_no = ntfs_ino_to_mft(ino);
    return ntfs_inode_lookup_or_create(&ctx->inodes, mft_no, 0u, false);
}

/* ==========================================================================
 * Lifecycle: init & destroy
 * ========================================================================== */

static void ntfs_ll_init(void *userdata, struct fuse_conn_info *conn) {
    ntfs_fuse_ctx_t *ctx = (ntfs_fuse_ctx_t *)userdata;
    if (ctx == NULL || conn == NULL) {
        return;
    }

    /* High-performance FUSE3 capability negotiation (ntfs-runtime.md §4.2).
     * Intentionally omit FUSE_CAP_POSIX_LOCKS so the Linux kernel VFS
     * enforces real local POSIX locks without fake userspace stubs. */
    uint32_t want = FUSE_CAP_ASYNC_READ
                  | FUSE_CAP_PARALLEL_DIROPS
                  | FUSE_CAP_CACHE_SYMLINKS
                  | FUSE_CAP_READDIRPLUS
                  | FUSE_CAP_READDIRPLUS_AUTO
                  | FUSE_CAP_ATOMIC_O_TRUNC
                  | FUSE_CAP_AUTO_INVAL_DATA;

    if (ctx->opts.writeback && !ctx->opts.ntfs.read_only) {
        want |= FUSE_CAP_WRITEBACK_CACHE;
    } else {
        conn->want &= ~(uint32_t)FUSE_CAP_WRITEBACK_CACHE;
    }

    if (ctx->opts.splice) {
        want |= FUSE_CAP_SPLICE_READ | FUSE_CAP_SPLICE_WRITE | FUSE_CAP_SPLICE_MOVE;
    } else {
        conn->want &= ~(uint32_t)(FUSE_CAP_SPLICE_READ |
                                  FUSE_CAP_SPLICE_WRITE |
                                  FUSE_CAP_SPLICE_MOVE);
    }

    conn->want |= (conn->capable & want);

    /* Configure throughput and queue depth parameters */
    if (ctx->opts.max_write >= NTFS_FUSE_MIN_MAX_WRITE) {
        conn->max_write = ctx->opts.max_write;
    }
    if (conn->max_readahead < (1024u * 1024u)) {
        conn->max_readahead = 1024u * 1024u;
    }
    if (conn->max_background < 64u) {
        conn->max_background = 64u;
    }
    if (conn->congestion_threshold < 48u) {
        conn->congestion_threshold = 48u;
    }
}

static void ntfs_ll_destroy(void *userdata) {
    ntfs_fuse_ctx_t *ctx = (ntfs_fuse_ctx_t *)userdata;
    if (ctx == NULL) {
        return;
    }
    if (ctx->inodes_ready && ctx->vol != NULL) {
        ntfs_inode_drain_pending_reclaim(&ctx->inodes, reclaim_pending_cb, ctx->vol);
    }
    if (ctx->vol != NULL) {
        (void)ntfs_volume_sync(ctx->vol);
    }
}

/* ==========================================================================
 * Lookup, Forget & Metadata
 * ========================================================================== */

static void ntfs_ll_lookup(fuse_req_t req, fuse_ino_t parent, const char *name) {
    ntfs_fuse_ctx_t *ctx = req_ctx(req);
    ntfs_fuse_inode_t *dir = resolve_inode(ctx, parent);
    if (dir == NULL) {
        fuse_reply_err(req, ENOENT);
        return;
    }

    ntfs_mft_no_t child_mft = 0;
    ntfs_stat_t st;
    memset(&st, 0, sizeof(st));

    ntfs_inode_rdlock(dir);
    bool dir_cs = ntfs_op_dir_is_case_sensitive(ctx->vol, dir->mft_no);
    ntfs_err_t err = ntfs_op_lookup(ctx->vol, dir->mft_no, name, &child_mft, &st);
    ntfs_inode_unlock(dir);
    ntfs_inode_unpin(&ctx->inodes, dir);

    if (err == NTFS_ERR_NOENT) {
        /* Negative entry caching (disabled on case-insensitive dirs to prevent aliasing) */
        struct fuse_entry_param neg;
        memset(&neg, 0, sizeof(neg));
        neg.ino           = 0;
        neg.entry_timeout = dir_cs ? ctx->opts.negative_timeout : 0.0;
        fuse_reply_entry(req, &neg);
        return;
    }
    if (err != NTFS_OK) {
        fuse_reply_err(req, ntfs_err_to_errno(err));
        return;
    }

    ntfs_fuse_inode_t *child =
        ntfs_inode_lookup_or_create(&ctx->inodes, child_mft, st.seq_no, true);
    if (child == NULL) {
        fuse_reply_err(req, ENOMEM);
        return;
    }
    ntfs_inode_update_meta(&ctx->inodes, child, st.size, st.mtime);

    struct fuse_entry_param e;
    fill_entry_param(ctx, &st, dir_cs, &e);
    if (fuse_reply_entry(req, &e) != 0) {
        ntfs_inode_forget(&ctx->inodes, e.ino, 1u);
    }
    ntfs_inode_unpin(&ctx->inodes, child);
}

static void ntfs_ll_forget(fuse_req_t req, fuse_ino_t ino, uint64_t nlookup) {
    ntfs_fuse_ctx_t *ctx = req_ctx(req);
    ntfs_inode_forget(&ctx->inodes, ino, nlookup);
    fuse_reply_none(req);
}

static void ntfs_ll_forget_multi(fuse_req_t req, size_t count,
                                 struct fuse_forget_data *forgets) {
    ntfs_fuse_ctx_t *ctx = req_ctx(req);
    ntfs_inode_forget_multi(&ctx->inodes, count, forgets);
    fuse_reply_none(req);
}

static void ntfs_ll_getattr(fuse_req_t req, fuse_ino_t ino,
                            struct fuse_file_info *fi) {
    NTFS_UNUSED(fi);
    ntfs_fuse_ctx_t *ctx = req_ctx(req);
    ntfs_fuse_inode_t *inode = resolve_inode(ctx, ino);
    if (inode == NULL) {
        fuse_reply_err(req, ESTALE);
        return;
    }

    ntfs_stat_t ns;
    memset(&ns, 0, sizeof(ns));

    ntfs_inode_rdlock(inode);
    ntfs_err_t err = ntfs_op_getattr(ctx->vol, inode->mft_no, &ns);
    ntfs_inode_unlock(inode);
    ntfs_inode_unpin(&ctx->inodes, inode);

    if (err != NTFS_OK) {
        fuse_reply_err(req, ntfs_err_to_errno(err));
        return;
    }

    struct stat st;
    ntfs_stat_to_posix(ctx->vol, &ns, &st);
    fuse_reply_attr(req, &st, ctx->opts.attr_timeout);
}

static void ntfs_ll_setattr(fuse_req_t req, fuse_ino_t ino, struct stat *attr,
                            int to_set, struct fuse_file_info *fi) {
    NTFS_UNUSED(fi);
    ntfs_fuse_ctx_t *ctx = req_ctx(req);
    if (ctx->opts.ntfs.read_only) {
        fuse_reply_err(req, EROFS);
        return;
    }

    ntfs_fuse_inode_t *inode = resolve_inode(ctx, ino);
    if (inode == NULL) {
        fuse_reply_err(req, ESTALE);
        return;
    }

    ntfs_setattr_req_t sreq;
    memset(&sreq, 0, sizeof(sreq));

    struct timespec now;
    memset(&now, 0, sizeof(now));
    if ((to_set & (FUSE_SET_ATTR_ATIME_NOW | FUSE_SET_ATTR_MTIME_NOW)) != 0) {
        (void)clock_gettime(CLOCK_REALTIME, &now);
    }

    if ((to_set & FUSE_SET_ATTR_MODE) != 0) {
        sreq.mask |= NTFS_SETATTR_MODE;
        sreq.mode = attr->st_mode;
    }
    if ((to_set & FUSE_SET_ATTR_UID) != 0) {
        sreq.mask |= NTFS_SETATTR_UID;
        sreq.uid = attr->st_uid;
    }
    if ((to_set & FUSE_SET_ATTR_GID) != 0) {
        sreq.mask |= NTFS_SETATTR_GID;
        sreq.gid = attr->st_gid;
    }
    if ((to_set & FUSE_SET_ATTR_SIZE) != 0) {
        if (attr->st_size < 0) {
            ntfs_inode_unpin(&ctx->inodes, inode);
            fuse_reply_err(req, EINVAL);
            return;
        }
        sreq.mask |= NTFS_SETATTR_SIZE;
        sreq.size = (uint64_t)attr->st_size;
    }
    if ((to_set & FUSE_SET_ATTR_ATIME_NOW) != 0) {
        sreq.mask |= NTFS_SETATTR_ATIME;
        sreq.atime = now;
    } else if ((to_set & FUSE_SET_ATTR_ATIME) != 0) {
        sreq.mask |= NTFS_SETATTR_ATIME;
        sreq.atime = attr->st_atim;
    }
    if ((to_set & FUSE_SET_ATTR_MTIME_NOW) != 0) {
        sreq.mask |= NTFS_SETATTR_MTIME;
        sreq.mtime = now;
    } else if ((to_set & FUSE_SET_ATTR_MTIME) != 0) {
        sreq.mask |= NTFS_SETATTR_MTIME;
        sreq.mtime = attr->st_mtim;
    }
    if ((to_set & FUSE_SET_ATTR_CTIME) != 0) {
        sreq.mask |= NTFS_SETATTR_CTIME;
        sreq.ctime = attr->st_ctim;
    }

    ntfs_stat_t ns;
    memset(&ns, 0, sizeof(ns));

    ntfs_inode_wrlock(inode);
    ntfs_err_t err = ntfs_op_setattr(ctx->vol, inode->mft_no, &sreq, &ns);
    if (err == NTFS_OK) {
        ntfs_inode_update_meta(&ctx->inodes, inode, ns.size, ns.mtime);
    }
    ntfs_inode_unlock(inode);
    ntfs_inode_unpin(&ctx->inodes, inode);

    if (err != NTFS_OK) {
        fuse_reply_err(req, ntfs_err_to_errno(err));
        return;
    }

    struct stat st;
    ntfs_stat_to_posix(ctx->vol, &ns, &st);
    fuse_reply_attr(req, &st, ctx->opts.attr_timeout);
}

/* ==========================================================================
 * Symlinks, Nodes, Directories, Links & Rename
 * ========================================================================== */

static void ntfs_ll_readlink(fuse_req_t req, fuse_ino_t ino) {
    ntfs_fuse_ctx_t *ctx = req_ctx(req);
    ntfs_fuse_inode_t *inode = resolve_inode(ctx, ino);
    if (inode == NULL) {
        fuse_reply_err(req, ESTALE);
        return;
    }

    char target[4096];
    size_t out_len = 0;

    ntfs_inode_rdlock(inode);
    ntfs_err_t err = ntfs_op_readlink(ctx->vol, inode->mft_no,
                                      target, sizeof(target) - 1u, &out_len);
    ntfs_inode_unlock(inode);
    ntfs_inode_unpin(&ctx->inodes, inode);

    if (err != NTFS_OK) {
        fuse_reply_err(req, ntfs_err_to_errno(err));
        return;
    }

    if (out_len >= sizeof(target)) {
        out_len = sizeof(target) - 1u;
    }
    target[out_len] = '\0';
    fuse_reply_readlink(req, target);
}

static void reply_new_child(fuse_req_t req, ntfs_fuse_ctx_t *ctx,
                            ntfs_mft_no_t child_mft, const ntfs_stat_t *st,
                            bool dir_case_sensitive) {
    ntfs_fuse_inode_t *child =
        ntfs_inode_lookup_or_create(&ctx->inodes, child_mft, st->seq_no, true);
    if (child == NULL) {
        fuse_reply_err(req, ENOMEM);
        return;
    }
    ntfs_inode_update_meta(&ctx->inodes, child, st->size, st->mtime);

    struct fuse_entry_param e;
    fill_entry_param(ctx, st, dir_case_sensitive, &e);
    if (fuse_reply_entry(req, &e) != 0) {
        ntfs_inode_forget(&ctx->inodes, e.ino, 1u);
    }
    ntfs_inode_unpin(&ctx->inodes, child);
}

static void ntfs_ll_mknod(fuse_req_t req, fuse_ino_t parent, const char *name,
                          mode_t mode, dev_t rdev) {
    ntfs_fuse_ctx_t *ctx = req_ctx(req);
    if (ctx->opts.ntfs.read_only) {
        fuse_reply_err(req, EROFS);
        return;
    }
    ntfs_fuse_inode_t *dir = resolve_inode(ctx, parent);
    if (dir == NULL) {
        fuse_reply_err(req, ENOENT);
        return;
    }

    ntfs_mft_no_t child_mft = 0;
    ntfs_stat_t st;
    memset(&st, 0, sizeof(st));

    ntfs_inode_wrlock(dir);
    bool dir_cs = ntfs_op_dir_is_case_sensitive(ctx->vol, dir->mft_no);
    ntfs_err_t err = ntfs_op_mknod(ctx->vol, dir->mft_no, name, mode, rdev,
                                   &child_mft, &st);
    if (err == NTFS_OK) {
        ntfs_inode_invalidate_meta(&ctx->inodes, dir);
    }
    ntfs_inode_unlock(dir);
    ntfs_inode_unpin(&ctx->inodes, dir);

    if (err != NTFS_OK) {
        fuse_reply_err(req, ntfs_err_to_errno(err));
        return;
    }
    reply_new_child(req, ctx, child_mft, &st, dir_cs);
}

static void ntfs_ll_mkdir(fuse_req_t req, fuse_ino_t parent, const char *name,
                          mode_t mode) {
    ntfs_fuse_ctx_t *ctx = req_ctx(req);
    if (ctx->opts.ntfs.read_only) {
        fuse_reply_err(req, EROFS);
        return;
    }
    ntfs_fuse_inode_t *dir = resolve_inode(ctx, parent);
    if (dir == NULL) {
        fuse_reply_err(req, ENOENT);
        return;
    }

    ntfs_mft_no_t child_mft = 0;
    ntfs_stat_t st;
    memset(&st, 0, sizeof(st));

    ntfs_inode_wrlock(dir);
    bool dir_cs = ntfs_op_dir_is_case_sensitive(ctx->vol, dir->mft_no);
    ntfs_err_t err = ntfs_op_mkdir(ctx->vol, dir->mft_no, name, mode,
                                   &child_mft, &st);
    if (err == NTFS_OK) {
        ntfs_inode_invalidate_meta(&ctx->inodes, dir);
    }
    ntfs_inode_unlock(dir);
    ntfs_inode_unpin(&ctx->inodes, dir);

    if (err != NTFS_OK) {
        fuse_reply_err(req, ntfs_err_to_errno(err));
        return;
    }
    reply_new_child(req, ctx, child_mft, &st, dir_cs);
}

static void do_remove_common(fuse_req_t req, fuse_ino_t parent, const char *name,
                             bool is_rmdir) {
    ntfs_fuse_ctx_t *ctx = req_ctx(req);
    if (ctx->opts.ntfs.read_only) {
        fuse_reply_err(req, EROFS);
        return;
    }
    ntfs_fuse_inode_t *dir = resolve_inode(ctx, parent);
    if (dir == NULL) {
        fuse_reply_err(req, ENOENT);
        return;
    }

    /* Deadlock-free locking: trywrlock fast path, ascending mft_no slow path */
    ntfs_fuse_inode_t *locked[2] = { NULL, NULL };
    size_t nlocked = 0u;
    ntfs_fuse_inode_t *child = NULL;

    for (;;) {
        ntfs_inode_wrlock(dir);
        ntfs_mft_no_t child_mft = 0;
        ntfs_stat_t child_st;
        memset(&child_st, 0, sizeof(child_st));
        ntfs_err_t lerr = ntfs_op_lookup(ctx->vol, dir->mft_no, name,
                                         &child_mft, &child_st);
        if (lerr != NTFS_OK) {
            locked[0] = dir;
            nlocked = 1u;
            child = NULL;
            break;
        }
        if (child_mft == dir->mft_no) {
            locked[0] = dir;
            nlocked = 1u;
            child = NULL;
            break;
        }
        child = ntfs_inode_lookup_or_create(&ctx->inodes, child_mft,
                                            child_st.seq_no, false);
        if (child == NULL) {
            ntfs_inode_unlock(dir);
            ntfs_inode_unpin(&ctx->inodes, dir);
            fuse_reply_err(req, ENOMEM);
            return;
        }
        if (pthread_rwlock_trywrlock(&child->rwlock) == 0) {
            locked[0] = dir;
            locked[1] = child;
            nlocked = 2u;
            break;
        }
        /* Slow path: unlock dir and re-lock {dir, child} in ascending mft_no order */
        ntfs_inode_unlock(dir);
        locked[0] = dir;
        locked[1] = child;
        nlocked = 2u;
        ntfs_inode_wrlock_sorted(locked, nlocked);

        ntfs_mft_no_t verify_mft = 0;
        memset(&child_st, 0, sizeof(child_st));
        ntfs_err_t verr = ntfs_op_lookup(ctx->vol, dir->mft_no, name,
                                         &verify_mft, &child_st);
        if (verr != NTFS_OK || verify_mft == child_mft) {
            break;
        }
        ntfs_inode_unlock_sorted(locked, nlocked);
        ntfs_inode_unpin(&ctx->inodes, child);
        child = NULL;
        nlocked = 0u;
    }

    bool defer = (child != NULL &&
                  ntfs_inode_get_open_count(&ctx->inodes, child) > 0u);
    ntfs_mft_no_t deferred_mft = 0;
    ntfs_err_t err = is_rmdir
        ? ntfs_op_rmdir_ex(ctx->vol, dir->mft_no, name, defer, &deferred_mft)
        : ntfs_op_unlink_ex(ctx->vol, dir->mft_no, name, defer, &deferred_mft);

    if (err == NTFS_OK) {
        ntfs_inode_invalidate_meta(&ctx->inodes, dir);
        if (child != NULL) {
            ntfs_inode_invalidate_meta(&ctx->inodes, child);
            if (deferred_mft != 0 && child->mft_no == deferred_mft) {
                ntfs_inode_set_pending_reclaim(&ctx->inodes, child, true);
            }
        }
    }

    for (size_t i = nlocked; i > 0u; i--) {
        ntfs_inode_unlock(locked[i - 1u]);
    }
    if (child != NULL) {
        ntfs_inode_unpin(&ctx->inodes, child);
    }
    ntfs_inode_unpin(&ctx->inodes, dir);

    fuse_reply_err(req, (err == NTFS_OK) ? 0 : ntfs_err_to_errno(err));
}

static void ntfs_ll_unlink(fuse_req_t req, fuse_ino_t parent, const char *name) {
    do_remove_common(req, parent, name, false);
}

static void ntfs_ll_rmdir(fuse_req_t req, fuse_ino_t parent, const char *name) {
    do_remove_common(req, parent, name, true);
}

static void ntfs_ll_symlink(fuse_req_t req, const char *link,
                            fuse_ino_t parent, const char *name) {
    ntfs_fuse_ctx_t *ctx = req_ctx(req);
    if (ctx->opts.ntfs.read_only) {
        fuse_reply_err(req, EROFS);
        return;
    }
    ntfs_fuse_inode_t *dir = resolve_inode(ctx, parent);
    if (dir == NULL) {
        fuse_reply_err(req, ENOENT);
        return;
    }

    ntfs_mft_no_t child_mft = 0;
    ntfs_stat_t st;
    memset(&st, 0, sizeof(st));

    ntfs_inode_wrlock(dir);
    bool dir_cs = ntfs_op_dir_is_case_sensitive(ctx->vol, dir->mft_no);
    ntfs_err_t err = ntfs_op_symlink(ctx->vol, dir->mft_no, name, link,
                                     &child_mft, &st);
    if (err == NTFS_OK) {
        ntfs_inode_invalidate_meta(&ctx->inodes, dir);
    }
    ntfs_inode_unlock(dir);
    ntfs_inode_unpin(&ctx->inodes, dir);

    if (err != NTFS_OK) {
        fuse_reply_err(req, ntfs_err_to_errno(err));
        return;
    }
    reply_new_child(req, ctx, child_mft, &st, dir_cs);
}

static void ntfs_ll_rename(fuse_req_t req, fuse_ino_t parent, const char *name,
                           fuse_ino_t newparent, const char *newname,
                           unsigned int flags) {
    ntfs_fuse_ctx_t *ctx = req_ctx(req);
    if (ctx->opts.ntfs.read_only) {
        fuse_reply_err(req, EROFS);
        return;
    }

    /* Validate Linux renameat2 flags */
    const unsigned int allowed = (unsigned int)(RENAME_NOREPLACE | RENAME_EXCHANGE);
    if ((flags & ~allowed) != 0u) {
        fuse_reply_err(req, EINVAL);
        return;
    }
    if ((flags & RENAME_NOREPLACE) != 0u && (flags & RENAME_EXCHANGE) != 0u) {
        fuse_reply_err(req, EINVAL);
        return;
    }

    ntfs_fuse_inode_t *old_dir = resolve_inode(ctx, parent);
    if (old_dir == NULL) {
        fuse_reply_err(req, ENOENT);
        return;
    }
    ntfs_fuse_inode_t *new_dir = (newparent == parent)
                                     ? old_dir
                                     : resolve_inode(ctx, newparent);
    if (new_dir == NULL) {
        ntfs_inode_unpin(&ctx->inodes, old_dir);
        fuse_reply_err(req, ENOENT);
        return;
    }

    /* Deadlock-free locking: trywrlock fast path, ascending mft_no slow path */
    ntfs_fuse_inode_t *locked[4] = { NULL, NULL, NULL, NULL };
    size_t nlocked = 0u;
    ntfs_fuse_inode_t *src_child = NULL;
    ntfs_fuse_inode_t *dst_child = NULL;

    for (;;) {
        ntfs_inode_wrlock_pair(old_dir, new_dir);

        ntfs_mft_no_t src_mft = 0;
        ntfs_mft_no_t dst_mft = 0;
        bool has_src = false;
        bool has_dst = false;
        ntfs_stat_t tmp_st;

        memset(&tmp_st, 0, sizeof(tmp_st));
        if (ntfs_op_lookup(ctx->vol, old_dir->mft_no, name, &src_mft, &tmp_st) == NTFS_OK) {
            has_src = true;
            if (src_mft != old_dir->mft_no && src_mft != new_dir->mft_no) {
                src_child = ntfs_inode_lookup_or_create(&ctx->inodes, src_mft,
                                                        tmp_st.seq_no, false);
                if (src_child == NULL) {
                    ntfs_inode_unlock_pair(old_dir, new_dir);
                    if (new_dir != old_dir) {
                        ntfs_inode_unpin(&ctx->inodes, new_dir);
                    }
                    ntfs_inode_unpin(&ctx->inodes, old_dir);
                    fuse_reply_err(req, ENOMEM);
                    return;
                }
            }
        }
        memset(&tmp_st, 0, sizeof(tmp_st));
        if (ntfs_op_lookup(ctx->vol, new_dir->mft_no, newname, &dst_mft, &tmp_st) == NTFS_OK) {
            has_dst = true;
            if (dst_mft != old_dir->mft_no && dst_mft != new_dir->mft_no &&
                (!has_src || dst_mft != src_mft)) {
                dst_child = ntfs_inode_lookup_or_create(&ctx->inodes, dst_mft,
                                                        tmp_st.seq_no, false);
                if (dst_child == NULL) {
                    ntfs_inode_unlock_pair(old_dir, new_dir);
                    if (src_child != NULL) {
                        ntfs_inode_unpin(&ctx->inodes, src_child);
                    }
                    if (new_dir != old_dir) {
                        ntfs_inode_unpin(&ctx->inodes, new_dir);
                    }
                    ntfs_inode_unpin(&ctx->inodes, old_dir);
                    fuse_reply_err(req, ENOMEM);
                    return;
                }
            }
        }

        /* Fast path: trywrlock children while holding parent pair */
        bool got_src = (src_child == NULL);
        bool got_dst = (dst_child == NULL);
        if (src_child != NULL && pthread_rwlock_trywrlock(&src_child->rwlock) == 0) {
            got_src = true;
        }
        if (got_src && dst_child != NULL &&
            pthread_rwlock_trywrlock(&dst_child->rwlock) == 0) {
            got_dst = true;
        }
        if (got_src && got_dst) {
            nlocked = 0u;
            locked[nlocked++] = old_dir;
            if (new_dir != old_dir) {
                locked[nlocked++] = new_dir;
            }
            if (src_child != NULL) {
                locked[nlocked++] = src_child;
            }
            if (dst_child != NULL) {
                locked[nlocked++] = dst_child;
            }
            break;
        }

        /* Slow path: release all and lock unique set in ascending mft_no order */
        if (got_src && src_child != NULL) {
            ntfs_inode_unlock(src_child);
        }
        ntfs_inode_unlock_pair(old_dir, new_dir);

        nlocked = 0u;
        locked[nlocked++] = old_dir;
        if (new_dir != old_dir) {
            locked[nlocked++] = new_dir;
        }
        if (src_child != NULL) {
            locked[nlocked++] = src_child;
        }
        if (dst_child != NULL) {
            locked[nlocked++] = dst_child;
        }
        ntfs_inode_wrlock_sorted(locked, nlocked);

        /* Re-verify lookups under the sorted lock set */
        ntfs_mft_no_t v_src = 0;
        ntfs_mft_no_t v_dst = 0;
        memset(&tmp_st, 0, sizeof(tmp_st));
        bool v_has_src = (ntfs_op_lookup(ctx->vol, old_dir->mft_no, name,
                                         &v_src, &tmp_st) == NTFS_OK);
        memset(&tmp_st, 0, sizeof(tmp_st));
        bool v_has_dst = (ntfs_op_lookup(ctx->vol, new_dir->mft_no, newname,
                                         &v_dst, &tmp_st) == NTFS_OK);
        bool src_ok = (!v_has_src ||
                       (has_src && v_src == src_mft &&
                        (src_child != NULL || v_src == old_dir->mft_no || v_src == new_dir->mft_no)));
        bool dst_ok = (!v_has_dst ||
                       (has_dst && v_dst == dst_mft &&
                        (dst_child != NULL || v_dst == old_dir->mft_no || v_dst == new_dir->mft_no ||
                         (has_src && v_dst == src_mft))));
        if (src_ok && dst_ok) {
            break;
        }

        ntfs_inode_unlock_sorted(locked, nlocked);
        if (dst_child != NULL) {
            ntfs_inode_unpin(&ctx->inodes, dst_child);
            dst_child = NULL;
        }
        if (src_child != NULL) {
            ntfs_inode_unpin(&ctx->inodes, src_child);
            src_child = NULL;
        }
        nlocked = 0u;
    }

    bool defer_dst = (dst_child != NULL &&
                      ntfs_inode_get_open_count(&ctx->inodes, dst_child) > 0u);
    ntfs_mft_no_t deferred_mft = 0;
    ntfs_err_t err = ntfs_op_rename_ex(ctx->vol, old_dir->mft_no, name,
                                       new_dir->mft_no, newname, (uint32_t)flags,
                                       defer_dst, &deferred_mft);

    if (err == NTFS_OK) {
        ntfs_inode_invalidate_meta(&ctx->inodes, old_dir);
        if (new_dir != old_dir) {
            ntfs_inode_invalidate_meta(&ctx->inodes, new_dir);
        }
        if (src_child != NULL) {
            ntfs_inode_invalidate_meta(&ctx->inodes, src_child);
        }
        if (dst_child != NULL) {
            ntfs_inode_invalidate_meta(&ctx->inodes, dst_child);
            if (deferred_mft != 0 && dst_child->mft_no == deferred_mft) {
                ntfs_inode_set_pending_reclaim(&ctx->inodes, dst_child, true);
            }
        }
    }

    for (size_t i = nlocked; i > 0u; i--) {
        ntfs_inode_unlock(locked[i - 1u]);
    }
    if (dst_child != NULL) {
        ntfs_inode_unpin(&ctx->inodes, dst_child);
    }
    if (src_child != NULL) {
        ntfs_inode_unpin(&ctx->inodes, src_child);
    }

    if (new_dir != old_dir) {
        ntfs_inode_unpin(&ctx->inodes, new_dir);
    }
    ntfs_inode_unpin(&ctx->inodes, old_dir);

    fuse_reply_err(req, (err == NTFS_OK) ? 0 : ntfs_err_to_errno(err));
}

static void ntfs_ll_link(fuse_req_t req, fuse_ino_t ino,
                         fuse_ino_t newparent, const char *newname) {
    ntfs_fuse_ctx_t *ctx = req_ctx(req);
    if (ctx->opts.ntfs.read_only) {
        fuse_reply_err(req, EROFS);
        return;
    }
    ntfs_fuse_inode_t *dir = resolve_inode(ctx, newparent);
    if (dir == NULL) {
        fuse_reply_err(req, ENOENT);
        return;
    }
    ntfs_fuse_inode_t *target = resolve_inode(ctx, ino);
    if (target == NULL) {
        ntfs_inode_unpin(&ctx->inodes, dir);
        fuse_reply_err(req, ESTALE);
        return;
    }

    ntfs_stat_t st;
    memset(&st, 0, sizeof(st));

    /* Deadlock-free ordered locking (handles even invalid link(dir_a, dir_b)) */
    ntfs_inode_wrlock_pair(dir, target);
    bool dir_cs = ntfs_op_dir_is_case_sensitive(ctx->vol, dir->mft_no);
    ntfs_err_t err = ntfs_op_link(ctx->vol, target->mft_no, dir->mft_no,
                                  newname, &st);
    if (err == NTFS_OK) {
        ntfs_inode_invalidate_meta(&ctx->inodes, dir);
        /* If an open-unlinked inode was re-linked, cancel deferred reclaim */
        ntfs_inode_set_pending_reclaim(&ctx->inodes, target, false);
    }
    ntfs_inode_unlock_pair(dir, target);

    ntfs_inode_unpin(&ctx->inodes, target);
    ntfs_inode_unpin(&ctx->inodes, dir);

    if (err != NTFS_OK) {
        fuse_reply_err(req, ntfs_err_to_errno(err));
        return;
    }
    reply_new_child(req, ctx, st.mft_no, &st, dir_cs);
}

/* ==========================================================================
 * File Open, Create, Read, Write, Flush, Release, Fsync, Fallocate, Lseek
 * ========================================================================== */

static void ntfs_ll_open(fuse_req_t req, fuse_ino_t ino,
                         struct fuse_file_info *fi) {
    ntfs_fuse_ctx_t *ctx = req_ctx(req);
    int accmode = fi->flags & O_ACCMODE;
    bool wants_write = (accmode == O_WRONLY || accmode == O_RDWR ||
                        (fi->flags & (O_TRUNC | O_APPEND)) != 0);

    if (ctx->opts.ntfs.read_only && wants_write) {
        fuse_reply_err(req, EROFS);
        return;
    }

    ntfs_fuse_inode_t *inode = resolve_inode(ctx, ino);
    if (inode == NULL) {
        fuse_reply_err(req, ESTALE);
        return;
    }

    ntfs_stat_t ns;
    memset(&ns, 0, sizeof(ns));
    bool keep_cache = false;

    ntfs_inode_wrlock(inode);
    ntfs_err_t err = ntfs_op_getattr(ctx->vol, inode->mft_no, &ns);
    if (err == NTFS_OK && S_ISDIR(ns.mode)) {
        err = NTFS_ERR_ISDIR;
    }
    if (err == NTFS_OK && (fi->flags & O_TRUNC) != 0) {
        err = ntfs_op_truncate(ctx->vol, inode->mft_no, 0u);
        if (err == NTFS_OK) {
            err = ntfs_op_getattr(ctx->vol, inode->mft_no, &ns);
        }
        ntfs_inode_invalidate_meta(&ctx->inodes, inode);
    }
    ntfs_fh_t *fh = NULL;
    if (err == NTFS_OK) {
        bool allow_keep = ((fi->flags & (O_TRUNC | O_DIRECT)) == 0);
        keep_cache = ntfs_inode_check_and_update_meta(&ctx->inodes, inode,
                                                      ns.size, ns.mtime,
                                                      allow_keep);
        /* Increment open_count BEFORE releasing inode lock to close TOCTOU with unlink */
        err = ntfs_fh_open(&ctx->fhs, &ctx->inodes, inode, fi->flags, false, &fh);
    }
    ntfs_inode_unlock(inode);

    if (err != NTFS_OK) {
        ntfs_inode_unpin(&ctx->inodes, inode);
        fuse_reply_err(req, ntfs_err_to_errno(err));
        return;
    }

    fi->fh = fh->fh_id;
    fi->keep_cache = keep_cache ? 1u : 0u;
    if ((fi->flags & O_DIRECT) != 0 &&
        (ns.dos_attrs & NTFS_FA_COMPRESSED) == 0u &&
        ns.reparse_tag != NTFS_REPARSE_TAG_WOF) {
        fi->direct_io = 1u;
    }

    if (fuse_reply_open(req, fi) != 0) {
        close_fh_and_maybe_reclaim(ctx, inode, fh->fh_id);
    }
    ntfs_inode_unpin(&ctx->inodes, inode);
}

static void ntfs_ll_create(fuse_req_t req, fuse_ino_t parent, const char *name,
                           mode_t mode, struct fuse_file_info *fi) {
    ntfs_fuse_ctx_t *ctx = req_ctx(req);
    if (ctx->opts.ntfs.read_only) {
        fuse_reply_err(req, EROFS);
        return;
    }

    ntfs_fuse_inode_t *dir = resolve_inode(ctx, parent);
    if (dir == NULL) {
        fuse_reply_err(req, ENOENT);
        return;
    }

    ntfs_mft_no_t child_mft = 0;
    ntfs_stat_t st;
    memset(&st, 0, sizeof(st));

    ntfs_inode_wrlock(dir);
    bool dir_cs = ntfs_op_dir_is_case_sensitive(ctx->vol, dir->mft_no);
    ntfs_err_t err = ntfs_op_create(ctx->vol, dir->mft_no, name, mode,
                                    &child_mft, &st);
    if (err != NTFS_OK) {
        ntfs_inode_unlock(dir);
        ntfs_inode_unpin(&ctx->inodes, dir);
        fuse_reply_err(req, ntfs_err_to_errno(err));
        return;
    }
    ntfs_inode_invalidate_meta(&ctx->inodes, dir);

    /* Register inode and increment open_count while dir is still locked */
    ntfs_fuse_inode_t *child =
        ntfs_inode_lookup_or_create(&ctx->inodes, child_mft, st.seq_no, true);
    if (child == NULL) {
        ntfs_inode_unlock(dir);
        ntfs_inode_unpin(&ctx->inodes, dir);
        fuse_reply_err(req, ENOMEM);
        return;
    }
    ntfs_inode_update_meta(&ctx->inodes, child, st.size, st.mtime);

    ntfs_fh_t *fh = NULL;
    err = ntfs_fh_open(&ctx->fhs, &ctx->inodes, child, fi->flags, false, &fh);
    ntfs_inode_unlock(dir);
    ntfs_inode_unpin(&ctx->inodes, dir);

    if (err != NTFS_OK) {
        ntfs_inode_forget(&ctx->inodes, child->ino, 1u);
        ntfs_inode_unpin(&ctx->inodes, child);
        fuse_reply_err(req, ntfs_err_to_errno(err));
        return;
    }

    fi->fh = fh->fh_id;
    fi->keep_cache = 0u;

    struct fuse_entry_param e;
    fill_entry_param(ctx, &st, dir_cs, &e);
    if (fuse_reply_create(req, &e, fi) != 0) {
        close_fh_and_maybe_reclaim(ctx, child, fh->fh_id);
        ntfs_inode_forget(&ctx->inodes, e.ino, 1u);
    }
    ntfs_inode_unpin(&ctx->inodes, child);
}

static void ntfs_ll_read(fuse_req_t req, fuse_ino_t ino, size_t size,
                         off_t off, struct fuse_file_info *fi) {
    ntfs_fuse_ctx_t *ctx = req_ctx(req);
    if (off < 0) {
        fuse_reply_err(req, EINVAL);
        return;
    }
    if (size == 0) {
        fuse_reply_buf(req, NULL, 0u);
        return;
    }

    ntfs_fh_t *fh = (fi != NULL) ? ntfs_fh_get(&ctx->fhs, fi->fh) : NULL;
    ntfs_fuse_inode_t *inode = (fh != NULL) ? fh->inode : resolve_inode(ctx, ino);
    if (inode == NULL) {
        if (fh != NULL) {
            ntfs_fh_put(&ctx->fhs, &ctx->inodes, fh);
        }
        fuse_reply_err(req, ESTALE);
        return;
    }

    void *buf = malloc(size);
    if (buf == NULL) {
        if (fh != NULL) {
            ntfs_fh_put(&ctx->fhs, &ctx->inodes, fh);
        } else {
            ntfs_inode_unpin(&ctx->inodes, inode);
        }
        fuse_reply_err(req, ENOMEM);
        return;
    }

    /* ntfs_op_read may update atime in the MFT record when RW & !noatime */
    bool may_update_atime = (!ctx->opts.ntfs.read_only &&
                             ctx->opts.ntfs.lastaccess != NTFS_ATIME_NOATIME);
    size_t nread = 0;
    if (may_update_atime) {
        ntfs_inode_wrlock(inode);
    } else {
        ntfs_inode_rdlock(inode);
    }
    ntfs_err_t err = ntfs_op_read(ctx->vol, inode->mft_no, buf, size,
                                  (uint64_t)off, &nread);
    ntfs_inode_unlock(inode);
    if (fh != NULL) {
        ntfs_fh_put(&ctx->fhs, &ctx->inodes, fh);
    } else {
        ntfs_inode_unpin(&ctx->inodes, inode);
    }

    if (err != NTFS_OK) {
        free(buf);
        fuse_reply_err(req, ntfs_err_to_errno(err));
        return;
    }

    if (ctx->opts.splice && nread > 0) {
        struct fuse_bufvec bufv = FUSE_BUFVEC_INIT(nread);
        bufv.buf[0].mem = buf;
        (void)fuse_reply_data(req, &bufv, FUSE_BUF_SPLICE_MOVE);
    } else {
        (void)fuse_reply_buf(req, (const char *)buf, nread);
    }
    free(buf);
}

static void do_write_common(fuse_req_t req, fuse_ino_t ino,
                            const void *buf, size_t size, off_t off,
                            struct fuse_file_info *fi) {
    ntfs_fuse_ctx_t *ctx = req_ctx(req);
    if (ctx->opts.ntfs.read_only) {
        fuse_reply_err(req, EROFS);
        return;
    }
    if (off < 0) {
        fuse_reply_err(req, EINVAL);
        return;
    }
    if (size == 0) {
        fuse_reply_write(req, 0u);
        return;
    }

    ntfs_fh_t *fh = (fi != NULL) ? ntfs_fh_get(&ctx->fhs, fi->fh) : NULL;
    ntfs_fuse_inode_t *inode = (fh != NULL) ? fh->inode : resolve_inode(ctx, ino);
    if (inode == NULL) {
        if (fh != NULL) {
            ntfs_fh_put(&ctx->fhs, &ctx->inodes, fh);
        }
        fuse_reply_err(req, ESTALE);
        return;
    }

    size_t nwritten = 0;
    ntfs_inode_wrlock(inode);
    ntfs_err_t err = ntfs_op_write(ctx->vol, inode->mft_no, buf, size,
                                   (uint64_t)off, &nwritten);
    if (err == NTFS_OK) {
        ntfs_inode_invalidate_meta(&ctx->inodes, inode);
    }
    ntfs_inode_unlock(inode);

    if (err == NTFS_OK && fh != NULL) {
        pthread_mutex_lock(&fh->lock);
        fh->dirty = true;
        pthread_mutex_unlock(&fh->lock);
    }
    if (fh != NULL) {
        ntfs_fh_put(&ctx->fhs, &ctx->inodes, fh);
    } else {
        ntfs_inode_unpin(&ctx->inodes, inode);
    }

    if (err != NTFS_OK) {
        fuse_reply_err(req, ntfs_err_to_errno(err));
        return;
    }
    fuse_reply_write(req, nwritten);
}

static void ntfs_ll_write(fuse_req_t req, fuse_ino_t ino, const char *buf,
                          size_t size, off_t off, struct fuse_file_info *fi) {
    do_write_common(req, ino, buf, size, off, fi);
}

static void ntfs_ll_write_buf(fuse_req_t req, fuse_ino_t ino,
                              struct fuse_bufvec *bufv, off_t off,
                              struct fuse_file_info *fi) {
    size_t total = fuse_buf_size(bufv);
    if (total == 0) {
        fuse_reply_write(req, 0u);
        return;
    }

    /* Fast path: single contiguous memory buffer starting at idx=0, off=0 */
    if (bufv->count == 1u && bufv->idx == 0u && bufv->off == 0u &&
        (bufv->buf[0].flags & FUSE_BUF_IS_FD) == 0) {
        do_write_common(req, ino, bufv->buf[0].mem, bufv->buf[0].size, off, fi);
        return;
    }

    void *tmp = malloc(total);
    if (tmp == NULL) {
        fuse_reply_err(req, ENOMEM);
        return;
    }
    struct fuse_bufvec dst = FUSE_BUFVEC_INIT(total);
    dst.buf[0].mem = tmp;
    ssize_t copied = fuse_buf_copy(&dst, bufv, (enum fuse_buf_copy_flags)0);
    if (copied < 0) {
        free(tmp);
        fuse_reply_err(req, (int)(-copied));
        return;
    }

    do_write_common(req, ino, tmp, (size_t)copied, off, fi);
    free(tmp);
}

static void ntfs_ll_flush(fuse_req_t req, fuse_ino_t ino,
                          struct fuse_file_info *fi) {
    ntfs_fuse_ctx_t *ctx = req_ctx(req);
    if (ctx->opts.ntfs.read_only) {
        fuse_reply_err(req, 0);
        return;
    }

    ntfs_fh_t *fh = (fi != NULL) ? ntfs_fh_get(&ctx->fhs, fi->fh) : NULL;
    bool was_dirty = true;
    if (fh != NULL) {
        pthread_mutex_lock(&fh->lock);
        was_dirty = fh->dirty;
        pthread_mutex_unlock(&fh->lock);
    }
    if (!was_dirty) {
        if (fh != NULL) {
            ntfs_fh_put(&ctx->fhs, &ctx->inodes, fh);
        }
        fuse_reply_err(req, 0);
        return;
    }

    ntfs_fuse_inode_t *inode = (fh != NULL) ? fh->inode : resolve_inode(ctx, ino);
    if (inode == NULL) {
        if (fh != NULL) {
            ntfs_fh_put(&ctx->fhs, &ctx->inodes, fh);
        }
        fuse_reply_err(req, 0);
        return;
    }

    ntfs_inode_rdlock(inode);
    ntfs_err_t err = ntfs_op_fsync(ctx->vol, inode->mft_no, false);
    ntfs_inode_unlock(inode);
    if (err == NTFS_OK && fh != NULL) {
        pthread_mutex_lock(&fh->lock);
        fh->dirty = false;
        pthread_mutex_unlock(&fh->lock);
    }
    if (fh != NULL) {
        ntfs_fh_put(&ctx->fhs, &ctx->inodes, fh);
    } else {
        ntfs_inode_unpin(&ctx->inodes, inode);
    }

    fuse_reply_err(req, (err == NTFS_OK) ? 0 : ntfs_err_to_errno(err));
}

static void do_release_common(fuse_req_t req, fuse_ino_t ino,
                              struct fuse_file_info *fi) {
    ntfs_fuse_ctx_t *ctx = req_ctx(req);
    ntfs_fuse_inode_t *inode = ntfs_inode_get(&ctx->inodes, ino);
    close_fh_and_maybe_reclaim(ctx, inode, (fi != NULL) ? fi->fh : 0u);
    if (inode != NULL) {
        ntfs_inode_unpin(&ctx->inodes, inode);
    }
    fuse_reply_err(req, 0);
}

static void ntfs_ll_release(fuse_req_t req, fuse_ino_t ino,
                            struct fuse_file_info *fi) {
    do_release_common(req, ino, fi);
}

static void ntfs_ll_fsync(fuse_req_t req, fuse_ino_t ino, int datasync,
                          struct fuse_file_info *fi) {
    ntfs_fuse_ctx_t *ctx = req_ctx(req);
    if (ctx->opts.ntfs.read_only) {
        fuse_reply_err(req, 0);
        return;
    }

    ntfs_fh_t *fh = (fi != NULL) ? ntfs_fh_get(&ctx->fhs, fi->fh) : NULL;
    ntfs_fuse_inode_t *inode = (fh != NULL) ? fh->inode : resolve_inode(ctx, ino);
    if (inode == NULL) {
        if (fh != NULL) {
            ntfs_fh_put(&ctx->fhs, &ctx->inodes, fh);
        }
        fuse_reply_err(req, ESTALE);
        return;
    }

    ntfs_inode_rdlock(inode);
    ntfs_err_t err = ntfs_op_fsync(ctx->vol, inode->mft_no, datasync != 0);
    ntfs_inode_unlock(inode);

    if (err == NTFS_OK && fh != NULL) {
        pthread_mutex_lock(&fh->lock);
        fh->dirty = false;
        pthread_mutex_unlock(&fh->lock);
    }
    if (fh != NULL) {
        ntfs_fh_put(&ctx->fhs, &ctx->inodes, fh);
    } else {
        ntfs_inode_unpin(&ctx->inodes, inode);
    }

    fuse_reply_err(req, (err == NTFS_OK) ? 0 : ntfs_err_to_errno(err));
}

static void ntfs_ll_fallocate(fuse_req_t req, fuse_ino_t ino, int mode,
                              off_t offset, off_t length,
                              struct fuse_file_info *fi) {
    ntfs_fuse_ctx_t *ctx = req_ctx(req);
    if (ctx->opts.ntfs.read_only) {
        fuse_reply_err(req, EROFS);
        return;
    }
    if (offset < 0 || length <= 0) {
        fuse_reply_err(req, EINVAL);
        return;
    }

    ntfs_fh_t *fh = (fi != NULL) ? ntfs_fh_get(&ctx->fhs, fi->fh) : NULL;
    ntfs_fuse_inode_t *inode = (fh != NULL) ? fh->inode : resolve_inode(ctx, ino);
    if (inode == NULL) {
        if (fh != NULL) {
            ntfs_fh_put(&ctx->fhs, &ctx->inodes, fh);
        }
        fuse_reply_err(req, ESTALE);
        return;
    }

    ntfs_inode_wrlock(inode);
    ntfs_err_t err = ntfs_op_fallocate(ctx->vol, inode->mft_no, mode,
                                       (uint64_t)offset, (uint64_t)length);
    if (err == NTFS_OK) {
        ntfs_inode_invalidate_meta(&ctx->inodes, inode);
    }
    ntfs_inode_unlock(inode);

    if (err == NTFS_OK && fh != NULL) {
        pthread_mutex_lock(&fh->lock);
        fh->dirty = true;
        pthread_mutex_unlock(&fh->lock);
    }
    if (fh != NULL) {
        ntfs_fh_put(&ctx->fhs, &ctx->inodes, fh);
    } else {
        ntfs_inode_unpin(&ctx->inodes, inode);
    }

    fuse_reply_err(req, (err == NTFS_OK) ? 0 : ntfs_err_to_errno(err));
}

static void ntfs_ll_lseek(fuse_req_t req, fuse_ino_t ino, off_t off,
                          int whence, struct fuse_file_info *fi) {
    ntfs_fuse_ctx_t *ctx = req_ctx(req);
    if (off < 0) {
        fuse_reply_err(req, ENXIO);
        return;
    }
    if (whence != SEEK_DATA && whence != SEEK_HOLE) {
        fuse_reply_err(req, EINVAL);
        return;
    }

    ntfs_fh_t *fh = (fi != NULL) ? ntfs_fh_get(&ctx->fhs, fi->fh) : NULL;
    ntfs_fuse_inode_t *inode = (fh != NULL) ? fh->inode : resolve_inode(ctx, ino);
    if (inode == NULL) {
        if (fh != NULL) {
            ntfs_fh_put(&ctx->fhs, &ctx->inodes, fh);
        }
        fuse_reply_err(req, ESTALE);
        return;
    }

    ntfs_stat_t ns;
    memset(&ns, 0, sizeof(ns));
    ntfs_inode_rdlock(inode);
    ntfs_err_t err = ntfs_op_getattr(ctx->vol, inode->mft_no, &ns);
    ntfs_inode_unlock(inode);
    if (fh != NULL) {
        ntfs_fh_put(&ctx->fhs, &ctx->inodes, fh);
    } else {
        ntfs_inode_unpin(&ctx->inodes, inode);
    }

    if (err != NTFS_OK) {
        fuse_reply_err(req, ntfs_err_to_errno(err));
        return;
    }

    if ((uint64_t)off >= ns.size) {
        fuse_reply_err(req, ENXIO);
        return;
    }

    if (whence == SEEK_DATA) {
        fuse_reply_lseek(req, off);
    } else {
        /* POSIX permits reporting the implicit hole at EOF */
        fuse_reply_lseek(req, (off_t)ns.size);
    }
}

/* ==========================================================================
 * Directory Operations: opendir, readdir, readdirplus, releasedir, fsyncdir
 * ========================================================================== */

static void ntfs_ll_opendir(fuse_req_t req, fuse_ino_t ino,
                            struct fuse_file_info *fi) {
    ntfs_fuse_ctx_t *ctx = req_ctx(req);
    ntfs_fuse_inode_t *dir = resolve_inode(ctx, ino);
    if (dir == NULL) {
        fuse_reply_err(req, ESTALE);
        return;
    }

    ntfs_stat_t ns;
    memset(&ns, 0, sizeof(ns));
    ntfs_fh_t *fh = NULL;
    bool keep_cache = false;

    ntfs_inode_rdlock(dir);
    ntfs_err_t err = ntfs_op_getattr(ctx->vol, dir->mft_no, &ns);
    if (err == NTFS_OK && !S_ISDIR(ns.mode)) {
        err = NTFS_ERR_NOTDIR;
    }
    if (err == NTFS_OK) {
        keep_cache = ntfs_inode_check_and_update_meta(&ctx->inodes, dir,
                                                      ns.size, ns.mtime, true);
        /* Increment open_count BEFORE releasing dir lock to close TOCTOU with rmdir */
        err = ntfs_fh_open(&ctx->fhs, &ctx->inodes, dir, fi->flags, true, &fh);
    }
    ntfs_inode_unlock(dir);

    if (err != NTFS_OK) {
        ntfs_inode_unpin(&ctx->inodes, dir);
        fuse_reply_err(req, ntfs_err_to_errno(err));
        return;
    }

    fi->fh = fh->fh_id;
    fi->cache_readdir = keep_cache ? 1u : 0u;
    fi->keep_cache = keep_cache ? 1u : 0u;
    if (fuse_reply_open(req, fi) != 0) {
        close_fh_and_maybe_reclaim(ctx, dir, fh->fh_id);
    }
    ntfs_inode_unpin(&ctx->inodes, dir);
}

#define NTFS_READDIR_INLINE_INOS 64u

typedef struct readdir_buf_ctx {
    fuse_req_t       req;
    ntfs_fuse_ctx_t *fctx;
    char            *buf;
    size_t           cap;
    size_t           used;
    bool             plus;
    bool             dir_cs;
    fuse_ino_t       inline_inos[NTFS_READDIR_INLINE_INOS];
    fuse_ino_t      *extra_inos;
    size_t           extra_cap;
    size_t           emitted_count;
} readdir_buf_ctx_t;

static bool readdir_record_emitted(readdir_buf_ctx_t *r, fuse_ino_t ino) {
    if (r->emitted_count < NTFS_READDIR_INLINE_INOS) {
        r->inline_inos[r->emitted_count++] = ino;
        return true;
    }
    size_t extra_idx = r->emitted_count - NTFS_READDIR_INLINE_INOS;
    if (extra_idx >= r->extra_cap) {
        size_t new_cap = (r->extra_cap == 0u) ? 64u : (r->extra_cap * 2u);
        fuse_ino_t *grown = realloc(r->extra_inos, new_cap * sizeof(fuse_ino_t));
        if (grown == NULL) {
            return false;
        }
        r->extra_inos = grown;
        r->extra_cap  = new_cap;
    }
    r->extra_inos[extra_idx] = ino;
    r->emitted_count++;
    return true;
}

static void readdir_rollback_emitted(readdir_buf_ctx_t *r) {
    size_t inline_n = (r->emitted_count < NTFS_READDIR_INLINE_INOS)
                          ? r->emitted_count
                          : NTFS_READDIR_INLINE_INOS;
    for (size_t i = 0; i < inline_n; i++) {
        ntfs_inode_forget(&r->fctx->inodes, r->inline_inos[i], 1u);
    }
    for (size_t i = NTFS_READDIR_INLINE_INOS; i < r->emitted_count; i++) {
        ntfs_inode_forget(&r->fctx->inodes,
                          r->extra_inos[i - NTFS_READDIR_INLINE_INOS], 1u);
    }
}

static bool readdir_emit_cb(const char *name_utf8, ntfs_mft_no_t mft_no,
                            const ntfs_stat_t *st, uint64_t next_cookie,
                            void *user) {
    readdir_buf_ctx_t *r = (readdir_buf_ctx_t *)user;
    size_t rem = r->cap - r->used;

    if (!r->plus) {
        struct stat pst;
        memset(&pst, 0, sizeof(pst));
        if (st != NULL) {
            ntfs_stat_to_posix(r->fctx->vol, st, &pst);
        } else {
            pst.st_ino = ntfs_mft_to_ino(mft_no);
        }
        size_t need = fuse_add_direntry(r->req, r->buf + r->used, rem,
                                        name_utf8, &pst, (off_t)next_cookie);
        if (need > rem) {
            return false;
        }
        r->used += need;
        return true;
    }

    /* readdirplus: populate full fuse_entry_param and manage lookup_refcount */
    struct fuse_entry_param e;
    memset(&e, 0, sizeof(e));

    bool is_dot = (strcmp(name_utf8, ".") == 0 || strcmp(name_utf8, "..") == 0);
    if (is_dot) {
        /* Per libfuse3 rules: . and .. must have e.ino == 0 (no lookup ref) */
        e.ino = 0;
        if (st != NULL) {
            ntfs_stat_to_posix(r->fctx->vol, st, &e.attr);
        } else {
            e.attr.st_ino  = ntfs_mft_to_ino(mft_no);
            e.attr.st_mode = S_IFDIR | 0755u;
        }
        size_t need = fuse_add_direntry_plus(r->req, r->buf + r->used, rem,
                                             name_utf8, &e, (off_t)next_cookie);
        if (need > rem) {
            return false;
        }
        r->used += need;
        return true;
    }

    /* If libntfs did not supply stat (e.g. getattr failed inside readdir while
     * vol_rwlock is already held), emit e.ino=0 directly without re-entering
     * ntfs_op_getattr (avoids recursive rdlock deadlock on vol_rwlock). */
    if (st == NULL) {
        e.ino = 0;
        e.attr.st_ino = ntfs_mft_to_ino(mft_no);
        size_t need = fuse_add_direntry_plus(r->req, r->buf + r->used, rem,
                                             name_utf8, &e, (off_t)next_cookie);
        if (need > rem) {
            return false;
        }
        r->used += need;
        return true;
    }

    fill_entry_param(r->fctx, st, r->dir_cs, &e);
    ntfs_fuse_inode_t *child =
        ntfs_inode_lookup_or_create(&r->fctx->inodes, mft_no, st->seq_no, true);
    if (child == NULL) {
        return false;
    }

    size_t need = fuse_add_direntry_plus(r->req, r->buf + r->used, rem,
                                         name_utf8, &e, (off_t)next_cookie);
    if (need > rem || !readdir_record_emitted(r, e.ino)) {
        /* Buffer full or OOM tracking rollback: drop lookup refcount */
        ntfs_inode_forget(&r->fctx->inodes, e.ino, 1u);
        ntfs_inode_unpin(&r->fctx->inodes, child);
        return false;
    }

    ntfs_inode_unpin(&r->fctx->inodes, child);
    r->used += need;
    return true;
}

static void do_readdir_common(fuse_req_t req, fuse_ino_t ino, size_t size,
                              off_t off, struct fuse_file_info *fi, bool plus) {
    ntfs_fuse_ctx_t *ctx = req_ctx(req);
    if (off < 0) {
        fuse_reply_err(req, EINVAL);
        return;
    }
    if (size == 0) {
        fuse_reply_buf(req, NULL, 0u);
        return;
    }

    ntfs_fh_t *fh = (fi != NULL) ? ntfs_fh_get(&ctx->fhs, fi->fh) : NULL;
    ntfs_fuse_inode_t *dir = (fh != NULL) ? fh->inode : resolve_inode(ctx, ino);
    if (dir == NULL) {
        if (fh != NULL) {
            ntfs_fh_put(&ctx->fhs, &ctx->inodes, fh);
        }
        fuse_reply_err(req, ESTALE);
        return;
    }

    char *buf = malloc(size);
    if (buf == NULL) {
        if (fh != NULL) {
            ntfs_fh_put(&ctx->fhs, &ctx->inodes, fh);
        } else {
            ntfs_inode_unpin(&ctx->inodes, dir);
        }
        fuse_reply_err(req, ENOMEM);
        return;
    }

    readdir_buf_ctx_t rctx;
    memset(&rctx, 0, sizeof(rctx));
    rctx.req  = req;
    rctx.fctx = ctx;
    rctx.buf  = buf;
    rctx.cap  = size;
    rctx.plus = plus;

    ntfs_inode_rdlock(dir);
    rctx.dir_cs = ntfs_op_dir_is_case_sensitive(ctx->vol, dir->mft_no);
    ntfs_err_t err = ntfs_op_readdir(ctx->vol, dir->mft_no, (uint64_t)off,
                                     plus, readdir_emit_cb, &rctx);
    ntfs_inode_unlock(dir);
    if (fh != NULL) {
        ntfs_fh_put(&ctx->fhs, &ctx->inodes, fh);
    } else {
        ntfs_inode_unpin(&ctx->inodes, dir);
    }

    if (err != NTFS_OK && rctx.used == 0u) {
        if (plus) {
            readdir_rollback_emitted(&rctx);
        }
        free(rctx.extra_inos);
        free(buf);
        fuse_reply_err(req, ntfs_err_to_errno(err));
        return;
    }

    if (fuse_reply_buf(req, buf, rctx.used) != 0 && plus) {
        readdir_rollback_emitted(&rctx);
    }
    free(rctx.extra_inos);
    free(buf);
}

static void ntfs_ll_readdir(fuse_req_t req, fuse_ino_t ino, size_t size,
                            off_t off, struct fuse_file_info *fi) {
    do_readdir_common(req, ino, size, off, fi, false);
}

static void ntfs_ll_readdirplus(fuse_req_t req, fuse_ino_t ino, size_t size,
                                off_t off, struct fuse_file_info *fi) {
    do_readdir_common(req, ino, size, off, fi, true);
}

static void ntfs_ll_releasedir(fuse_req_t req, fuse_ino_t ino,
                               struct fuse_file_info *fi) {
    do_release_common(req, ino, fi);
}

static void ntfs_ll_fsyncdir(fuse_req_t req, fuse_ino_t ino, int datasync,
                             struct fuse_file_info *fi) {
    ntfs_ll_fsync(req, ino, datasync, fi);
}

/* ==========================================================================
 * statfs, access, POSIX locks
 * ========================================================================== */

static void ntfs_ll_statfs(fuse_req_t req, fuse_ino_t ino) {
    NTFS_UNUSED(ino);
    ntfs_fuse_ctx_t *ctx = req_ctx(req);

    ntfs_statfs_t ns;
    memset(&ns, 0, sizeof(ns));
    ntfs_err_t err = ntfs_volume_statfs(ctx->vol, &ns);
    if (err != NTFS_OK) {
        fuse_reply_err(req, ntfs_err_to_errno(err));
        return;
    }

    struct statvfs stv;
    memset(&stv, 0, sizeof(stv));
    stv.f_bsize   = (unsigned long)(ns.bytes_per_cluster ? ns.bytes_per_cluster : 4096u);
    stv.f_frsize  = stv.f_bsize;
    stv.f_blocks  = (fsblkcnt_t)ns.total_clusters;
    stv.f_bfree   = (fsblkcnt_t)ns.free_clusters;
    stv.f_bavail  = (fsblkcnt_t)ns.free_clusters;
    stv.f_files   = (fsfilcnt_t)ns.total_mft_records;
    stv.f_ffree   = (fsfilcnt_t)ns.free_mft_records;
    stv.f_favail  = (fsfilcnt_t)ns.free_mft_records;
    stv.f_namemax = (unsigned long)(ns.max_name_len ? ns.max_name_len : 255u);
    stv.f_flag    = ctx->opts.ntfs.read_only ? ST_RDONLY : 0UL;

    fuse_reply_statfs(req, &stv);
}

static void ntfs_ll_access(fuse_req_t req, fuse_ino_t ino, int mask) {
    ntfs_fuse_ctx_t *ctx = req_ctx(req);
    ntfs_fuse_inode_t *inode = resolve_inode(ctx, ino);
    if (inode == NULL) {
        fuse_reply_err(req, ESTALE);
        return;
    }

    ntfs_stat_t ns;
    memset(&ns, 0, sizeof(ns));
    ntfs_inode_rdlock(inode);
    ntfs_err_t err = ntfs_op_getattr(ctx->vol, inode->mft_no, &ns);
    ntfs_inode_unlock(inode);
    ntfs_inode_unpin(&ctx->inodes, inode);

    if (err != NTFS_OK) {
        fuse_reply_err(req, ntfs_err_to_errno(err));
        return;
    }

    if (mask == F_OK) {
        fuse_reply_err(req, 0);
        return;
    }
    if ((mask & W_OK) != 0 && ctx->opts.ntfs.read_only) {
        fuse_reply_err(req, EROFS);
        return;
    }

    const struct fuse_ctx *fctx = fuse_req_ctx(req);
    if (fctx->uid == 0) {
        /* Root bypasses R/W; X_OK requires at least one exec bit on regular files */
        if ((mask & X_OK) != 0 && !S_ISDIR(ns.mode) &&
            (ns.mode & (S_IXUSR | S_IXGRP | S_IXOTH)) == 0u) {
            fuse_reply_err(req, EACCES);
            return;
        }
        fuse_reply_err(req, 0);
        return;
    }

    unsigned int shift = 0u;
    if (fctx->uid == ns.uid) {
        shift = 6u;
    } else if (fctx->gid == ns.gid) {
        shift = 3u;
    } else {
        shift = 0u;
    }
    unsigned int granted = (unsigned int)((ns.mode >> shift) & 7u);

    if (((mask & R_OK) != 0 && (granted & 4u) == 0u) ||
        ((mask & W_OK) != 0 && (granted & 2u) == 0u) ||
        ((mask & X_OK) != 0 && (granted & 1u) == 0u)) {
        fuse_reply_err(req, EACCES);
        return;
    }

    fuse_reply_err(req, 0);
}

/* ==========================================================================
 * Extended Attributes (ADS user.ntfs.stream.*, system.ntfs_attrib, WSL, $EA)
 * ========================================================================== */

static void ntfs_ll_setxattr(fuse_req_t req, fuse_ino_t ino, const char *name,
                             const char *value, size_t size, int flags) {
    ntfs_fuse_ctx_t *ctx = req_ctx(req);
    if (ctx->opts.ntfs.read_only) {
        fuse_reply_err(req, EROFS);
        return;
    }

    ntfs_fuse_inode_t *inode = resolve_inode(ctx, ino);
    if (inode == NULL) {
        fuse_reply_err(req, ESTALE);
        return;
    }

    ntfs_inode_wrlock(inode);
    ntfs_err_t err = ntfs_op_setxattr(ctx->vol, inode->mft_no, name,
                                      value, size, flags);
    if (err == NTFS_OK) {
        ntfs_inode_invalidate_meta(&ctx->inodes, inode);
    }
    ntfs_inode_unlock(inode);
    ntfs_inode_unpin(&ctx->inodes, inode);

    fuse_reply_err(req, (err == NTFS_OK) ? 0 : ntfs_err_to_errno(err));
}

static void ntfs_ll_getxattr(fuse_req_t req, fuse_ino_t ino, const char *name,
                             size_t size) {
    ntfs_fuse_ctx_t *ctx = req_ctx(req);
    ntfs_fuse_inode_t *inode = resolve_inode(ctx, ino);
    if (inode == NULL) {
        fuse_reply_err(req, ESTALE);
        return;
    }

    if (size == 0u) {
        size_t out_len = 0u;
        ntfs_inode_rdlock(inode);
        ntfs_err_t err = ntfs_op_getxattr(ctx->vol, inode->mft_no, name,
                                          NULL, 0u, &out_len);
        ntfs_inode_unlock(inode);
        ntfs_inode_unpin(&ctx->inodes, inode);

        if (err != NTFS_OK) {
            fuse_reply_err(req, ntfs_err_to_errno(err));
            return;
        }
        fuse_reply_xattr(req, out_len);
        return;
    }

    void *buf = malloc(size);
    if (buf == NULL) {
        ntfs_inode_unpin(&ctx->inodes, inode);
        fuse_reply_err(req, ENOMEM);
        return;
    }

    size_t out_len = 0u;
    ntfs_inode_rdlock(inode);
    ntfs_err_t err = ntfs_op_getxattr(ctx->vol, inode->mft_no, name,
                                      buf, size, &out_len);
    ntfs_inode_unlock(inode);
    ntfs_inode_unpin(&ctx->inodes, inode);

    if (err != NTFS_OK) {
        free(buf);
        fuse_reply_err(req, ntfs_err_to_errno(err));
        return;
    }

    (void)fuse_reply_buf(req, (const char *)buf, out_len);
    free(buf);
}

static void ntfs_ll_listxattr(fuse_req_t req, fuse_ino_t ino, size_t size) {
    ntfs_fuse_ctx_t *ctx = req_ctx(req);
    ntfs_fuse_inode_t *inode = resolve_inode(ctx, ino);
    if (inode == NULL) {
        fuse_reply_err(req, ESTALE);
        return;
    }

    if (size == 0u) {
        size_t out_len = 0u;
        ntfs_inode_rdlock(inode);
        ntfs_err_t err = ntfs_op_listxattr(ctx->vol, inode->mft_no,
                                           NULL, 0u, &out_len);
        ntfs_inode_unlock(inode);
        ntfs_inode_unpin(&ctx->inodes, inode);

        if (err != NTFS_OK) {
            fuse_reply_err(req, ntfs_err_to_errno(err));
            return;
        }
        fuse_reply_xattr(req, out_len);
        return;
    }

    char *buf = malloc(size);
    if (buf == NULL) {
        ntfs_inode_unpin(&ctx->inodes, inode);
        fuse_reply_err(req, ENOMEM);
        return;
    }

    size_t out_len = 0u;
    ntfs_inode_rdlock(inode);
    ntfs_err_t err = ntfs_op_listxattr(ctx->vol, inode->mft_no,
                                       buf, size, &out_len);
    ntfs_inode_unlock(inode);
    ntfs_inode_unpin(&ctx->inodes, inode);

    if (err != NTFS_OK) {
        free(buf);
        fuse_reply_err(req, ntfs_err_to_errno(err));
        return;
    }

    (void)fuse_reply_buf(req, buf, out_len);
    free(buf);
}

static void ntfs_ll_removexattr(fuse_req_t req, fuse_ino_t ino,
                                const char *name) {
    ntfs_fuse_ctx_t *ctx = req_ctx(req);
    if (ctx->opts.ntfs.read_only) {
        fuse_reply_err(req, EROFS);
        return;
    }

    ntfs_fuse_inode_t *inode = resolve_inode(ctx, ino);
    if (inode == NULL) {
        fuse_reply_err(req, ESTALE);
        return;
    }

    ntfs_inode_wrlock(inode);
    ntfs_err_t err = ntfs_op_removexattr(ctx->vol, inode->mft_no, name);
    if (err == NTFS_OK) {
        ntfs_inode_invalidate_meta(&ctx->inodes, inode);
    }
    ntfs_inode_unlock(inode);
    ntfs_inode_unpin(&ctx->inodes, inode);

    fuse_reply_err(req, (err == NTFS_OK) ? 0 : ntfs_err_to_errno(err));
}

/* ==========================================================================
 * Low-Level Operations Table
 * ========================================================================== */

static const struct fuse_lowlevel_ops g_ntfs_ll_ops = {
    .init         = ntfs_ll_init,
    .destroy      = ntfs_ll_destroy,
    .lookup       = ntfs_ll_lookup,
    .forget       = ntfs_ll_forget,
    .forget_multi = ntfs_ll_forget_multi,
    .getattr      = ntfs_ll_getattr,
    .setattr      = ntfs_ll_setattr,
    .readlink     = ntfs_ll_readlink,
    .mknod        = ntfs_ll_mknod,
    .mkdir        = ntfs_ll_mkdir,
    .unlink       = ntfs_ll_unlink,
    .rmdir        = ntfs_ll_rmdir,
    .symlink      = ntfs_ll_symlink,
    .rename       = ntfs_ll_rename,
    .link         = ntfs_ll_link,
    .open         = ntfs_ll_open,
    .read         = ntfs_ll_read,
    .write        = ntfs_ll_write,
    .write_buf    = ntfs_ll_write_buf,
    .flush        = ntfs_ll_flush,
    .release      = ntfs_ll_release,
    .fsync        = ntfs_ll_fsync,
    .opendir      = ntfs_ll_opendir,
    .readdir      = ntfs_ll_readdir,
    .readdirplus  = ntfs_ll_readdirplus,
    .releasedir   = ntfs_ll_releasedir,
    .fsyncdir     = ntfs_ll_fsyncdir,
    .statfs       = ntfs_ll_statfs,
    .setxattr     = ntfs_ll_setxattr,
    .getxattr     = ntfs_ll_getxattr,
    .listxattr    = ntfs_ll_listxattr,
    .removexattr  = ntfs_ll_removexattr,
    .access       = ntfs_ll_access,
    .create       = ntfs_ll_create,
    .fallocate    = ntfs_ll_fallocate,
    .lseek        = ntfs_ll_lseek,
};

const struct fuse_lowlevel_ops *ntfs_fuse_get_ops(void) {
    return &g_ntfs_ll_ops;
}
