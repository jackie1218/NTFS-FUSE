#ifndef NTFS_OPS_H
#define NTFS_OPS_H

#include "ntfs/types.h"
#include "ntfs/volume.h"

#include <sys/stat.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ==========================================================================
 * High-Level VFS-Ready File & Directory Operations (consumed by ntfs-fuse)
 * ========================================================================== */

/* Attribute masks for ntfs_setattr */
enum {
    NTFS_SETATTR_MODE       = 0x0001u,
    NTFS_SETATTR_UID        = 0x0002u,
    NTFS_SETATTR_GID        = 0x0004u,
    NTFS_SETATTR_SIZE       = 0x0008u,
    NTFS_SETATTR_ATIME      = 0x0010u,
    NTFS_SETATTR_MTIME      = 0x0020u,
    NTFS_SETATTR_CTIME      = 0x0040u,
    NTFS_SETATTR_DOS_ATTRS  = 0x0080u
};

/* POSIX-friendly stat metadata returned by ntfs_getattr */
typedef struct ntfs_stat {
    ntfs_mft_no_t   mft_no;
    uint16_t        seq_no;
    mode_t          mode;
    nlink_t         nlink;
    uid_t           uid;
    gid_t           gid;
    dev_t           rdev;
    uint64_t        size;
    uint64_t        allocated_bytes;
    uint32_t        dos_attrs;
    uint32_t        reparse_tag;
    struct timespec atime;
    struct timespec mtime;
    struct timespec ctime;
    struct timespec btime;
} ntfs_stat_t;

typedef struct ntfs_setattr_req {
    uint32_t        mask;
    mode_t          mode;
    uid_t           uid;
    gid_t           gid;
    uint64_t        size;
    struct timespec atime;
    struct timespec mtime;
    struct timespec ctime;
    uint32_t        dos_attrs;
} ntfs_setattr_req_t;

/* Callback for VFS readdir / readdirplus */
typedef bool (*ntfs_readdir_cb)(const char *name_utf8, ntfs_mft_no_t mft_no,
                                const ntfs_stat_t *st, uint64_t next_cookie,
                                void *ctx);

/* Lookup child UTF-8 name inside parent directory dir_mft_no. */
ntfs_err_t ntfs_op_lookup(ntfs_volume_t *vol, ntfs_mft_no_t dir_mft_no,
                          const char *name_utf8, ntfs_mft_no_t *out_mft_no,
                          ntfs_stat_t *out_st);

ntfs_err_t ntfs_op_getattr(ntfs_volume_t *vol, ntfs_mft_no_t mft_no,
                           ntfs_stat_t *out_st);

ntfs_err_t ntfs_op_setattr(ntfs_volume_t *vol, ntfs_mft_no_t mft_no,
                           const ntfs_setattr_req_t *req, ntfs_stat_t *out_st);

ntfs_err_t ntfs_op_readdir(ntfs_volume_t *vol, ntfs_mft_no_t dir_mft_no,
                           uint64_t start_cookie, bool include_stat,
                           ntfs_readdir_cb cb, void *ctx);

ntfs_err_t ntfs_op_create(ntfs_volume_t *vol, ntfs_mft_no_t dir_mft_no,
                          const char *name_utf8, mode_t mode,
                          ntfs_mft_no_t *out_mft_no, ntfs_stat_t *out_st);

ntfs_err_t ntfs_op_mkdir(ntfs_volume_t *vol, ntfs_mft_no_t dir_mft_no,
                         const char *name_utf8, mode_t mode,
                         ntfs_mft_no_t *out_mft_no, ntfs_stat_t *out_st);

ntfs_err_t ntfs_op_mknod(ntfs_volume_t *vol, ntfs_mft_no_t dir_mft_no,
                         const char *name_utf8, mode_t mode, dev_t rdev,
                         ntfs_mft_no_t *out_mft_no, ntfs_stat_t *out_st);

ntfs_err_t ntfs_op_unlink(ntfs_volume_t *vol, ntfs_mft_no_t dir_mft_no,
                          const char *name_utf8);

/*
 * Deferred-reclaim unlink/rmdir/rename for open-unlinked POSIX semantics:
 * When defer_reclaim is true and link_count drops to 0, the directory entry
 * and $FILE_NAME are removed and *out_deferred_mft receives the MFT number,
 * but the MFT record & clusters stay alive until ntfs_op_reclaim_inode().
 */
ntfs_err_t ntfs_op_unlink_ex(ntfs_volume_t *vol, ntfs_mft_no_t dir_mft_no,
                             const char *name_utf8, bool defer_reclaim,
                             ntfs_mft_no_t *out_deferred_mft);

ntfs_err_t ntfs_op_rmdir(ntfs_volume_t *vol, ntfs_mft_no_t dir_mft_no,
                         const char *name_utf8);

ntfs_err_t ntfs_op_rmdir_ex(ntfs_volume_t *vol, ntfs_mft_no_t dir_mft_no,
                            const char *name_utf8, bool defer_reclaim,
                            ntfs_mft_no_t *out_deferred_mft);

ntfs_err_t ntfs_op_rename(ntfs_volume_t *vol,
                          ntfs_mft_no_t old_dir, const char *old_name,
                          ntfs_mft_no_t new_dir, const char *new_name,
                          uint32_t flags);

ntfs_err_t ntfs_op_rename_ex(ntfs_volume_t *vol,
                             ntfs_mft_no_t old_dir, const char *old_name,
                             ntfs_mft_no_t new_dir, const char *new_name,
                             uint32_t flags, bool defer_reclaim_dst,
                             ntfs_mft_no_t *out_deferred_mft);

/* Reclaim clusters, extension FRSs, reparse/objid entries, and base FRS of a deferred unlinked inode. */
ntfs_err_t ntfs_op_reclaim_inode(ntfs_volume_t *vol, ntfs_mft_no_t mft_no);

/* Returns true iff lookups in dir_mft_no are case-sensitive under current mount opts & dir flags. */
bool       ntfs_op_dir_is_case_sensitive(ntfs_volume_t *vol, ntfs_mft_no_t dir_mft_no);

ntfs_err_t ntfs_op_link(ntfs_volume_t *vol, ntfs_mft_no_t target_mft_no,
                        ntfs_mft_no_t new_dir, const char *new_name,
                        ntfs_stat_t *out_st);

ntfs_err_t ntfs_op_symlink(ntfs_volume_t *vol, ntfs_mft_no_t dir_mft_no,
                           const char *name_utf8, const char *target_utf8,
                           ntfs_mft_no_t *out_mft_no, ntfs_stat_t *out_st);

ntfs_err_t ntfs_op_readlink(ntfs_volume_t *vol, ntfs_mft_no_t mft_no,
                            char *out_buf, size_t cap, size_t *out_len);

/* File data I/O (transparently handles resident, non-resident, sparse, LZNT1, and WOF) */
ntfs_err_t ntfs_op_read(ntfs_volume_t *vol, ntfs_mft_no_t mft_no,
                        void *buf, size_t len, uint64_t offset,
                        size_t *out_read);

ntfs_err_t ntfs_op_write(ntfs_volume_t *vol, ntfs_mft_no_t mft_no,
                         const void *buf, size_t len, uint64_t offset,
                         size_t *out_written);

ntfs_err_t ntfs_op_truncate(ntfs_volume_t *vol, ntfs_mft_no_t mft_no,
                            uint64_t new_size);

ntfs_err_t ntfs_op_fallocate(ntfs_volume_t *vol, ntfs_mft_no_t mft_no,
                             int mode, uint64_t offset, uint64_t len);

ntfs_err_t ntfs_op_fsync(ntfs_volume_t *vol, ntfs_mft_no_t mft_no, bool datasync);

/* Extended attributes (ADS user.ntfs.stream.*, system.ntfs_attrib, system.wsl_case_sensitive, $EA) */
ntfs_err_t ntfs_op_getxattr(ntfs_volume_t *vol, ntfs_mft_no_t mft_no,
                            const char *name, void *buf, size_t cap,
                            size_t *out_len);

ntfs_err_t ntfs_op_setxattr(ntfs_volume_t *vol, ntfs_mft_no_t mft_no,
                            const char *name, const void *val, size_t len,
                            int flags);

ntfs_err_t ntfs_op_listxattr(ntfs_volume_t *vol, ntfs_mft_no_t mft_no,
                             char *buf, size_t cap, size_t *out_len);

ntfs_err_t ntfs_op_removexattr(ntfs_volume_t *vol, ntfs_mft_no_t mft_no,
                               const char *name);

#ifdef __cplusplus
}
#endif

#endif /* NTFS_OPS_H */
