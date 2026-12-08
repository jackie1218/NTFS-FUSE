#ifndef NTFS_FUSE_OPS_H
#define NTFS_FUSE_OPS_H

#ifndef FUSE_USE_VERSION
#define FUSE_USE_VERSION 312
#endif

#include "fuse_inode.h"
#include "fuse_opts.h"
#include "ntfs/volume.h"

#include <fuse3/fuse_lowlevel.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Central FUSE filesystem context passed as userdata to fuse_session_new(). */
typedef struct ntfs_fuse_ctx {
    ntfs_volume_t        *vol;
    ntfs_fuse_opts_t      opts;
    ntfs_inode_table_t    inodes;
    ntfs_fh_table_t       fhs;
    bool                  inodes_ready;
    bool                  fhs_ready;
} ntfs_fuse_ctx_t;

/* Returns the complete struct fuse_lowlevel_ops vtable for ntfs-fuse. */
const struct fuse_lowlevel_ops *ntfs_fuse_get_ops(void);

#ifdef __cplusplus
}
#endif

#endif /* NTFS_FUSE_OPS_H */
