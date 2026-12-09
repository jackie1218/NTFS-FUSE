#ifndef NTFS_VOLUME_H
#define NTFS_VOLUME_H

#include "ntfs/alloc.h"
#include "ntfs/attr.h"
#include "ntfs/boot.h"
#include "ntfs/cache.h"
#include "ntfs/io.h"
#include "ntfs/journal.h"
#include "ntfs/name.h"
#include "ntfs/runlist.h"
#include "ntfs/types.h"

#include <pthread.h>
#include <sys/types.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ==========================================================================
 * Mount Options (Windows 11 24H2 Defaults + Linux Overrides)
 * Aligned with docs/spec/ntfs-core.md §6.2 & ARCHITECTURE.md §4.2
 * ========================================================================== */

typedef enum ntfs_lastaccess_mode {
    NTFS_ATIME_WIN         = 0, /* Default: Windows 1-hour lazy update */
    NTFS_ATIME_NOATIME     = 1,
    NTFS_ATIME_RELATIME    = 2,
    NTFS_ATIME_STRICTATIME = 3
} ntfs_lastaccess_mode_t;

typedef enum ntfs_8dot3_mode {
    NTFS_8DOT3_OFF         = 0, /* Default on modern non-system volumes */
    NTFS_8DOT3_ON          = 1,
    NTFS_8DOT3_VOLUME      = 2
} ntfs_8dot3_mode_t;

typedef enum ntfs_case_mode {
    NTFS_CASE_WINDOWS      = 0, /* Default: case-insensitive except FILE_CS_FLAG_CASE_SENSITIVE_DIR */
    NTFS_CASE_ALWAYS       = 1, /* POSIX case-sensitive everywhere */
    NTFS_CASE_NEVER        = 2  /* Force case-insensitive everywhere */
} ntfs_case_mode_t;

typedef enum ntfs_streams_mode {
    NTFS_STREAMS_XATTR     = 0, /* Default: expose ADS via xattr */
    NTFS_STREAMS_WINDOWS   = 1, /* Expose file:stream syntax */
    NTFS_STREAMS_NONE      = 2
} ntfs_streams_mode_t;

typedef enum ntfs_perm_mode {
    NTFS_PERM_DEFAULT      = 0, /* uid/gid/fmask/dmask */
    NTFS_PERM_WSL          = 1, /* Honor $LXUID/$LXGID/$LXMOD/$LXDEV EAs */
    NTFS_PERM_ACL          = 2  /* Map $Secure DACL */
} ntfs_perm_mode_t;

typedef struct ntfs_mount_opts {
    bool                   read_only;        /* Default: false */
    bool                   recover;          /* Default: true ($LogFile replay on dirty) */
    bool                   windows_names;    /* Default: true (false = posix_names) */
    bool                   compression;      /* Default: true (LZNT1 + WOF) */
    bool                   sparse;           /* Default: true */
    bool                   force_exec;       /* Default: true (always enforce +x / 0111 on regular files & dirs) */
    bool                   allow_dirty_ro;   /* Allow RO mount even if dirty */
    bool                   skip_journal;     /* For chkdsk low-level open */
    bool                   skip_alloc;       /* For chkdsk pre-flight open */
    ntfs_lastaccess_mode_t lastaccess;
    ntfs_8dot3_mode_t      short_names;
    ntfs_case_mode_t       case_mode;
    ntfs_streams_mode_t    streams;
    ntfs_perm_mode_t       permissions;
    uint32_t               mft_zone_tier;    /* 0 or 1 = 12.5% (default), 2=25%, 3=37.5%, 4=50% */
    uid_t                  uid;
    gid_t                  gid;
    mode_t                 fmask;
    mode_t                 dmask;
    size_t                 mft_cache_entries;/* Default: 16384 */
    size_t                 indx_cache_entries;/* Default: 4096 */
} ntfs_mount_opts_t;

/* Populate Windows-compatible defaults. */
void ntfs_mount_opts_default(ntfs_mount_opts_t *opts);

/* ==========================================================================
 * Central Volume Handle (ntfs_volume_t)
 * Lock hierarchy (ntfs-runtime.md §4.2):
 *   1. vol_rwlock -> 2. dir/inode locks -> 3. mft_lock -> 4. alloc/bitmap -> 5. journal
 * ========================================================================== */
struct ntfs_volume {
    ntfs_io_t         *io;
    bool               owns_io;
    ntfs_mount_opts_t  opts;
    ntfs_boot_t        boot;
    ntfs_vol_info_t    vol_info;
    char               volume_label[256];

    /* Core metadata runlists & counts */
    ntfs_runlist_t     mft_runlist;
    uint64_t           mft_data_size;
    uint64_t           mft_record_count;
    ntfs_runlist_t     mftmirr_runlist;

    /* $UpCase table */
    ntfs_upcase_t      upcase;

    /* $Extend well-known child MFT numbers (0 if absent) */
    ntfs_mft_no_t      extend_objid_mft;
    ntfs_mft_no_t      extend_quota_mft;
    ntfs_mft_no_t      extend_reparse_mft;
    ntfs_mft_no_t      extend_usnjrnl_mft;

    /* Subsystems */
    ntfs_alloc_t      *alloc;
    ntfs_journal_t    *journal;
    ntfs_mft_cache_t  *mft_cache;
    ntfs_indx_cache_t *indx_cache;

    /* Synchronization */
    pthread_rwlock_t   vol_rwlock;
    pthread_mutex_t    mft_alloc_lock;
    pthread_mutex_t    secure_lock;
    pthread_mutex_t    extend_lock;        /* Serializes $Extend metadata ($Reparse/$ObjId/$Quota/$UsnJrnl) */
    pthread_rwlock_t   mft_runlist_lock;   /* Protects mft_runlist / mft_data_size / mft_record_count */
    pthread_mutex_t    dir_op_locks[64];   /* Sharded by (dir_mft_no & 63) for $I30 updates */

    /* Runtime state */
    bool               is_dirty;
    bool               used_backup_boot;
};

/* Volume filesystem stats (for statfs) */
typedef struct ntfs_statfs {
    uint64_t total_clusters;
    uint64_t free_clusters;
    uint64_t total_mft_records;
    uint64_t free_mft_records;
    uint32_t bytes_per_cluster;
    uint32_t max_name_len;
} ntfs_statfs_t;

/* Open an NTFS volume from an already-opened ntfs_io_t (takes ownership if take_io_ownership). */
ntfs_err_t ntfs_volume_open_io(ntfs_io_t *io, bool take_io_ownership,
                               const ntfs_mount_opts_t *opts,
                               ntfs_volume_t **out_vol);

/* Convenience: open POSIX path/device directly. */
ntfs_err_t ntfs_volume_open(const char *path, const ntfs_mount_opts_t *opts,
                            ntfs_volume_t **out_vol);

/* Flush all dirty metadata caches, $Bitmap, $MFTMirr, and checkpoint $LogFile. */
ntfs_err_t ntfs_volume_sync(ntfs_volume_t *vol);

/* Cleanly unmount (flushes all data/metadata, writes clean $LogFile checkpoint, clears dirty bit). */
ntfs_err_t ntfs_volume_close(ntfs_volume_t *vol);

/* Mark VOLUME_IS_DIRTY in $Volume (MFT #3) + $MFTMirr and sync immediately. */
ntfs_err_t ntfs_volume_mark_dirty(ntfs_volume_t *vol, bool dirty);

/* Query volume statistics. */
ntfs_err_t ntfs_volume_statfs(ntfs_volume_t *vol, ntfs_statfs_t *out);

#ifdef __cplusplus
}
#endif

#endif /* NTFS_VOLUME_H */
