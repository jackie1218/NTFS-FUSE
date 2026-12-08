#ifndef NTFS_FUSE_OPTS_H
#define NTFS_FUSE_OPTS_H

#ifndef FUSE_USE_VERSION
#define FUSE_USE_VERSION 312
#endif

#include "ntfs/types.h"
#include "ntfs/volume.h"

#include <fuse3/fuse_lowlevel.h>
#include <fuse3/fuse_opt.h>

#include <stdbool.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define NTFS_FUSE_VERSION_STR "0.1.0"

/* Default FUSE3 performance tuning (docs/spec/ntfs-runtime.md §4.2) */
#define NTFS_FUSE_DEFAULT_MAX_WRITE       (1024u * 1024u) /* 1 MiB */
#define NTFS_FUSE_MIN_MAX_WRITE           4096u
#define NTFS_FUSE_MAX_MAX_WRITE           (16u * 1024u * 1024u)
#define NTFS_FUSE_DEFAULT_ATTR_TIMEOUT    30.0
#define NTFS_FUSE_DEFAULT_ENTRY_TIMEOUT   30.0
#define NTFS_FUSE_DEFAULT_NEG_TIMEOUT     5.0

typedef struct ntfs_fuse_opts {
    char                     *device;
    struct fuse_cmdline_opts  cmdline;
    ntfs_mount_opts_t         ntfs;

    /* FUSE3 driver switches */
    bool                      writeback;
    bool                      splice;
    bool                      debug;
    bool                      show_help;
    bool                      show_version;
    uint32_t                  max_write;
    double                    attr_timeout;
    double                    entry_timeout;
    double                    negative_timeout;
} ntfs_fuse_opts_t;

/* Initialize options with Windows 11 24H2 + high-performance FUSE3 defaults. */
void ntfs_fuse_opts_init(ntfs_fuse_opts_t *opts);

/* Release dynamically allocated fields inside opts. */
void ntfs_fuse_opts_destroy(ntfs_fuse_opts_t *opts);

/*
 * Parse CLI arguments and -o mount options.
 * Populates *opts and builds *fuse_args ready for fuse_session_new().
 * Returns 0 on success, -1 on parse/validation error (diagnostics printed to stderr).
 */
int ntfs_fuse_opts_parse(int argc, char *argv[],
                         ntfs_fuse_opts_t *opts,
                         struct fuse_args *fuse_args);

void ntfs_fuse_opts_print_help(const char *progname);
void ntfs_fuse_opts_print_version(void);

#ifdef __cplusplus
}
#endif

#endif /* NTFS_FUSE_OPTS_H */
