#include "fuse_opts.h"

#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

enum {
    OPT_KEY_HELP = 100,
    OPT_KEY_VERSION,
    OPT_KEY_IGNORE,
    OPT_KEY_RO,
    OPT_KEY_RW,
    OPT_KEY_RECOVER,
    OPT_KEY_NORECOVER,
    OPT_KEY_ALLOW_DIRTY_RO,
    OPT_KEY_8DOT3,
    OPT_KEY_LASTACCESS,
    OPT_KEY_ATIME,
    OPT_KEY_NOATIME,
    OPT_KEY_RELATIME,
    OPT_KEY_STRICTATIME,
    OPT_KEY_CASE_SENSITIVE,
    OPT_KEY_COMPRESSION,
    OPT_KEY_SPARSE,
    OPT_KEY_STREAMS,
    OPT_KEY_WINDOWS_NAMES,
    OPT_KEY_POSIX_NAMES,
    OPT_KEY_PERMISSIONS,
    OPT_KEY_PERMISSIONS_BARE,
    OPT_KEY_FORCE_EXEC,
    OPT_KEY_FORCE_EXEC_ON,
    OPT_KEY_FORCE_EXEC_OFF,
    OPT_KEY_UID,
    OPT_KEY_GID,
    OPT_KEY_UMASK,
    OPT_KEY_FMASK,
    OPT_KEY_DMASK,
    OPT_KEY_MFT_ZONE,
    OPT_KEY_SYNC,
    OPT_KEY_FSNAME,
    OPT_KEY_SUBTYPE,
    OPT_KEY_ALLOW_OTHER,
    OPT_KEY_NOALLOW_OTHER,
    OPT_KEY_WRITEBACK,
    OPT_KEY_SPLICE,
    OPT_KEY_MAX_WRITE,
    OPT_KEY_ATTR_TIMEOUT,
    OPT_KEY_ENTRY_TIMEOUT,
    OPT_KEY_DEBUG
};

typedef struct parse_ctx {
    ntfs_fuse_opts_t *opts;
    int               nonopt_count;
    bool              has_error;
    bool              has_fsname;
    bool              has_subtype;
    bool              has_allow_other;
    bool              has_noallow_other;
    bool              has_explicit_uid;
    bool              has_explicit_gid;
} parse_ctx_t;

static bool parse_on_off(const char *val, bool *out) {
    if (strcmp(val, "on") == 0 || strcmp(val, "1") == 0 ||
        strcmp(val, "true") == 0 || strcmp(val, "yes") == 0) {
        *out = true;
        return true;
    }
    if (strcmp(val, "off") == 0 || strcmp(val, "0") == 0 ||
        strcmp(val, "false") == 0 || strcmp(val, "no") == 0) {
        *out = false;
        return true;
    }
    return false;
}

static bool parse_u32_base(const char *val, int base, uint32_t max_val, uint32_t *out) {
    if (val == NULL || val[0] == '\0' || val[0] == '-') {
        return false;
    }
    errno = 0;
    char *end = NULL;
    unsigned long v = strtoul(val, &end, base);
    if (errno != 0 || end == val || *end != '\0' || v > (unsigned long)max_val) {
        return false;
    }
    *out = (uint32_t)v;
    return true;
}

static bool parse_double_nonneg(const char *val, double *out) {
    if (val == NULL || val[0] == '\0') {
        return false;
    }
    errno = 0;
    char *end = NULL;
    double v = strtod(val, &end);
    if (errno != 0 || end == val || *end != '\0' || v < 0.0) {
        return false;
    }
    *out = v;
    return true;
}

static const char *opt_value_after_eq(const char *arg) {
    const char *eq = strchr(arg, '=');
    return (eq != NULL) ? (eq + 1) : NULL;
}

static int ntfs_fuse_opt_proc(void *data, const char *arg, int key,
                              struct fuse_args *outargs) {
    NTFS_UNUSED(outargs);
    parse_ctx_t *ctx = (parse_ctx_t *)data;
    ntfs_fuse_opts_t *opts = ctx->opts;

    switch (key) {
    case FUSE_OPT_KEY_NONOPT:
        if (ctx->nonopt_count == 0) {
            char *dup = strdup(arg);
            if (dup == NULL) {
                fprintf(stderr, "ntfs-fuse: out of memory\n");
                ctx->has_error = true;
                return -1;
            }
            free(opts->device);
            opts->device = dup;
            ctx->nonopt_count++;
            return 0; /* Consume device; keep mountpoint for fuse_parse_cmdline */
        }
        if (ctx->nonopt_count == 1) {
            ctx->nonopt_count++;
            return 1; /* Pass mountpoint through to fuse_parse_cmdline */
        }
        fprintf(stderr, "ntfs-fuse: unexpected extra argument '%s'\n", arg);
        ctx->has_error = true;
        return -1;

    case OPT_KEY_HELP:
        opts->show_help = true;
        return 0;

    case OPT_KEY_VERSION:
        opts->show_version = true;
        return 0;

    case OPT_KEY_IGNORE:
        /* Standard mount(8) / fstab option consumed cleanly */
        return 0;

    case OPT_KEY_RO:
        opts->ntfs.read_only = true;
        return 1; /* Also pass -o ro to FUSE/kernel */

    case OPT_KEY_RW:
        opts->ntfs.read_only = false;
        return 1; /* Also pass -o rw to FUSE/kernel */

    case OPT_KEY_RECOVER:
        opts->ntfs.recover = true;
        return 0;

    case OPT_KEY_NORECOVER:
        opts->ntfs.recover = false;
        return 0;

    case OPT_KEY_ALLOW_DIRTY_RO:
        opts->ntfs.allow_dirty_ro = true;
        return 0;

    case OPT_KEY_8DOT3: {
        const char *val = opt_value_after_eq(arg);
        if (val == NULL) {
            goto bad_opt;
        }
        if (strcmp(val, "off") == 0) {
            opts->ntfs.short_names = NTFS_8DOT3_OFF;
        } else if (strcmp(val, "on") == 0) {
            opts->ntfs.short_names = NTFS_8DOT3_ON;
        } else if (strcmp(val, "volume") == 0) {
            opts->ntfs.short_names = NTFS_8DOT3_VOLUME;
        } else {
            goto bad_opt;
        }
        return 0;
    }

    case OPT_KEY_LASTACCESS: {
        const char *val = opt_value_after_eq(arg);
        if (val == NULL) {
            goto bad_opt;
        }
        if (strcmp(val, "win") == 0) {
            opts->ntfs.lastaccess = NTFS_ATIME_WIN;
        } else if (strcmp(val, "noatime") == 0) {
            opts->ntfs.lastaccess = NTFS_ATIME_NOATIME;
        } else if (strcmp(val, "relatime") == 0) {
            opts->ntfs.lastaccess = NTFS_ATIME_RELATIME;
        } else if (strcmp(val, "strictatime") == 0) {
            opts->ntfs.lastaccess = NTFS_ATIME_STRICTATIME;
        } else {
            goto bad_opt;
        }
        return 0;
    }

    case OPT_KEY_ATIME:
        opts->ntfs.lastaccess = NTFS_ATIME_WIN;
        return 0;

    case OPT_KEY_NOATIME:
        opts->ntfs.lastaccess = NTFS_ATIME_NOATIME;
        return 0;

    case OPT_KEY_RELATIME:
        opts->ntfs.lastaccess = NTFS_ATIME_RELATIME;
        return 0;

    case OPT_KEY_STRICTATIME:
        opts->ntfs.lastaccess = NTFS_ATIME_STRICTATIME;
        return 0;

    case OPT_KEY_CASE_SENSITIVE: {
        const char *val = opt_value_after_eq(arg);
        if (val == NULL) {
            goto bad_opt;
        }
        if (strcmp(val, "windows") == 0) {
            opts->ntfs.case_mode = NTFS_CASE_WINDOWS;
        } else if (strcmp(val, "always") == 0) {
            opts->ntfs.case_mode = NTFS_CASE_ALWAYS;
        } else if (strcmp(val, "never") == 0) {
            opts->ntfs.case_mode = NTFS_CASE_NEVER;
        } else {
            goto bad_opt;
        }
        return 0;
    }

    case OPT_KEY_COMPRESSION: {
        const char *val = opt_value_after_eq(arg);
        if (val == NULL || !parse_on_off(val, &opts->ntfs.compression)) {
            goto bad_opt;
        }
        return 0;
    }

    case OPT_KEY_SPARSE: {
        const char *val = opt_value_after_eq(arg);
        if (val == NULL || !parse_on_off(val, &opts->ntfs.sparse)) {
            goto bad_opt;
        }
        return 0;
    }

    case OPT_KEY_STREAMS: {
        const char *val = opt_value_after_eq(arg);
        if (val == NULL) {
            goto bad_opt;
        }
        if (strcmp(val, "xattr") == 0) {
            opts->ntfs.streams = NTFS_STREAMS_XATTR;
        } else if (strcmp(val, "windows") == 0) {
            opts->ntfs.streams = NTFS_STREAMS_WINDOWS;
        } else if (strcmp(val, "none") == 0) {
            opts->ntfs.streams = NTFS_STREAMS_NONE;
        } else {
            goto bad_opt;
        }
        return 0;
    }

    case OPT_KEY_WINDOWS_NAMES:
        opts->ntfs.windows_names = true;
        return 0;

    case OPT_KEY_POSIX_NAMES:
        opts->ntfs.windows_names = false;
        return 0;

    case OPT_KEY_PERMISSIONS: {
        const char *val = opt_value_after_eq(arg);
        if (val == NULL) {
            goto bad_opt;
        }
        if (strcmp(val, "default") == 0) {
            opts->ntfs.permissions = NTFS_PERM_DEFAULT;
        } else if (strcmp(val, "wsl") == 0) {
            opts->ntfs.permissions = NTFS_PERM_WSL;
        } else if (strcmp(val, "acl") == 0) {
            opts->ntfs.permissions = NTFS_PERM_ACL;
        } else {
            goto bad_opt;
        }
        return 0;
    }

    case OPT_KEY_PERMISSIONS_BARE:
        opts->ntfs.permissions = NTFS_PERM_WSL;
        return 0;

    case OPT_KEY_FORCE_EXEC: {
        const char *val = opt_value_after_eq(arg);
        if (val == NULL || !parse_on_off(val, &opts->ntfs.force_exec)) {
            goto bad_opt;
        }
        return 0;
    }

    case OPT_KEY_FORCE_EXEC_ON:
        opts->ntfs.force_exec = true;
        return 0;

    case OPT_KEY_FORCE_EXEC_OFF:
        opts->ntfs.force_exec = false;
        return 0;

    case OPT_KEY_UID: {
        const char *val = opt_value_after_eq(arg);
        uint32_t v = 0;
        if (val == NULL || !parse_u32_base(val, 10, UINT32_MAX, &v)) {
            goto bad_opt;
        }
        opts->ntfs.uid = (uid_t)v;
        ctx->has_explicit_uid = true;
        return 0;
    }

    case OPT_KEY_GID: {
        const char *val = opt_value_after_eq(arg);
        uint32_t v = 0;
        if (val == NULL || !parse_u32_base(val, 10, UINT32_MAX, &v)) {
            goto bad_opt;
        }
        opts->ntfs.gid = (gid_t)v;
        ctx->has_explicit_gid = true;
        return 0;
    }

    case OPT_KEY_UMASK: {
        const char *val = opt_value_after_eq(arg);
        uint32_t v = 0;
        if (val == NULL || !parse_u32_base(val, 8, 07777u, &v)) {
            goto bad_opt;
        }
        opts->ntfs.fmask = (mode_t)v;
        opts->ntfs.dmask = (mode_t)v;
        return 0;
    }

    case OPT_KEY_FMASK: {
        const char *val = opt_value_after_eq(arg);
        uint32_t v = 0;
        if (val == NULL || !parse_u32_base(val, 8, 07777u, &v)) {
            goto bad_opt;
        }
        opts->ntfs.fmask = (mode_t)v;
        return 0;
    }

    case OPT_KEY_DMASK: {
        const char *val = opt_value_after_eq(arg);
        uint32_t v = 0;
        if (val == NULL || !parse_u32_base(val, 8, 07777u, &v)) {
            goto bad_opt;
        }
        opts->ntfs.dmask = (mode_t)v;
        return 0;
    }

    case OPT_KEY_MFT_ZONE: {
        const char *val = opt_value_after_eq(arg);
        uint32_t v = 0;
        if (val == NULL || !parse_u32_base(val, 10, 4u, &v) || v < 1u) {
            goto bad_opt;
        }
        opts->ntfs.mft_zone_tier = v;
        return 0;
    }

    case OPT_KEY_SYNC:
        opts->writeback = false;
        return 1; /* Also pass sync through to FUSE3 */

    case OPT_KEY_FSNAME:
        ctx->has_fsname = true;
        return 1;

    case OPT_KEY_SUBTYPE:
        ctx->has_subtype = true;
        return 1;

    case OPT_KEY_ALLOW_OTHER:
        ctx->has_allow_other = true;
        return 1;

    case OPT_KEY_NOALLOW_OTHER:
        ctx->has_noallow_other = true;
        return 0; /* Consumed; not a kernel FUSE option */

    case OPT_KEY_WRITEBACK: {
        const char *val = opt_value_after_eq(arg);
        if (val == NULL || !parse_on_off(val, &opts->writeback)) {
            goto bad_opt;
        }
        return 0;
    }

    case OPT_KEY_SPLICE: {
        const char *val = opt_value_after_eq(arg);
        if (val == NULL || !parse_on_off(val, &opts->splice)) {
            goto bad_opt;
        }
        return 0;
    }

    case OPT_KEY_MAX_WRITE: {
        const char *val = opt_value_after_eq(arg);
        uint32_t v = 0;
        if (val == NULL || !parse_u32_base(val, 10, NTFS_FUSE_MAX_MAX_WRITE, &v) ||
            v < NTFS_FUSE_MIN_MAX_WRITE) {
            goto bad_opt;
        }
        opts->max_write = v;
        return 0;
    }

    case OPT_KEY_ATTR_TIMEOUT: {
        const char *val = opt_value_after_eq(arg);
        if (val == NULL || !parse_double_nonneg(val, &opts->attr_timeout)) {
            goto bad_opt;
        }
        return 0;
    }

    case OPT_KEY_ENTRY_TIMEOUT: {
        const char *val = opt_value_after_eq(arg);
        if (val == NULL || !parse_double_nonneg(val, &opts->entry_timeout)) {
            goto bad_opt;
        }
        return 0;
    }

    case OPT_KEY_DEBUG:
        opts->debug = true;
        return 1; /* Also enable libfuse3 debug output */

    case FUSE_OPT_KEY_OPT:
        /* Consume any userspace fstab x-* option (x-systemd.*, x-gvfs-*, etc.) */
        if (strncmp(arg, "x-", 2u) == 0) {
            return 0;
        }
        /* Pass standard FUSE options (noexec, nosuid, nodev, dirsync, etc.) through */
        return 1;

    default:
        return 1;
    }

bad_opt:
    fprintf(stderr, "ntfs-fuse: invalid option '%s'\n", arg);
    ctx->has_error = true;
    return -1;
}

static const struct fuse_opt g_ntfs_fuse_opt_spec[] = {
    FUSE_OPT_KEY("-h",                OPT_KEY_HELP),
    FUSE_OPT_KEY("--help",            OPT_KEY_HELP),
    FUSE_OPT_KEY("-V",                OPT_KEY_VERSION),
    FUSE_OPT_KEY("--version",         OPT_KEY_VERSION),
    FUSE_OPT_KEY("-n",                OPT_KEY_IGNORE),
    FUSE_OPT_KEY("--no-mtab",         OPT_KEY_IGNORE),
    FUSE_OPT_KEY("-v",                OPT_KEY_IGNORE),
    FUSE_OPT_KEY("--verbose",         OPT_KEY_IGNORE),

    /* Standard /etc/fstab and mount(8) options consumed cleanly */
    FUSE_OPT_KEY("defaults",          OPT_KEY_IGNORE),
    FUSE_OPT_KEY("auto",              OPT_KEY_IGNORE),
    FUSE_OPT_KEY("noauto",            OPT_KEY_IGNORE),
    FUSE_OPT_KEY("user",              OPT_KEY_IGNORE),
    FUSE_OPT_KEY("nouser",            OPT_KEY_IGNORE),
    FUSE_OPT_KEY("users",             OPT_KEY_IGNORE),
    FUSE_OPT_KEY("owner",             OPT_KEY_IGNORE),
    FUSE_OPT_KEY("group",             OPT_KEY_IGNORE),
    FUSE_OPT_KEY("nofail",            OPT_KEY_IGNORE),
    FUSE_OPT_KEY("fail",              OPT_KEY_IGNORE),
    FUSE_OPT_KEY("_netdev",           OPT_KEY_IGNORE),
    FUSE_OPT_KEY("bg",                OPT_KEY_IGNORE),
    FUSE_OPT_KEY("fg",                OPT_KEY_IGNORE),
    FUSE_OPT_KEY("async",             OPT_KEY_IGNORE),
    FUSE_OPT_KEY("exec",              OPT_KEY_IGNORE),
    FUSE_OPT_KEY("suid",              OPT_KEY_IGNORE),
    FUSE_OPT_KEY("dev",               OPT_KEY_IGNORE),
    FUSE_OPT_KEY("diratime",          OPT_KEY_IGNORE),
    FUSE_OPT_KEY("nodiratime",        OPT_KEY_IGNORE),
    FUSE_OPT_KEY("lazytime",          OPT_KEY_IGNORE),
    FUSE_OPT_KEY("nolazytime",        OPT_KEY_IGNORE),
    FUSE_OPT_KEY("iversion",          OPT_KEY_IGNORE),
    FUSE_OPT_KEY("noiversion",        OPT_KEY_IGNORE),
    FUSE_OPT_KEY("mand",              OPT_KEY_IGNORE),
    FUSE_OPT_KEY("nomand",            OPT_KEY_IGNORE),
    FUSE_OPT_KEY("utf8",              OPT_KEY_IGNORE),
    FUSE_OPT_KEY("big_writes",        OPT_KEY_IGNORE),
    FUSE_OPT_KEY("silent",            OPT_KEY_IGNORE),
    FUSE_OPT_KEY("nobootwait",        OPT_KEY_IGNORE),
    FUSE_OPT_KEY("bootwait",          OPT_KEY_IGNORE),
    FUSE_OPT_KEY("iocharset=",        OPT_KEY_IGNORE),
    FUSE_OPT_KEY("nls=",              OPT_KEY_IGNORE),
    FUSE_OPT_KEY("locale=",           OPT_KEY_IGNORE),
    FUSE_OPT_KEY("errors=",           OPT_KEY_IGNORE),
    FUSE_OPT_KEY("helper=",           OPT_KEY_IGNORE),
    FUSE_OPT_KEY("uhelper=",          OPT_KEY_IGNORE),
    FUSE_OPT_KEY("user=",             OPT_KEY_IGNORE),
    FUSE_OPT_KEY("comment=",          OPT_KEY_IGNORE),

    /* NTFS and FUSE options */
    FUSE_OPT_KEY("ro",                OPT_KEY_RO),
    FUSE_OPT_KEY("rw",                OPT_KEY_RW),
    FUSE_OPT_KEY("sync",              OPT_KEY_SYNC),
    FUSE_OPT_KEY("recover",           OPT_KEY_RECOVER),
    FUSE_OPT_KEY("norecover",         OPT_KEY_NORECOVER),
    FUSE_OPT_KEY("allow_dirty_ro",    OPT_KEY_ALLOW_DIRTY_RO),
    FUSE_OPT_KEY("8dot3=",            OPT_KEY_8DOT3),
    FUSE_OPT_KEY("lastaccess=",       OPT_KEY_LASTACCESS),
    FUSE_OPT_KEY("atime",             OPT_KEY_ATIME),
    FUSE_OPT_KEY("noatime",           OPT_KEY_NOATIME),
    FUSE_OPT_KEY("relatime",          OPT_KEY_RELATIME),
    FUSE_OPT_KEY("strictatime",       OPT_KEY_STRICTATIME),
    FUSE_OPT_KEY("case_sensitive=",   OPT_KEY_CASE_SENSITIVE),
    FUSE_OPT_KEY("compression=",      OPT_KEY_COMPRESSION),
    FUSE_OPT_KEY("sparse=",           OPT_KEY_SPARSE),
    FUSE_OPT_KEY("streams=",          OPT_KEY_STREAMS),
    FUSE_OPT_KEY("windows_names",     OPT_KEY_WINDOWS_NAMES),
    FUSE_OPT_KEY("posix_names",       OPT_KEY_POSIX_NAMES),
    FUSE_OPT_KEY("nowindows_names",   OPT_KEY_POSIX_NAMES),
    FUSE_OPT_KEY("permissions=",      OPT_KEY_PERMISSIONS),
    FUSE_OPT_KEY("permissions",       OPT_KEY_PERMISSIONS_BARE),
    FUSE_OPT_KEY("force_exec=",       OPT_KEY_FORCE_EXEC),
    FUSE_OPT_KEY("force_exec",        OPT_KEY_FORCE_EXEC_ON),
    FUSE_OPT_KEY("noforce_exec",      OPT_KEY_FORCE_EXEC_OFF),
    FUSE_OPT_KEY("uid=",              OPT_KEY_UID),
    FUSE_OPT_KEY("gid=",              OPT_KEY_GID),
    FUSE_OPT_KEY("umask=",            OPT_KEY_UMASK),
    FUSE_OPT_KEY("fmask=",            OPT_KEY_FMASK),
    FUSE_OPT_KEY("dmask=",            OPT_KEY_DMASK),
    FUSE_OPT_KEY("mft_zone=",         OPT_KEY_MFT_ZONE),
    FUSE_OPT_KEY("fsname=",           OPT_KEY_FSNAME),
    FUSE_OPT_KEY("subtype=",          OPT_KEY_SUBTYPE),
    FUSE_OPT_KEY("allow_other",       OPT_KEY_ALLOW_OTHER),
    FUSE_OPT_KEY("noallow_other",     OPT_KEY_NOALLOW_OTHER),
    FUSE_OPT_KEY("writeback=",        OPT_KEY_WRITEBACK),
    FUSE_OPT_KEY("splice=",           OPT_KEY_SPLICE),
    FUSE_OPT_KEY("max_write=",        OPT_KEY_MAX_WRITE),
    FUSE_OPT_KEY("attr_timeout=",     OPT_KEY_ATTR_TIMEOUT),
    FUSE_OPT_KEY("entry_timeout=",    OPT_KEY_ENTRY_TIMEOUT),
    FUSE_OPT_KEY("debug",             OPT_KEY_DEBUG),
    FUSE_OPT_KEY("-d",                OPT_KEY_DEBUG),
    FUSE_OPT_END
};

/*
 * Resolve fstab-style device specifiers (UUID=, LABEL=, PARTUUID=, PARTLABEL=)
 * via /dev/disk/by-* symlinks. Leaves ordinary paths untouched.
 */
static int resolve_device_spec(char **device_ptr) {
    const char *spec = *device_ptr;
    if (spec == NULL) {
        return 0;
    }

    const char *dir = NULL;
    const char *val = NULL;
    if (strncmp(spec, "UUID=", 5u) == 0) {
        dir = "/dev/disk/by-uuid/";
        val = spec + 5u;
    } else if (strncmp(spec, "LABEL=", 6u) == 0) {
        dir = "/dev/disk/by-label/";
        val = spec + 6u;
    } else if (strncmp(spec, "PARTUUID=", 9u) == 0) {
        dir = "/dev/disk/by-partuuid/";
        val = spec + 9u;
    } else if (strncmp(spec, "PARTLABEL=", 10u) == 0) {
        dir = "/dev/disk/by-partlabel/";
        val = spec + 10u;
    } else {
        return 0;
    }

    /* Strip optional matching quotes around the value */
    size_t vlen = strlen(val);
    if (vlen >= 2u && ((val[0] == '"' && val[vlen - 1u] == '"') ||
                       (val[0] == '\'' && val[vlen - 1u] == '\''))) {
        val++;
        vlen -= 2u;
    }
    if (vlen == 0u || strchr(val, '/') != NULL) {
        fprintf(stderr, "ntfs-fuse: invalid device specifier '%s'\n", spec);
        return -1;
    }

    char link_path[PATH_MAX];
    int n = snprintf(link_path, sizeof(link_path), "%s%.*s", dir, (int)vlen, val);
    if (n <= 0 || (size_t)n >= sizeof(link_path)) {
        fprintf(stderr, "ntfs-fuse: device specifier too long '%s'\n", spec);
        return -1;
    }

    char real_buf[PATH_MAX];
    const char *chosen = realpath(link_path, real_buf);
    if (chosen == NULL) {
        chosen = link_path;
    }

    char *dup = strdup(chosen);
    if (dup == NULL) {
        fprintf(stderr, "ntfs-fuse: out of memory\n");
        return -1;
    }
    free(*device_ptr);
    *device_ptr = dup;
    return 0;
}

void ntfs_fuse_opts_init(ntfs_fuse_opts_t *opts) {
    memset(opts, 0, sizeof(*opts));
    ntfs_mount_opts_default(&opts->ntfs);

    /* Ensure current caller UID/GID if libntfs default left them at 0 for non-root */
    if (opts->ntfs.uid == 0 && getuid() != 0) {
        opts->ntfs.uid = getuid();
    }
    if (opts->ntfs.gid == 0 && getgid() != 0) {
        opts->ntfs.gid = getgid();
    }

    opts->writeback        = true;
    opts->splice           = true;
    opts->debug            = false;
    opts->show_help        = false;
    opts->show_version     = false;
    opts->max_write        = NTFS_FUSE_DEFAULT_MAX_WRITE;
    opts->attr_timeout     = NTFS_FUSE_DEFAULT_ATTR_TIMEOUT;
    opts->entry_timeout    = NTFS_FUSE_DEFAULT_ENTRY_TIMEOUT;
    opts->negative_timeout = NTFS_FUSE_DEFAULT_NEG_TIMEOUT;
}

void ntfs_fuse_opts_destroy(ntfs_fuse_opts_t *opts) {
    if (opts == NULL) {
        return;
    }
    free(opts->device);
    opts->device = NULL;
    free(opts->cmdline.mountpoint);
    opts->cmdline.mountpoint = NULL;
}

int ntfs_fuse_opts_parse(int argc, char *argv[],
                         ntfs_fuse_opts_t *opts,
                         struct fuse_args *fuse_args) {
    ntfs_fuse_opts_init(opts);

    struct fuse_args args = FUSE_ARGS_INIT(argc, argv);
    parse_ctx_t ctx = {
        .opts = opts,
        .nonopt_count = 0,
        .has_error = false,
    };

    if (fuse_opt_parse(&args, &ctx, g_ntfs_fuse_opt_spec, ntfs_fuse_opt_proc) != 0 ||
        ctx.has_error) {
        fuse_opt_free_args(&args);
        ntfs_fuse_opts_destroy(opts);
        return -1;
    }

    if (opts->show_help || opts->show_version) {
        *fuse_args = args;
        return 0;
    }

    if (fuse_parse_cmdline(&args, &opts->cmdline) != 0) {
        fuse_opt_free_args(&args);
        ntfs_fuse_opts_destroy(opts);
        return -1;
    }

    if (opts->cmdline.show_help) {
        opts->show_help = true;
        *fuse_args = args;
        return 0;
    }
    if (opts->cmdline.show_version) {
        opts->show_version = true;
        *fuse_args = args;
        return 0;
    }

    if (opts->cmdline.debug) {
        opts->debug = true;
    }

    /* Disable writeback cache automatically on read-only mounts */
    if (opts->ntfs.read_only) {
        opts->writeback = false;
    }

    if (opts->device == NULL || opts->cmdline.mountpoint == NULL) {
        fprintf(stderr, "ntfs-fuse: missing device or mountpoint\n"
                        "Try '%s --help' for more information.\n",
                (argc > 0 && argv[0] != NULL) ? argv[0] : "ntfs-fuse");
        fuse_opt_free_args(&args);
        ntfs_fuse_opts_destroy(opts);
        return -1;
    }

    /* Resolve UUID=/LABEL=/PARTUUID=/PARTLABEL= device specifiers */
    if (resolve_device_spec(&opts->device) != 0) {
        fuse_opt_free_args(&args);
        ntfs_fuse_opts_destroy(opts);
        return -1;
    }

    /* Auto-enable allow_other when invoked as mount.* helper or by root with
     * non-root uid/gid (unless allow_other or noallow_other was already given). */
    bool is_mount_helper = false;
    if (argc > 0 && argv[0] != NULL) {
        const char *slash = strrchr(argv[0], '/');
        const char *base = (slash != NULL) ? (slash + 1) : argv[0];
        is_mount_helper = (strncmp(base, "mount.", 6u) == 0);
    }
    bool root_for_user = (geteuid() == 0 &&
                          ((ctx.has_explicit_uid && opts->ntfs.uid != 0) ||
                           (ctx.has_explicit_gid && opts->ntfs.gid != 0)));
    if ((is_mount_helper || root_for_user) &&
        !ctx.has_allow_other && !ctx.has_noallow_other) {
        (void)fuse_opt_add_arg(&args, "-o");
        (void)fuse_opt_add_arg(&args, "allow_other");
    }

    /* Set default subtype/fsname without duplicating caller-supplied options */
    if (!opts->cmdline.nodefault_subtype && !ctx.has_subtype) {
        (void)fuse_opt_add_arg(&args, "-o");
        (void)fuse_opt_add_arg(&args, "subtype=ntfs-fuse");
    }
    if (!ctx.has_fsname) {
        char opt_buf[512];
        int n = snprintf(opt_buf, sizeof(opt_buf), "fsname=%s", opts->device);
        if (n > 0 && (size_t)n < sizeof(opt_buf)) {
            (void)fuse_opt_add_arg(&args, "-o");
            (void)fuse_opt_add_arg(&args, opt_buf);
        }
    }

    *fuse_args = args;
    return 0;
}

void ntfs_fuse_opts_print_help(const char *progname) {
    const char *prog = (progname != NULL) ? progname : "ntfs-fuse";
    printf("Usage: %s [options] <device|image> <mountpoint>\n\n", prog);
    printf("High-performance clean-room NTFS FUSE3 low-level driver (Windows 11 24H2 defaults).\n\n");
    printf("General options:\n"
           "    -h, --help                 Show this help message\n"
           "    -V, --version              Show version information\n"
           "    -f                         Foreground operation\n"
           "    -s                         Disable multi-threaded operation\n"
           "    -d, -o debug               Enable FUSE debug output (implies -f)\n"
           "    -n, --no-mtab              Ignored (mount(8) compatibility)\n"
           "    -v, --verbose              Ignored (mount(8) compatibility)\n\n");
    printf("NTFS mount options (-o opt1,opt2,...):\n"
           "    ro / rw                    Mount read-only or read-write (default: rw)\n"
           "    sync                       Synchronous I/O (disables writeback cache)\n"
           "    recover / norecover        Replay $LogFile on dirty volume (default: recover)\n"
           "    allow_dirty_ro             Allow RO mount on dirty volume without replay\n"
           "    8dot3=off|on|volume        8.3 short name creation (default: off)\n"
           "    lastaccess=win|noatime|relatime|strictatime\n"
           "                               atime update policy (default: win; alias: atime)\n"
           "    case_sensitive=windows|always|never\n"
           "                               Case sensitivity mode (default: windows)\n"
           "    compression=on|off         LZNT1 & WOF compression support (default: on)\n"
           "    sparse=on|off              Sparse file & hole-punch support (default: on)\n"
           "    streams=xattr|windows|none Alternate Data Streams exposure (default: xattr)\n"
           "    windows_names              Enforce Win32 filename rules (default)\n"
           "    posix_names                Allow full POSIX filenames\n"
           "    permissions[=default|wsl|acl]\n"
           "                               Ownership/mode mapping (default: default; bare=wsl)\n"
           "    force_exec=on|off          Always enforce +x (0111) on files/dirs for Linux/WINE\n"
           "                               (default: on; aliases: force_exec, noforce_exec)\n"
           "    uid=N, gid=N               Default file owner/group ID\n"
           "    umask=OCT                  Set both fmask and dmask (octal)\n"
           "    fmask=OCT, dmask=OCT       File/directory permission umask (octal)\n"
           "    mft_zone=1|2|3|4           $MFT zone reservation tier (default: 1 = 12.5%%)\n"
           "    noallow_other              Disable auto allow_other under mount.* / root\n"
           "    writeback=on|off           Kernel writeback cache on RW mounts (default: on)\n"
           "    splice=on|off              FUSE splice zero-copy I/O (default: on)\n"
           "    max_write=N                Max write request size in bytes (default: 1048576)\n"
           "    attr_timeout=SEC           Kernel attr cache timeout (default: 30.0)\n"
           "    entry_timeout=SEC          Kernel dentry cache timeout (default: 30.0)\n\n");
    printf("/etc/fstab examples:\n"
           "    UUID=0123456789ABCDEF /mnt/win ntfs-fuse "
           "defaults,nofail,uid=1000,gid=1000,umask=0022,permissions=wsl,force_exec=on 0 0\n"
           "    /dev/nvme0n1p3 /mnt/games fuse.ntfs-fuse "
           "defaults,nofail,x-systemd.automount,uid=1000,gid=1000,case_sensitive=windows 0 2\n\n");
    printf("FUSE options:\n");
    fuse_cmdline_help();
    fuse_lowlevel_help();
}

void ntfs_fuse_opts_print_version(void) {
    printf("ntfs-fuse %s (libfuse3 %s)\n", NTFS_FUSE_VERSION_STR, fuse_pkgversion());
}
