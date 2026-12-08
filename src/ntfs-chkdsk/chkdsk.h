#ifndef NTFS_CHKDSK_H
#define NTFS_CHKDSK_H

#include "ntfs/alloc.h"
#include "ntfs/attr.h"
#include "ntfs/boot.h"
#include "ntfs/cache.h"
#include "ntfs/endian.h"
#include "ntfs/extend.h"
#include "ntfs/index.h"
#include "ntfs/io.h"
#include "ntfs/journal.h"
#include "ntfs/mft.h"
#include "ntfs/name.h"
#include "ntfs/ops.h"
#include "ntfs/reparse.h"
#include "ntfs/runlist.h"
#include "ntfs/security.h"
#include "ntfs/types.h"
#include "ntfs/usa.h"
#include "ntfs/volume.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ==========================================================================
 * Windows-Compatible Exit Codes (docs/spec/chkdsk-spec.md §1.4)
 * ========================================================================== */
typedef enum chkdsk_exit_code {
    CHKDSK_EXIT_SUCCESS       = 0, /* No errors found */
    CHKDSK_EXIT_ERRS_FIXED    = 1, /* Errors found and fixed (/F mode) */
    CHKDSK_EXIT_MINOR_ERRS    = 2, /* Minor cleanup performed or skipped */
    CHKDSK_EXIT_COULD_NOT_CHK = 3  /* Could not check, unfixable, or RO errors */
} chkdsk_exit_code_t;

/* $LogFile replay policy */
typedef enum chkdsk_replay_mode {
    CHKDSK_REPLAY_AUTO = 0,
    CHKDSK_REPLAY_YES  = 1,
    CHKDSK_REPLAY_NO   = 2
} chkdsk_replay_mode_t;

/* Finding severity */
typedef enum chkdsk_severity {
    CHKDSK_SEV_INFO  = 0,
    CHKDSK_SEV_MINOR = 1,
    CHKDSK_SEV_ERROR = 2,
    CHKDSK_SEV_FATAL = 3
} chkdsk_severity_t;

/* ==========================================================================
 * CLI Options
 * ========================================================================== */
typedef struct chkdsk_opts {
    const char          *target_path;
    const char          *undo_log_path;
    const char          *rollback_path;

    bool                 fix;                 /* /F, -f, --fix */
    bool                 explicit_fix;        /* Explicitly passed /F */
    bool                 recover;             /* /R, -r, --recover */
    bool                 force_dismount;      /* /X, -x, --force-dismount */
    bool                 verbose;             /* /V, -v, --verbose */
    bool                 quick_index;         /* /I, -i, --quick-index */
    bool                 has_index_passes;    /* /I:<passes>, --index-passes=<N> */
    uint32_t             index_passes;        /* 0..50 */
    bool                 skip_cycles;         /* /C, -c, --skip-cycles */
    bool                 show_log_size;       /* bare /L, -l */
    bool                 has_log_size;        /* /L:<size>, --log-size=<KiB> */
    uint64_t             log_size_kib;        /* 1..4194303 */
    bool                 recheck_bad;         /* /B, -b, --recheck-bad */
    bool                 scan;                /* /scan, --scan */
    bool                 force_offline_fix;   /* /forceofflinefix */
    bool                 perf;                /* /perf */
    bool                 spotfix;             /* /spotfix */
    bool                 sdcleanup;           /* /sdcleanup */
    bool                 offline_scan_and_fix;/* /offlinescanandfix */
    bool                 verify_only;         /* /verify, --verify-only */
    bool                 no_logs;             /* /nologs */
    bool                 dry_run;             /* -n, --dry-run */
    bool                 json_output;         /* --json */
    bool                 show_help;           /* -h, --help, /? */
    bool                 show_version;        /* --version */
    chkdsk_replay_mode_t replay_mode;         /* --replay-log / --no-replay-log */
} chkdsk_opts_t;

/* ==========================================================================
 * Ground-Truth In-Memory Bitmap
 * ========================================================================== */
typedef struct chkdsk_bitmap {
    uint8_t *bits;
    uint64_t nbits;
    size_t   nbytes;
} chkdsk_bitmap_t;

ntfs_err_t chkdsk_bitmap_init(chkdsk_bitmap_t *bm, uint64_t nbits);
ntfs_err_t chkdsk_bitmap_grow(chkdsk_bitmap_t *bm, uint64_t new_nbits);
void       chkdsk_bitmap_free(chkdsk_bitmap_t *bm);
bool       chkdsk_bitmap_get(const chkdsk_bitmap_t *bm, uint64_t idx);
void       chkdsk_bitmap_set(chkdsk_bitmap_t *bm, uint64_t idx);
void       chkdsk_bitmap_clear(chkdsk_bitmap_t *bm, uint64_t idx);
uint64_t   chkdsk_bitmap_count_set(const chkdsk_bitmap_t *bm);

/* ==========================================================================
 * Stage 1 Per-FRS Summary & Cross-Link Tracking
 * ========================================================================== */
typedef struct chkdsk_frs_info {
    bool           in_use;
    bool           is_base;
    bool           is_dir;
    bool           is_system;
    bool           has_view_index;
    bool           has_reparse;
    bool           has_objid;
    bool           has_ea;
    bool           corrupt;
    bool           claimed_ext;
    bool           indexed;
    bool           non_resident_data;
    bool           force_found_xxx;
    bool           has_attr_list;
    bool           attr_list_verified;
    bool           has_compressed_size;
    uint16_t       seq_no;
    uint16_t       link_count;
    uint32_t       security_id;
    uint32_t       file_attrs;
    uint32_t       reparse_tag;
    uint16_t       packed_ea_size;
    ntfs_mft_no_t  base_frs;
    uint64_t       data_size;
    uint64_t       alloc_size;
    uint64_t       compressed_size;
    ntfs_time_t    cr_time;
    ntfs_time_t    mtime;
    ntfs_time_t    ctime;
    ntfs_time_t    atime;
    uint8_t        obj_id[16];
} chkdsk_frs_info_t;

typedef struct chkdsk_crosslink {
    ntfs_lcn_t    lcn;
    uint64_t      len;
    ntfs_mft_no_t owner_frs;      /* Secondary claimant FRS (base or extension) */
    ntfs_mft_no_t base_frs;       /* Immutable base FRS captured in Pass 1B */
    uint32_t      attr_type;
    uint8_t       attr_name_len;
    uint8_t       attr_name[512];
    ntfs_vcn_t    vcn;
    bool          resolved;
} chkdsk_crosslink_t;

/* Diagnostic finding entry (for text & JSON output) */
typedef struct chkdsk_finding {
    int               stage;
    chkdsk_severity_t severity;
    bool              fixed;
    ntfs_mft_no_t     mft_no;
    char              message[256];
} chkdsk_finding_t;

/* Security ID reference count entry */
typedef struct chkdsk_secid_ref {
    uint32_t security_id;
    uint64_t ref_count;
} chkdsk_secid_ref_t;

/* Undo log handle (opaque, implemented in undo.c) */
typedef struct chkdsk_undo chkdsk_undo_t;

/* ==========================================================================
 * Central Chkdsk Session Context
 * ========================================================================== */
typedef struct chkdsk_ctx {
    chkdsk_opts_t       opts;

    /* I/O layers */
    ntfs_io_t          *raw_io;
    ntfs_io_t          *overlay_io;  /* COW overlay for RO $LogFile replay */
    ntfs_io_t          *undo_io;     /* Undo-logging wrapper for RW --undo-log */
    ntfs_io_t          *active_io;   /* Active I/O used by volume & stages */
    chkdsk_undo_t      *undo;

    /* Volume state */
    ntfs_volume_t      *vol;
    ntfs_boot_t         boot;
    uint64_t            device_size;
    uint32_t            device_sector_size;
    bool                used_backup_boot;
    bool                volume_dirty_initially;
    bool                log_replayed;
    bool                mounted_rw_warning;
    bool                need_upcase_repair;

    /* Stage 1-5 tracking */
    uint64_t            total_mft_records;
    chkdsk_frs_info_t  *frs_info;
    chkdsk_bitmap_t     mft_bitmap;
    chkdsk_bitmap_t     vol_bitmap;
    chkdsk_bitmap_t     bad_bitmap;

    /* Cross-links */
    chkdsk_crosslink_t *crosslinks;
    size_t              crosslink_count;
    size_t              crosslink_cap;

    /* Security ID reference counts */
    chkdsk_secid_ref_t *secid_refs;
    size_t              secid_ref_count;
    size_t              secid_ref_cap;

    /* USN tracking */
    uint64_t            max_usn_seen;

    /* Outcome flags */
    bool                errors_found;
    bool                errors_fixed;
    bool                unfixable_errors;
    bool                minor_issues_found;
    bool                minor_issues_fixed;

    /* Summary statistics */
    uint64_t            stat_files_count;
    uint64_t            stat_files_kb;
    uint64_t            stat_indexes_count;
    uint64_t            stat_indexes_kb;
    uint64_t            stat_bad_sectors_kb;
    uint64_t            stat_system_kb;
    uint64_t            stat_logfile_kb;
    uint64_t            stat_avail_kb;
    uint64_t            stat_crosslinks_resolved;
    uint64_t            stat_cycles_broken;
    uint64_t            stat_orphans_reconnected;
    uint64_t            stat_orphans_found_xxx;
    uint64_t            stat_sd_repaired;
    uint64_t            stat_sd_cleaned;
    uint64_t            stat_bad_clusters_found;

    /* Findings log */
    chkdsk_finding_t   *findings;
    size_t              finding_count;
    size_t              finding_cap;
} chkdsk_ctx_t;

/* ==========================================================================
 * Module APIs
 * ========================================================================== */

/* cli.c */
int  chkdsk_parse_cli(int argc, char *argv[], chkdsk_opts_t *opts);
void chkdsk_print_usage(void);
void chkdsk_print_version(void);

/* undo.c */
uint32_t   chkdsk_crc32c(const void *data, size_t len);
ntfs_err_t chkdsk_undo_create(const char *undo_path, const char *target_path,
                              const ntfs_boot_t *boot, chkdsk_undo_t **out_undo);
ntfs_err_t chkdsk_undo_wrap_io(ntfs_io_t *base_io, chkdsk_undo_t *undo,
                               ntfs_io_t **out_io);
ntfs_err_t chkdsk_undo_finalize(chkdsk_undo_t *undo, int exit_code);
void       chkdsk_undo_destroy(chkdsk_undo_t *undo);
int        chkdsk_undo_rollback(const char *undo_path, const char *target_path);

/* preflight.c */
ntfs_err_t chkdsk_preflight(chkdsk_ctx_t *ctx, bool *out_early_exit);

/* stage1.c */
ntfs_err_t chkdsk_stage1(chkdsk_ctx_t *ctx);
ntfs_err_t chkdsk_secid_add_ref(chkdsk_ctx_t *ctx, uint32_t security_id);
uint64_t   chkdsk_secid_get_ref(const chkdsk_ctx_t *ctx, uint32_t security_id);

/* stage2.c */
ntfs_err_t chkdsk_stage2(chkdsk_ctx_t *ctx);

/* stage3.c */
ntfs_err_t chkdsk_stage3(chkdsk_ctx_t *ctx);

/* stage45.c */
ntfs_err_t chkdsk_sync_bitmaps(chkdsk_ctx_t *ctx, bool report_findings);
ntfs_err_t chkdsk_post_stage3_system(chkdsk_ctx_t *ctx);
ntfs_err_t chkdsk_stage45(chkdsk_ctx_t *ctx);
ntfs_err_t chkdsk_finalize(chkdsk_ctx_t *ctx);

/* report.c */
void chkdsk_add_finding(chkdsk_ctx_t *ctx, int stage, chkdsk_severity_t sev,
                        bool fixed, ntfs_mft_no_t mft_no, const char *fmt, ...)
#if defined(__GNUC__) || defined(__clang__)
    __attribute__((format(printf, 6, 7)))
#endif
    ;
void chkdsk_report_stage(const chkdsk_ctx_t *ctx, int stage, const char *title);
void chkdsk_report_progress(const chkdsk_ctx_t *ctx, const char *fmt, ...)
#if defined(__GNUC__) || defined(__clang__)
    __attribute__((format(printf, 2, 3)))
#endif
    ;
void chkdsk_report_summary(const chkdsk_ctx_t *ctx, chkdsk_exit_code_t exit_code);
chkdsk_exit_code_t chkdsk_compute_exit_code(const chkdsk_ctx_t *ctx);

#ifdef __cplusplus
}
#endif

#endif /* NTFS_CHKDSK_H */
