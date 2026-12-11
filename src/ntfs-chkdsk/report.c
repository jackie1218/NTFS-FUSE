#include "chkdsk.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* ==========================================================================
 * Ground-Truth In-Memory Bitmap Helpers
 * ========================================================================== */

ntfs_err_t chkdsk_bitmap_init(chkdsk_bitmap_t *bm, uint64_t nbits) {
    memset(bm, 0, sizeof(*bm));
    if (nbits == 0) {
        return NTFS_OK;
    }
    uint64_t nbytes_u64 = (nbits + 7ULL) / 8ULL;
    if (nbytes_u64 > SIZE_MAX) {
        return NTFS_ERR_NOMEM;
    }
    bm->bits = (uint8_t *)calloc((size_t)nbytes_u64, 1);
    if (bm->bits == NULL) {
        return NTFS_ERR_NOMEM;
    }
    bm->nbits = nbits;
    bm->nbytes = (size_t)nbytes_u64;
    return NTFS_OK;
}

ntfs_err_t chkdsk_bitmap_grow(chkdsk_bitmap_t *bm, uint64_t new_nbits) {
    if (bm == NULL) {
        return NTFS_ERR_INVAL;
    }
    if (new_nbits <= bm->nbits) {
        return NTFS_OK;
    }
    uint64_t new_nbytes_u64 = (new_nbits + 7ULL) / 8ULL;
    if (new_nbytes_u64 > SIZE_MAX) {
        return NTFS_ERR_NOMEM;
    }
    size_t new_nbytes = (size_t)new_nbytes_u64;
    if (new_nbytes > bm->nbytes) {
        uint8_t *tmp = (uint8_t *)realloc(bm->bits, new_nbytes);
        if (tmp == NULL) {
            return NTFS_ERR_NOMEM;
        }
        memset(tmp + bm->nbytes, 0, new_nbytes - bm->nbytes);
        bm->bits = tmp;
        bm->nbytes = new_nbytes;
    }
    bm->nbits = new_nbits;
    return NTFS_OK;
}

void chkdsk_bitmap_free(chkdsk_bitmap_t *bm) {
    if (bm == NULL) {
        return;
    }
    free(bm->bits);
    bm->bits = NULL;
    bm->nbits = 0;
    bm->nbytes = 0;
}

bool chkdsk_bitmap_get(const chkdsk_bitmap_t *bm, uint64_t idx) {
    if (bm == NULL || bm->bits == NULL || idx >= bm->nbits) {
        return false;
    }
    return (((unsigned)bm->bits[idx >> 3] >> (idx & 7u)) & 1u) != 0;
}

void chkdsk_bitmap_set(chkdsk_bitmap_t *bm, uint64_t idx) {
    if (bm == NULL || bm->bits == NULL || idx >= bm->nbits) {
        return;
    }
    bm->bits[idx >> 3] |= (uint8_t)(1u << (idx & 7u));
}

void chkdsk_bitmap_clear(chkdsk_bitmap_t *bm, uint64_t idx) {
    if (bm == NULL || bm->bits == NULL || idx >= bm->nbits) {
        return;
    }
    bm->bits[idx >> 3] &= (uint8_t)~(1u << (idx & 7u));
}

uint64_t chkdsk_bitmap_count_set(const chkdsk_bitmap_t *bm) {
    if (bm == NULL || bm->bits == NULL || bm->nbits == 0) {
        return 0;
    }
    uint64_t total = 0;
    size_t full_bytes = (size_t)(bm->nbits >> 3);
    for (size_t i = 0; i < full_bytes; i++) {
        uint8_t b = bm->bits[i];
        while (b != 0) {
            b &= (uint8_t)(b - 1u);
            total++;
        }
    }
    uint64_t rem_start = (uint64_t)full_bytes << 3;
    for (uint64_t idx = rem_start; idx < bm->nbits; idx++) {
        if (chkdsk_bitmap_get(bm, idx)) {
            total++;
        }
    }
    return total;
}

/* ==========================================================================
 * Findings & Progress Reporting
 * ========================================================================== */

void chkdsk_add_finding(chkdsk_ctx_t *ctx, int stage, chkdsk_severity_t sev,
                        bool fixed, ntfs_mft_no_t mft_no, const char *fmt, ...) {
    if (ctx == NULL) {
        return;
    }

    char msg[256];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(msg, sizeof(msg), fmt, ap);
    va_end(ap);

    switch (sev) {
    case CHKDSK_SEV_MINOR:
        ctx->minor_issues_found = true;
        if (fixed) {
            ctx->minor_issues_fixed = true;
        }
        break;
    case CHKDSK_SEV_ERROR:
        ctx->errors_found = true;
        if (fixed) {
            ctx->errors_fixed = true;
        } else if (ctx->opts.fix) {
            ctx->unfixable_errors = true;
        }
        break;
    case CHKDSK_SEV_FATAL:
        ctx->errors_found = true;
        ctx->unfixable_errors = true;
        break;
    case CHKDSK_SEV_INFO:
    default:
        break;
    }

    if (ctx->finding_count == ctx->finding_cap) {
        size_t new_cap = (ctx->finding_cap == 0) ? 64u : ctx->finding_cap * 2u;
        chkdsk_finding_t *tmp = (chkdsk_finding_t *)realloc(ctx->findings, new_cap * sizeof(*tmp));
        if (tmp != NULL) {
            ctx->findings = tmp;
            ctx->finding_cap = new_cap;
        }
    }
    if (ctx->finding_count < ctx->finding_cap) {
        chkdsk_finding_t *f = &ctx->findings[ctx->finding_count++];
        f->stage = stage;
        f->severity = sev;
        f->fixed = fixed;
        f->mft_no = mft_no;
        snprintf(f->message, sizeof(f->message), "%s", msg);
    }

    if (!ctx->opts.json_output && !ctx->opts.no_logs) {
        if (sev >= CHKDSK_SEV_ERROR || ctx->opts.verbose || sev == CHKDSK_SEV_MINOR) {
            printf("  %s%s\n", msg, fixed ? " [FIXED]" : "");
        }
    }
}

void chkdsk_report_stage(const chkdsk_ctx_t *ctx, int stage, const char *title) {
    if (ctx == NULL || ctx->opts.json_output || ctx->opts.no_logs) {
        return;
    }
    printf("Stage %d: %s ...\n", stage, title);
    fflush(stdout);
}

void chkdsk_report_progress(const chkdsk_ctx_t *ctx, const char *fmt, ...) {
    if (ctx == NULL || ctx->opts.json_output || ctx->opts.no_logs) {
        return;
    }
    va_list ap;
    va_start(ap, fmt);
    vprintf(fmt, ap);
    va_end(ap);
    printf("\n");
    fflush(stdout);
}

chkdsk_exit_code_t chkdsk_compute_exit_code(const chkdsk_ctx_t *ctx) {
    if (ctx == NULL) {
        return CHKDSK_EXIT_COULD_NOT_CHK;
    }
    if (ctx->unfixable_errors) {
        return CHKDSK_EXIT_COULD_NOT_CHK;
    }
    if (ctx->errors_found) {
        /* Spec §1.4: Remap status 1 -> 3 in read-only mode */
        if (!ctx->opts.fix) {
            return CHKDSK_EXIT_COULD_NOT_CHK;
        }
        return ctx->errors_fixed ? CHKDSK_EXIT_ERRS_FIXED : CHKDSK_EXIT_COULD_NOT_CHK;
    }
    if (ctx->minor_issues_found) {
        return CHKDSK_EXIT_MINOR_ERRS;
    }
    return CHKDSK_EXIT_SUCCESS;
}

static void json_print_escaped(const char *s) {
    putchar('"');
    for (const char *p = s; *p != '\0'; p++) {
        unsigned char c = (unsigned char)*p;
        if (c == '"' || c == '\\') {
            putchar('\\');
            putchar((int)c);
        } else if (c == '\n') {
            fputs("\\n", stdout);
        } else if (c == '\r') {
            fputs("\\r", stdout);
        } else if (c == '\t') {
            fputs("\\t", stdout);
        } else if (c < 0x20u) {
            printf("\\u%04x", (unsigned)c);
        } else {
            putchar((int)c);
        }
    }
    putchar('"');
}

static const char *severity_str(chkdsk_severity_t sev) {
    switch (sev) {
    case CHKDSK_SEV_INFO:  return "info";
    case CHKDSK_SEV_MINOR: return "minor";
    case CHKDSK_SEV_ERROR: return "error";
    case CHKDSK_SEV_FATAL: return "fatal";
    default:               return "unknown";
    }
}

void chkdsk_report_summary(const chkdsk_ctx_t *ctx, chkdsk_exit_code_t exit_code) {
    if (ctx == NULL || ctx->opts.no_logs) {
        return;
    }

    uint64_t total_disk_kb = 0;
    if (ctx->boot.bytes_per_cluster > 0) {
        total_disk_kb = (ctx->boot.total_clusters * (uint64_t)ctx->boot.bytes_per_cluster) / 1024ULL;
    }
    uint64_t used_clusters = 0;
    for (uint64_t c = 0; c < ctx->boot.total_clusters; c++) {
        if (chkdsk_bitmap_get(&ctx->vol_bitmap, c) || chkdsk_bitmap_get(&ctx->bad_bitmap, c)) {
            used_clusters++;
        }
    }
    uint64_t avail_clusters = (ctx->boot.total_clusters > used_clusters)
                            ? (ctx->boot.total_clusters - used_clusters) : 0ULL;
    uint64_t avail_kb = (avail_clusters * (uint64_t)ctx->boot.bytes_per_cluster) / 1024ULL;

    if (ctx->opts.json_output) {
        printf("{\n");
        printf("  \"target\": ");
        json_print_escaped(ctx->opts.target_path ? ctx->opts.target_path : "");
        printf(",\n");
        printf("  \"mode\": \"%s\",\n", ctx->opts.fix ? "fix" : "read-only");
        printf("  \"exit_code\": %d,\n", (int)exit_code);
        printf("  \"errors_found\": %s,\n", ctx->errors_found ? "true" : "false");
        printf("  \"errors_fixed\": %s,\n", ctx->errors_fixed ? "true" : "false");
        printf("  \"minor_issues_found\": %s,\n", ctx->minor_issues_found ? "true" : "false");
        printf("  \"log_replayed\": %s,\n", ctx->log_replayed ? "true" : "false");
        printf("  \"volume\": {\n");
        printf("    \"bytes_per_sector\": %u,\n", (unsigned)ctx->boot.bytes_per_sector);
        printf("    \"bytes_per_cluster\": %u,\n", (unsigned)ctx->boot.bytes_per_cluster);
        printf("    \"total_clusters\": %llu,\n", (unsigned long long)ctx->boot.total_clusters);
        printf("    \"available_clusters\": %llu,\n", (unsigned long long)avail_clusters);
        printf("    \"total_disk_kb\": %llu,\n", (unsigned long long)total_disk_kb);
        printf("    \"available_kb\": %llu,\n", (unsigned long long)avail_kb);
        printf("    \"files_count\": %llu,\n", (unsigned long long)ctx->stat_files_count);
        printf("    \"files_kb\": %llu,\n", (unsigned long long)ctx->stat_files_kb);
        printf("    \"indexes_count\": %llu,\n", (unsigned long long)ctx->stat_indexes_count);
        printf("    \"bad_sectors_kb\": %llu,\n", (unsigned long long)ctx->stat_bad_sectors_kb);
        printf("    \"logfile_kb\": %llu\n", (unsigned long long)ctx->stat_logfile_kb);
        printf("  },\n");
        printf("  \"repairs\": {\n");
        printf("    \"crosslinks_resolved\": %llu,\n", (unsigned long long)ctx->stat_crosslinks_resolved);
        printf("    \"cycles_broken\": %llu,\n", (unsigned long long)ctx->stat_cycles_broken);
        printf("    \"orphans_reconnected\": %llu,\n", (unsigned long long)ctx->stat_orphans_reconnected);
        printf("    \"orphans_found_xxx\": %llu,\n", (unsigned long long)ctx->stat_orphans_found_xxx);
        printf("    \"sd_repaired\": %llu,\n", (unsigned long long)ctx->stat_sd_repaired);
        printf("    \"sd_cleaned\": %llu,\n", (unsigned long long)ctx->stat_sd_cleaned);
        printf("    \"bad_clusters_found\": %llu\n", (unsigned long long)ctx->stat_bad_clusters_found);
        printf("  },\n");
        printf("  \"findings\": [\n");
        for (size_t i = 0; i < ctx->finding_count; i++) {
            const chkdsk_finding_t *f = &ctx->findings[i];
            printf("    {\"stage\": %d, \"severity\": \"%s\", \"fixed\": %s, \"mft_no\": %llu, \"message\": ",
                   f->stage, severity_str(f->severity), f->fixed ? "true" : "false",
                   (unsigned long long)f->mft_no);
            json_print_escaped(f->message);
            printf("}%s\n", (i + 1 < ctx->finding_count) ? "," : "");
        }
        printf("  ]\n");
        printf("}\n");
        return;
    }

    printf("\n");
    if (exit_code == CHKDSK_EXIT_SUCCESS) {
        printf("ntfs-chkdsk has scanned the file system and found no problems.\n");
        printf("No further action is required.\n\n");
    } else if (exit_code == CHKDSK_EXIT_ERRS_FIXED) {
        printf("ntfs-chkdsk has made corrections to the file system.\n");
        printf("No further action is required.\n\n");
    } else if (exit_code == CHKDSK_EXIT_MINOR_ERRS) {
        if (ctx->opts.fix) {
            printf("ntfs-chkdsk has made minor cleanup corrections to the file system.\n\n");
        } else {
            printf("ntfs-chkdsk found minor inconsistencies; run with /F (or -f / --fix) to clean up.\n\n");
        }
    } else {
        if (!ctx->opts.fix && ctx->errors_found) {
            printf("Errors found. ntfs-chkdsk cannot continue in read-only mode.\n");
            printf("Run with /F (or -f / --fix) to repair the volume.\n\n");
        } else {
            printf("ntfs-chkdsk encountered errors that could not be fixed.\n\n");
        }
    }

    if (ctx->boot.bytes_per_cluster > 0) {
        printf("%12llu KB total disk space.\n", (unsigned long long)total_disk_kb);
        printf("%12llu KB in %llu files.\n",
               (unsigned long long)ctx->stat_files_kb,
               (unsigned long long)ctx->stat_files_count);
        printf("%12llu KB in %llu indexes.\n",
               (unsigned long long)ctx->stat_indexes_kb,
               (unsigned long long)ctx->stat_indexes_count);
        printf("%12llu KB in bad sectors.\n", (unsigned long long)ctx->stat_bad_sectors_kb);
        printf("%12llu KB in use by the system.\n", (unsigned long long)ctx->stat_system_kb);
        printf("%12llu KB occupied by the log file.\n", (unsigned long long)ctx->stat_logfile_kb);
        printf("%12llu KB available on disk.\n\n", (unsigned long long)avail_kb);
        printf("%12u bytes in each allocation unit.\n", (unsigned)ctx->boot.bytes_per_cluster);
        printf("%12llu total allocation units on disk.\n", (unsigned long long)ctx->boot.total_clusters);
        printf("%12llu allocation units available on disk.\n", (unsigned long long)avail_clusters);
    }
}
