#include "chkdsk.h"

#include <ctype.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int ascii_casecmp(const char *a, const char *b) {
    while (*a != '\0' && *b != '\0') {
        unsigned char ca = (unsigned char)tolower((unsigned char)*a);
        unsigned char cb = (unsigned char)tolower((unsigned char)*b);
        if (ca != cb) {
            return (int)ca - (int)cb;
        }
        a++;
        b++;
    }
    return (int)(unsigned char)tolower((unsigned char)*a)
         - (int)(unsigned char)tolower((unsigned char)*b);
}

static int ascii_ncasecmp(const char *a, const char *b, size_t n) {
    for (size_t i = 0; i < n; i++) {
        unsigned char ca = (unsigned char)tolower((unsigned char)a[i]);
        unsigned char cb = (unsigned char)tolower((unsigned char)b[i]);
        if (ca != cb || ca == '\0') {
            return (int)ca - (int)cb;
        }
    }
    return 0;
}

static bool parse_u64_strict(const char *s, uint64_t *out) {
    if (s == NULL || *s == '\0') {
        return false;
    }
    for (const char *p = s; *p != '\0'; p++) {
        if (!isdigit((unsigned char)*p)) {
            return false;
        }
    }
    errno = 0;
    char *end = NULL;
    unsigned long long val = strtoull(s, &end, 10);
    if (errno != 0 || end == s || *end != '\0') {
        return false;
    }
    *out = (uint64_t)val;
    return true;
}

void chkdsk_print_version(void) {
    printf("ntfs-chkdsk 1.0.0 (NTFS-FUSE2 clean-room NTFS v3.1 verification & repair utility)\n");
}

void chkdsk_print_usage(void) {
    printf(
        "Usage:\n"
        "  ntfs-chkdsk <device-or-image> [OPTIONS]\n"
        "  ntfs-chkdsk --rollback=<undo-log> <device-or-image>\n"
        "  ntfs-chkdsk --undo <undo-log> <device-or-image>\n\n"
        "Repair & Verification Options (Windows /SWITCH and Linux equivalents):\n"
        "  /F, -f, --fix                  Fix errors on the disk (default is read-only dry-run)\n"
        "  -a, -p, -y                     fsck(8) compatibility: automatically fix errors (same as /F)\n"
        "  -T, -C [fd]                    fsck(8) compatibility: title/progress flags (accepted)\n"
        "  /R, -r, --recover              Locate bad sectors & recover readable info (implies /F unless /scan)\n"
        "  /X, -x, --force-dismount       Force volume dismount before checking (implies /F)\n"
        "  /V, -v, --verbose              Display detailed cleanup and diagnostic messages\n"
        "  /I, -i, --quick-index          Less vigorous Stage 2 index check\n"
        "  /I:<0..50>, --index-passes=<N> Split Stage 2 index check into N memory-bounded passes\n"
        "  /C, -c, --skip-cycles          Skip directory cycle detection in Stage 2\n"
        "  /L, -l, --log-size             Display current and default $LogFile size (KiB)\n"
        "  /L:<KiB>, --log-size=<KiB>     Resize $LogFile (1..4194303 KiB, requires /F)\n"
        "  /B, -b, --recheck-bad          Re-evaluate bad clusters on the volume (implies /R, /F)\n"
        "  /scan, --scan                  Run online-style read-only scan\n"
        "  /forceofflinefix               Queue all defects for offline /spotfix (requires /scan)\n"
        "  /perf                          Use maximum resources during /scan (requires /scan)\n"
        "  /spotfix, --spotfix            Offline targeted repair (implies /F)\n"
        "  /sdcleanup, --sdcleanup        Garbage-collect unused security descriptors (implies /F)\n"
        "  /offlinescanandfix             Force full offline scan and fix (implies /F, /X)\n"
        "  /verify, --verify-only         Verify queued corruptions in read-only mode\n"
        "  /nologs, --no-logs             Suppress event/report log output\n"
        "  -n, --dry-run                  Explicit read-only check (zero bytes modified)\n"
        "  --undo-log=<file>              Record pre-image sectors with CRC32C for atomic rollback\n"
        "  --rollback=<file>              Restore target device/image from an undo log\n"
        "  --replay-log / --no-replay-log Control pre-flight $LogFile replay (default: auto)\n"
        "  --json                         Emit machine-readable JSON summary\n"
        "  -h, --help, /?                 Show this help message\n"
        "  --version                      Show version information\n\n"
        "Exit Codes:\n"
        "  0  No errors found\n"
        "  1  Errors found and fixed (/F mode)\n"
        "  2  Minor cleanup performed or skipped\n"
        "  3  Could not check, unfixable errors, invalid options, or errors found in read-only mode\n"
    );
}

/*
 * Check whether an argument starting with '/' is a known Windows chkdsk switch
 * (as opposed to a Linux path like /dev/sda1 or /tmp/disk.img).
 */
static bool is_windows_switch(const char *arg) {
    if (arg[0] != '/' || arg[1] == '\0') {
        return false;
    }
    if (arg[2] == '\0') {
        char c = (char)tolower((unsigned char)arg[1]);
        return (c == 'f' || c == 'r' || c == 'x' || c == 'v' ||
                c == 'i' || c == 'c' || c == 'l' || c == 'b' || c == '?');
    }
    if (ascii_ncasecmp(arg, "/i:", 3) == 0 || ascii_ncasecmp(arg, "/l:", 3) == 0) {
        return true;
    }
    static const char *const k_win_switches[] = {
        "/scan",
        "/forceofflinefix",
        "/perf",
        "/spotfix",
        "/sdcleanup",
        "/offlinescanandfix",
        "/verify",
        "/nologs",
        "/freeorphanedchains",
        "/markclean"
    };
    for (size_t i = 0; i < sizeof(k_win_switches) / sizeof(k_win_switches[0]); i++) {
        if (ascii_casecmp(arg, k_win_switches[i]) == 0) {
            return true;
        }
    }
    return false;
}

int chkdsk_parse_cli(int argc, char *argv[], chkdsk_opts_t *opts) {
    memset(opts, 0, sizeof(*opts));
    opts->replay_mode = CHKDSK_REPLAY_AUTO;

    bool fat_freeorphaned = false;
    bool fat_markclean = false;

    for (int i = 1; i < argc; i++) {
        const char *arg = argv[i];

        if (is_windows_switch(arg)) {
            if (ascii_casecmp(arg, "/?") == 0) {
                opts->show_help = true;
                return CHKDSK_EXIT_SUCCESS;
            } else if (ascii_casecmp(arg, "/f") == 0) {
                opts->fix = true;
                opts->explicit_fix = true;
            } else if (ascii_casecmp(arg, "/r") == 0) {
                opts->recover = true;
            } else if (ascii_casecmp(arg, "/x") == 0) {
                opts->force_dismount = true;
            } else if (ascii_casecmp(arg, "/v") == 0) {
                opts->verbose = true;
            } else if (ascii_casecmp(arg, "/i") == 0) {
                opts->quick_index = true;
            } else if (ascii_ncasecmp(arg, "/i:", 3) == 0) {
                uint64_t val = 0;
                if (!parse_u64_strict(arg + 3, &val) || val > 50u) {
                    fprintf(stderr, "Error: Invalid /I:<passes> value '%s' (must be 0..50).\n", arg + 3);
                    return CHKDSK_EXIT_COULD_NOT_CHK;
                }
                opts->has_index_passes = true;
                opts->index_passes = (uint32_t)val;
            } else if (ascii_casecmp(arg, "/c") == 0) {
                opts->skip_cycles = true;
            } else if (ascii_casecmp(arg, "/l") == 0) {
                opts->show_log_size = true;
            } else if (ascii_ncasecmp(arg, "/l:", 3) == 0) {
                uint64_t val = 0;
                if (!parse_u64_strict(arg + 3, &val) || val < 1u || val > 4194303u) {
                    fprintf(stderr, "Error: Invalid /L:<size> value '%s' (must be 1..4194303 KiB).\n", arg + 3);
                    return CHKDSK_EXIT_COULD_NOT_CHK;
                }
                opts->has_log_size = true;
                opts->log_size_kib = val;
            } else if (ascii_casecmp(arg, "/b") == 0) {
                opts->recheck_bad = true;
            } else if (ascii_casecmp(arg, "/scan") == 0) {
                opts->scan = true;
            } else if (ascii_casecmp(arg, "/forceofflinefix") == 0) {
                opts->force_offline_fix = true;
            } else if (ascii_casecmp(arg, "/perf") == 0) {
                opts->perf = true;
            } else if (ascii_casecmp(arg, "/spotfix") == 0) {
                opts->spotfix = true;
            } else if (ascii_casecmp(arg, "/sdcleanup") == 0) {
                opts->sdcleanup = true;
            } else if (ascii_casecmp(arg, "/offlinescanandfix") == 0) {
                opts->offline_scan_and_fix = true;
            } else if (ascii_casecmp(arg, "/verify") == 0) {
                opts->verify_only = true;
            } else if (ascii_casecmp(arg, "/nologs") == 0) {
                opts->no_logs = true;
            } else if (ascii_casecmp(arg, "/freeorphanedchains") == 0) {
                fat_freeorphaned = true;
            } else if (ascii_casecmp(arg, "/markclean") == 0) {
                fat_markclean = true;
            }
            continue;
        }

        if (arg[0] == '-' && arg[1] == '-') {
            if (strcmp(arg, "--help") == 0) {
                opts->show_help = true;
                return CHKDSK_EXIT_SUCCESS;
            } else if (strcmp(arg, "--version") == 0) {
                opts->show_version = true;
                return CHKDSK_EXIT_SUCCESS;
            } else if (strcmp(arg, "--fix") == 0) {
                opts->fix = true;
                opts->explicit_fix = true;
            } else if (strcmp(arg, "--recover") == 0) {
                opts->recover = true;
            } else if (strcmp(arg, "--force-dismount") == 0) {
                opts->force_dismount = true;
            } else if (strcmp(arg, "--verbose") == 0) {
                opts->verbose = true;
            } else if (strcmp(arg, "--quick-index") == 0) {
                opts->quick_index = true;
            } else if (strncmp(arg, "--index-passes=", 15) == 0) {
                uint64_t val = 0;
                if (!parse_u64_strict(arg + 15, &val) || val > 50u) {
                    fprintf(stderr, "Error: Invalid --index-passes value '%s' (must be 0..50).\n", arg + 15);
                    return CHKDSK_EXIT_COULD_NOT_CHK;
                }
                opts->has_index_passes = true;
                opts->index_passes = (uint32_t)val;
            } else if (strcmp(arg, "--skip-cycles") == 0) {
                opts->skip_cycles = true;
            } else if (strcmp(arg, "--log-size") == 0) {
                opts->show_log_size = true;
            } else if (strncmp(arg, "--log-size=", 11) == 0) {
                uint64_t val = 0;
                if (!parse_u64_strict(arg + 11, &val) || val < 1u || val > 4194303u) {
                    fprintf(stderr, "Error: Invalid --log-size value '%s' (must be 1..4194303 KiB).\n", arg + 11);
                    return CHKDSK_EXIT_COULD_NOT_CHK;
                }
                opts->has_log_size = true;
                opts->log_size_kib = val;
            } else if (strcmp(arg, "--recheck-bad") == 0) {
                opts->recheck_bad = true;
            } else if (strcmp(arg, "--scan") == 0) {
                opts->scan = true;
            } else if (strcmp(arg, "--force-offline-fix") == 0) {
                opts->force_offline_fix = true;
            } else if (strcmp(arg, "--perf") == 0) {
                opts->perf = true;
            } else if (strcmp(arg, "--spotfix") == 0) {
                opts->spotfix = true;
            } else if (strcmp(arg, "--sdcleanup") == 0) {
                opts->sdcleanup = true;
            } else if (strcmp(arg, "--offline-scan-and-fix") == 0) {
                opts->offline_scan_and_fix = true;
            } else if (strcmp(arg, "--verify-only") == 0) {
                opts->verify_only = true;
            } else if (strcmp(arg, "--no-logs") == 0) {
                opts->no_logs = true;
            } else if (strcmp(arg, "--dry-run") == 0) {
                opts->dry_run = true;
            } else if (strcmp(arg, "--replay-log") == 0) {
                opts->replay_mode = CHKDSK_REPLAY_YES;
            } else if (strcmp(arg, "--no-replay-log") == 0) {
                opts->replay_mode = CHKDSK_REPLAY_NO;
            } else if (strcmp(arg, "--json") == 0) {
                opts->json_output = true;
            } else if (strncmp(arg, "--undo-log=", 11) == 0) {
                opts->undo_log_path = arg + 11;
            } else if (strcmp(arg, "--undo-log") == 0) {
                if (i + 1 >= argc) {
                    fprintf(stderr, "Error: --undo-log requires a file path.\n");
                    return CHKDSK_EXIT_COULD_NOT_CHK;
                }
                opts->undo_log_path = argv[++i];
            } else if (strncmp(arg, "--rollback=", 11) == 0) {
                opts->rollback_path = arg + 11;
            } else if (strcmp(arg, "--rollback") == 0 || strcmp(arg, "--undo") == 0) {
                if (i + 1 >= argc) {
                    fprintf(stderr, "Error: %s requires an undo log file path.\n", arg);
                    return CHKDSK_EXIT_COULD_NOT_CHK;
                }
                opts->rollback_path = argv[++i];
            } else {
                fprintf(stderr, "Error: Unknown option '%s'.\n", arg);
                return CHKDSK_EXIT_COULD_NOT_CHK;
            }
            continue;
        }

        if (arg[0] == '-' && arg[1] != '\0') {
            for (size_t j = 1; arg[j] != '\0'; j++) {
                switch (arg[j]) {
                case 'h':
                    opts->show_help = true;
                    return CHKDSK_EXIT_SUCCESS;
                case 'f':
                case 'a':
                case 'p':
                case 'y':
                    opts->fix = true;
                    opts->explicit_fix = true;
                    break;
                case 'T':
                    /* fsck(8) compatibility: suppress title/banner */
                    break;
                case 'C': {
                    /* fsck(8) compatibility: optional progress fd (-C, -C <fd>, -C<fd>) */
                    uint64_t fd_val = 0;
                    if (arg[j + 1] != '\0') {
                        if (parse_u64_strict(arg + j + 1, &fd_val)) {
                            j = strlen(arg) - 1u;
                        }
                    } else if (i + 1 < argc && parse_u64_strict(argv[i + 1], &fd_val)) {
                        i++;
                    }
                    break;
                }
                case 'r':
                    opts->recover = true;
                    break;
                case 'x':
                    opts->force_dismount = true;
                    break;
                case 'v':
                    opts->verbose = true;
                    break;
                case 'i':
                    opts->quick_index = true;
                    break;
                case 'c':
                    opts->skip_cycles = true;
                    break;
                case 'b':
                    opts->recheck_bad = true;
                    break;
                case 'n':
                    opts->dry_run = true;
                    break;
                case 'l': {
                    uint64_t val = 0;
                    if (arg[j + 1] == '\0' && i + 1 < argc && parse_u64_strict(argv[i + 1], &val)) {
                        if (val < 1u || val > 4194303u) {
                            fprintf(stderr, "Error: Invalid -l size '%s' (must be 1..4194303 KiB).\n", argv[i + 1]);
                            return CHKDSK_EXIT_COULD_NOT_CHK;
                        }
                        opts->has_log_size = true;
                        opts->log_size_kib = val;
                        i++;
                    } else {
                        opts->show_log_size = true;
                    }
                    break;
                }
                default:
                    fprintf(stderr, "Error: Unknown option '-%c'.\n", arg[j]);
                    return CHKDSK_EXIT_COULD_NOT_CHK;
                }
            }
            continue;
        }

        /* Positional target device/image path */
        if (opts->target_path == NULL) {
            opts->target_path = arg;
        } else {
            fprintf(stderr, "Error: Unexpected extra argument '%s'.\n", arg);
            return CHKDSK_EXIT_COULD_NOT_CHK;
        }
    }

    /* Rule 11: Reject FAT-only switches on NTFS */
    if (fat_freeorphaned) {
        fprintf(stderr, "Error: /freeorphanedchains is valid only on FAT/FAT32/exFAT volumes, not NTFS.\n");
        return CHKDSK_EXIT_COULD_NOT_CHK;
    }
    if (fat_markclean) {
        fprintf(stderr, "Error: /markclean is valid only on FAT/FAT32/exFAT volumes, not NTFS.\n");
        return CHKDSK_EXIT_COULD_NOT_CHK;
    }

    if (opts->target_path == NULL) {
        fprintf(stderr, "Error: Missing target device or image path.\n");
        return CHKDSK_EXIT_COULD_NOT_CHK;
    }

    /* Rollback mode does not run normal switch matrix */
    if (opts->rollback_path != NULL) {
        return CHKDSK_EXIT_SUCCESS;
    }

    /* Rule 12: --dry-run (-n) mutually exclusive with repair switches */
    if (opts->dry_run &&
        (opts->explicit_fix || opts->recover || opts->recheck_bad ||
         opts->spotfix || opts->sdcleanup || opts->offline_scan_and_fix ||
         opts->force_dismount)) {
        fprintf(stderr, "Error: --dry-run (-n) cannot be combined with repair switches.\n");
        return CHKDSK_EXIT_COULD_NOT_CHK;
    }

    /* Apply Windows switch implications */
    if (opts->recheck_bad) {
        opts->recover = true;
        opts->fix = true;
    }
    if (opts->recover && !opts->scan) {
        opts->fix = true;
    }
    if (opts->force_dismount) {
        opts->fix = true;
    }
    if (opts->spotfix) {
        opts->fix = true;
    }
    if (opts->sdcleanup) {
        opts->fix = true;
    }
    if (opts->offline_scan_and_fix) {
        opts->fix = true;
        opts->force_dismount = true;
    }

    /* Rule 2: Bare /L cannot be combined with /F */
    if (opts->show_log_size && opts->fix) {
        fprintf(stderr, "Error: Bare /L cannot be combined with /F; specify /L:<size> to resize.\n");
        return CHKDSK_EXIT_COULD_NOT_CHK;
    }
    if (opts->show_log_size && opts->has_log_size) {
        fprintf(stderr, "Error: /L and /L:<size> cannot be combined.\n");
        return CHKDSK_EXIT_COULD_NOT_CHK;
    }

    /* Rule 4: /I and /I:<passes> mutually exclusive */
    if (opts->quick_index && opts->has_index_passes) {
        fprintf(stderr, "Error: /I and /I:<passes> cannot be specified together.\n");
        return CHKDSK_EXIT_COULD_NOT_CHK;
    }

    /* Rule 6: /scan and /spotfix mutually exclusive */
    if (opts->scan && opts->spotfix) {
        fprintf(stderr, "Error: /scan and /spotfix are mutually exclusive.\n");
        return CHKDSK_EXIT_COULD_NOT_CHK;
    }

    /* Rule 7: /verify mutually exclusive with /F, /scan, /spotfix */
    if (opts->verify_only && (opts->fix || opts->scan || opts->spotfix)) {
        fprintf(stderr, "Error: /verify cannot be combined with /F, /scan, or /spotfix.\n");
        return CHKDSK_EXIT_COULD_NOT_CHK;
    }

    /* Rule 8 & 9: /perf and /forceofflinefix require /scan */
    if (opts->perf && !opts->scan) {
        fprintf(stderr, "Error: /perf is valid only with /scan.\n");
        return CHKDSK_EXIT_COULD_NOT_CHK;
    }
    if (opts->force_offline_fix && !opts->scan) {
        fprintf(stderr, "Error: /forceofflinefix is valid only with /scan.\n");
        return CHKDSK_EXIT_COULD_NOT_CHK;
    }

    /* Rule 10: /sdcleanup cannot be combined with /R, /B, /I, /I:<passes>, or /C */
    if (opts->sdcleanup &&
        (opts->recover || opts->recheck_bad || opts->quick_index ||
         opts->has_index_passes || opts->skip_cycles)) {
        fprintf(stderr, "Error: /sdcleanup cannot be combined with /R, /B, /I, or /C.\n");
        return CHKDSK_EXIT_COULD_NOT_CHK;
    }

    return CHKDSK_EXIT_SUCCESS;
}
