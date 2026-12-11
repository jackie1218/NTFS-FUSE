#define _POSIX_C_SOURCE 200809L

#include "chkdsk.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>

static ntfs_err_t check_mount_safety(chkdsk_ctx_t *ctx) {
    struct stat st_target;
    if (stat(ctx->opts.target_path, &st_target) != 0) {
        fprintf(stderr, "Error: Cannot stat '%s': %s\n", ctx->opts.target_path, strerror(errno));
        return NTFS_ERR_IO;
    }

    FILE *fp = fopen("/proc/self/mounts", "r");
    if (fp == NULL) {
        return NTFS_OK;
    }

    char line[1024];
    bool is_mounted = false;
    bool is_mounted_rw = false;
    char mountpoint[512];
    mountpoint[0] = '\0';

    while (fgets(line, sizeof(line), fp) != NULL) {
        char dev[512];
        char mnt[512];
        char fstype[64];
        char opts[256];
        if (sscanf(line, "%511s %511s %63s %255s", dev, mnt, fstype, opts) < 4) {
            continue;
        }
        struct stat st_dev;
        if (stat(dev, &st_dev) != 0) {
            continue;
        }
        bool match = false;
        if (S_ISBLK(st_target.st_mode) && S_ISBLK(st_dev.st_mode)) {
            match = (st_target.st_rdev == st_dev.st_rdev);
        } else if (S_ISREG(st_target.st_mode) && S_ISREG(st_dev.st_mode)) {
            match = (st_target.st_dev == st_dev.st_dev && st_target.st_ino == st_dev.st_ino);
        }
        if (match) {
            is_mounted = true;
            snprintf(mountpoint, sizeof(mountpoint), "%s", mnt);
            if (strncmp(opts, "rw", 2) == 0 || strstr(opts, ",rw") != NULL) {
                is_mounted_rw = true;
            }
            break;
        }
    }
    fclose(fp);

    if (!is_mounted) {
        return NTFS_OK;
    }

    if (ctx->opts.fix) {
        if (!ctx->opts.force_dismount) {
            fprintf(stderr, "Error: Volume '%s' is currently mounted at '%s'.\n"
                            "Unmount it first or specify /X (--force-dismount).\n",
                    ctx->opts.target_path, mountpoint);
            return NTFS_ERR_BUSY;
        }
        if (umount2(mountpoint, 0) != 0) {
            fprintf(stderr, "Error: Cannot dismount '%s' at '%s': %s\n",
                    ctx->opts.target_path, mountpoint, strerror(errno));
            return NTFS_ERR_BUSY;
        }
        chkdsk_report_progress(ctx, "Volume dismounted from %s.", mountpoint);
    } else if (is_mounted_rw) {
        ctx->mounted_rw_warning = true;
        chkdsk_add_finding(ctx, 0, CHKDSK_SEV_INFO, false, 0,
                           "WARNING: Volume is mounted read-write at %s; read-only scan may see transient inconsistencies.",
                           mountpoint);
    }

    return NTFS_OK;
}

static ntfs_err_t verify_and_recover_boot(chkdsk_ctx_t *ctx) {
    uint8_t sec0[4096];
    uint8_t backup_buf[4096];
    memset(sec0, 0, sizeof(sec0));
    memset(backup_buf, 0, sizeof(backup_buf));

    size_t read_len = (ctx->device_size < sizeof(sec0)) ? (size_t)ctx->device_size : sizeof(sec0);
    if (read_len < NTFS_BOOT_SECTOR_MIN_SIZE) {
        chkdsk_add_finding(ctx, 0, CHKDSK_SEV_FATAL, false, NTFS_MFT_BOOT,
                           "Device/image size (%llu bytes) is smaller than a boot sector.",
                           (unsigned long long)ctx->device_size);
        return NTFS_ERR_BAD_BOOT;
    }

    bool primary_ok = false;
    ntfs_err_t err = ntfs_io_pread(ctx->raw_io, sec0, read_len, 0);
    if (err == NTFS_OK) {
        err = ntfs_boot_parse(sec0, read_len, ctx->device_size, &ctx->boot);
        if (err == NTFS_OK) {
            primary_ok = true;
        }
    }

    bool backup_ok = false;
    ntfs_boot_t backup_boot;
    memset(&backup_boot, 0, sizeof(backup_boot));
    uint64_t backup_off = 0;

    if (!primary_ok) {
        /* Try standard backup locations: last sector (512 or device_sector_size) and legacy mid-volume */
        uint64_t candidates[5];
        size_t ncand = 0;
        uint32_t ssz = (ctx->device_sector_size >= 512u) ? ctx->device_sector_size : 512u;
        if (ctx->device_size >= ssz) {
            candidates[ncand++] = ctx->device_size - ssz;
        }
        if (ssz != 512u && ctx->device_size >= 512u) {
            candidates[ncand++] = ctx->device_size - 512u;
        }
        if (ssz != 4096u && ctx->device_size >= 4096u) {
            candidates[ncand++] = ctx->device_size - 4096u;
        }
        if (ctx->device_size >= 1024u) {
            candidates[ncand++] = (ctx->device_size / 2ULL) & ~((uint64_t)ssz - 1ULL);
        }

        for (size_t c = 0; c < ncand; c++) {
            size_t blen = (ctx->device_size - candidates[c] < sizeof(backup_buf))
                        ? (size_t)(ctx->device_size - candidates[c]) : sizeof(backup_buf);
            if (blen < NTFS_BOOT_SECTOR_MIN_SIZE) {
                continue;
            }
            if (ntfs_io_pread(ctx->raw_io, backup_buf, blen, candidates[c]) == NTFS_OK &&
                ntfs_boot_parse(backup_buf, blen, ctx->device_size, &backup_boot) == NTFS_OK) {
                backup_ok = true;
                backup_off = candidates[c];
                break;
            }
        }

        if (!backup_ok) {
            chkdsk_add_finding(ctx, 0, CHKDSK_SEV_FATAL, false, NTFS_MFT_BOOT,
                               "Primary and backup NTFS boot sectors are both corrupt or unreadable.");
            return NTFS_ERR_BAD_BOOT;
        }

        ctx->boot = backup_boot;
        ctx->used_backup_boot = true;
    }

    /* Set up undo log (RW) or COW overlay (RO) now that we have valid volume geometry */
    if (ctx->opts.fix && ctx->opts.undo_log_path != NULL) {
        err = chkdsk_undo_create(ctx->opts.undo_log_path, ctx->opts.target_path,
                                 &ctx->boot, &ctx->undo);
        if (err != NTFS_OK) {
            return err;
        }
        err = chkdsk_undo_wrap_io(ctx->raw_io, ctx->undo, &ctx->undo_io);
        if (err != NTFS_OK) {
            return err;
        }
        ctx->active_io = ctx->undo_io;
    } else if (!ctx->opts.fix && ctx->opts.replay_mode != CHKDSK_REPLAY_NO) {
        err = ntfs_io_open_cow_overlay(ctx->raw_io, 4096u, &ctx->overlay_io);
        if (err == NTFS_OK) {
            ctx->active_io = ctx->overlay_io;
        } else {
            ctx->active_io = ctx->raw_io;
        }
    } else {
        ctx->active_io = ctx->raw_io;
    }

    if (!primary_ok) {
        /* Restore Sector 0 from backup */
        bool repaired = false;
        if (ctx->opts.fix) {
            size_t sec_sz = ctx->boot.bytes_per_sector;
            err = ntfs_io_pwrite(ctx->active_io, backup_buf, sec_sz, 0);
            if (err == NTFS_OK) {
                (void)ntfs_io_sync(ctx->active_io);
                repaired = true;
            } else {
                chkdsk_add_finding(ctx, 0, CHKDSK_SEV_FATAL, false, NTFS_MFT_BOOT,
                                   "Failed to restore primary boot sector from backup: %s",
                                   ntfs_strerror(err));
                return err;
            }
        } else if (ctx->overlay_io != NULL) {
            /* Populate COW overlay so read-only checks can continue */
            (void)ntfs_io_pwrite(ctx->overlay_io, backup_buf, ctx->boot.bytes_per_sector, 0);
        }
        chkdsk_add_finding(ctx, 0, CHKDSK_SEV_ERROR, repaired, NTFS_MFT_BOOT,
                           "Primary boot sector was corrupt; %s from backup at offset %llu.",
                           repaired ? "restored" : "valid backup found",
                           (unsigned long long)backup_off);
    } else {
        /* Primary boot sector is valid: verify backup boot sector matches */
        uint64_t boff = ctx->boot.backup_boot_offset;
        size_t sec_sz = ctx->boot.bytes_per_sector;
        if (boff + sec_sz <= ctx->device_size) {
            if (ntfs_io_pread(ctx->raw_io, backup_buf, sec_sz, boff) != NTFS_OK ||
                memcmp(sec0, backup_buf, sec_sz) != 0) {
                bool repaired = false;
                if (ctx->opts.fix) {
                    if (ntfs_io_pwrite(ctx->active_io, sec0, sec_sz, boff) == NTFS_OK) {
                        repaired = true;
                    }
                }
                chkdsk_add_finding(ctx, 0, CHKDSK_SEV_ERROR, repaired, NTFS_MFT_BOOT,
                                   "Backup boot sector at offset %llu differs from primary boot sector.",
                                   (unsigned long long)boff);
            }
        }
    }

    return NTFS_OK;
}

static bool raw_frs_is_valid(const uint8_t *raw, size_t frs_size) {
    if (frs_size < NTFS_MFT_HDR_MIN_SIZE || ntfs_le32(raw) != NTFS_MFT_MAGIC_FILE) {
        return false;
    }
    uint8_t *tmp = (uint8_t *)malloc(frs_size);
    if (tmp == NULL) {
        return false;
    }
    memcpy(tmp, raw, frs_size);
    ntfs_err_t err = ntfs_usa_unfixup(tmp, frs_size, NTFS_MFT_HDR_MIN_SIZE, NULL);
    free(tmp);
    return (err == NTFS_OK);
}

static ntfs_err_t verify_mft_vs_mftmirr_preflight(chkdsk_ctx_t *ctx) {
    uint32_t frs_size = ctx->boot.mft_record_size;
    uint32_t count = ctx->boot.mftmirr_records;
    if (count < 4u) {
        count = 4u;
    }

    uint64_t mft_off = 0;
    uint64_t mirr_off = 0;
    if (!ntfs_mul_u64(ctx->boot.mft_lcn, ctx->boot.bytes_per_cluster, &mft_off) ||
        !ntfs_mul_u64(ctx->boot.mftmirr_lcn, ctx->boot.bytes_per_cluster, &mirr_off)) {
        return NTFS_ERR_OVERFLOW;
    }

    uint8_t *mft_rec = (uint8_t *)malloc(frs_size);
    uint8_t *mirr_rec = (uint8_t *)malloc(frs_size);
    if (mft_rec == NULL || mirr_rec == NULL) {
        free(mft_rec);
        free(mirr_rec);
        return NTFS_ERR_NOMEM;
    }

    for (uint32_t r = 0; r < count; r++) {
        uint64_t off_mft = mft_off + (uint64_t)r * frs_size;
        uint64_t off_mirr = mirr_off + (uint64_t)r * frs_size;

        bool mft_read_ok = (ntfs_io_pread(ctx->active_io, mft_rec, frs_size, off_mft) == NTFS_OK);
        bool mirr_read_ok = (ntfs_io_pread(ctx->active_io, mirr_rec, frs_size, off_mirr) == NTFS_OK);

        bool mft_valid = mft_read_ok && raw_frs_is_valid(mft_rec, frs_size);
        bool mirr_valid = mirr_read_ok && raw_frs_is_valid(mirr_rec, frs_size);

        if (!mft_valid && mirr_valid) {
            bool fixed = false;
            if (ctx->opts.fix) {
                if (ntfs_io_pwrite(ctx->active_io, mirr_rec, frs_size, off_mft) == NTFS_OK) {
                    fixed = true;
                }
            } else if (ctx->overlay_io != NULL) {
                (void)ntfs_io_pwrite(ctx->overlay_io, mirr_rec, frs_size, off_mft);
            }
            chkdsk_add_finding(ctx, 0, CHKDSK_SEV_ERROR, fixed, r,
                               "$MFT record %u is corrupt; %s from $MFTMirr.",
                               (unsigned)r, fixed ? "restored" : "valid mirror available");
        } else if (!mft_valid && !mirr_valid && r == 0) {
            chkdsk_add_finding(ctx, 0, CHKDSK_SEV_FATAL, false, 0,
                               "Both $MFT record 0 and $MFTMirr record 0 are corrupt.");
            free(mft_rec);
            free(mirr_rec);
            return NTFS_ERR_CORRUPT;
        } else if (mft_valid && (!mirr_valid || memcmp(mft_rec, mirr_rec, frs_size) != 0)) {
            bool fixed = false;
            if (ctx->opts.fix) {
                if (ntfs_io_pwrite(ctx->active_io, mft_rec, frs_size, off_mirr) == NTFS_OK) {
                    fixed = true;
                }
            }
            chkdsk_add_finding(ctx, 0, CHKDSK_SEV_ERROR, fixed, NTFS_MFT_MFTMIRR,
                               "$MFTMirr record %u does not match $MFT.", (unsigned)r);
        }
    }

    free(mft_rec);
    free(mirr_rec);
    return NTFS_OK;
}

static ntfs_err_t update_volume_flags(chkdsk_ctx_t *ctx, uint16_t set_bits, uint16_t clear_bits) {
    if (!ctx->opts.fix || ctx->vol == NULL) {
        return NTFS_OK;
    }
    uint32_t frs_size = ctx->boot.mft_record_size;
    uint8_t *frs = (uint8_t *)malloc(frs_size);
    if (frs == NULL) {
        return NTFS_ERR_NOMEM;
    }
    ntfs_err_t err = ntfs_mft_read_record(ctx->vol, NTFS_MFT_VOLUME, frs);
    if (err != NTFS_OK) {
        free(frs);
        return err;
    }

    ntfs_attr_hdr_t ah;
    size_t aoff = 0;
    err = ntfs_frs_find_attr(frs, frs_size, NTFS_AT_VOLUME_INFORMATION, NULL, 0, &ah, &aoff);
    if (err != NTFS_OK || ah.non_resident || ah.value_length < 12u ||
        !ntfs_range_ok(aoff + ah.value_offset, 12u, frs_size)) {
        free(frs);
        return NTFS_ERR_CORRUPT;
    }

    ntfs_vol_info_t vi;
    err = ntfs_vol_info_parse(frs + aoff + ah.value_offset, ah.value_length, &vi);
    if (err != NTFS_OK) {
        free(frs);
        return err;
    }
    vi.flags = (uint16_t)((vi.flags | set_bits) & (uint16_t)(~clear_bits));
    err = ntfs_vol_info_serialize(&vi, frs + aoff + ah.value_offset, ah.value_length);
    if (err == NTFS_OK) {
        err = ntfs_mft_write_record(ctx->vol, NTFS_MFT_VOLUME, frs);
        if (err == NTFS_OK) {
            ctx->vol->vol_info = vi;
            (void)ntfs_io_sync(ctx->active_io);
        }
    }
    free(frs);
    return err;
}

static ntfs_err_t verify_core_system_files(chkdsk_ctx_t *ctx) {
    /* Verify $Boot (FRS 7) starts at LCN 0 and spans >= 8192 bytes */
    ntfs_attr_handle_t boot_data;
    if (ntfs_attr_open(ctx->vol, NTFS_MFT_BOOT, NTFS_AT_DATA, NULL, 0, &boot_data) == NTFS_OK) {
        ntfs_lcn_t lcn0 = NTFS_LCN_HOLE;
        uint64_t contig = 0;
        if (!boot_data.non_resident ||
            ntfs_runlist_vcn_to_lcn(&boot_data.runlist, 0, &lcn0, &contig) != NTFS_OK ||
            lcn0 != 0 || boot_data.data_size < 8192ULL) {
            chkdsk_add_finding(ctx, 0, CHKDSK_SEV_ERROR, false, NTFS_MFT_BOOT,
                               "$Boot $DATA attribute does not start at LCN 0 or is smaller than 8192 bytes.");
        }
        ntfs_attr_close(&boot_data);
    }

    /* Verify $AttrDef (FRS 4) */
    ntfs_attr_handle_t attrdef;
    if (ntfs_attr_open(ctx->vol, NTFS_MFT_ATTRDEF, NTFS_AT_DATA, NULL, 0, &attrdef) == NTFS_OK) {
        if (attrdef.data_size < 160ULL || (attrdef.data_size % 160ULL) != 0ULL) {
            chkdsk_add_finding(ctx, 0, CHKDSK_SEV_ERROR, false, NTFS_MFT_ATTRDEF,
                               "$AttrDef $DATA length (%llu) is not a non-zero multiple of 160 bytes.",
                               (unsigned long long)attrdef.data_size);
        }
        ntfs_attr_close(&attrdef);
    } else {
        chkdsk_add_finding(ctx, 0, CHKDSK_SEV_ERROR, false, NTFS_MFT_ATTRDEF,
                           "$AttrDef $DATA attribute is missing or unreadable.");
    }

    /* Verify $UpCase (FRS 10) */
    ntfs_attr_handle_t upcase_attr;
    bool upcase_bad = false;
    if (ntfs_attr_open(ctx->vol, NTFS_MFT_UPCASE, NTFS_AT_DATA, NULL, 0, &upcase_attr) == NTFS_OK) {
        if (upcase_attr.data_size != NTFS_UPCASE_BYTES) {
            upcase_bad = true;
        } else {
            uint8_t *raw = (uint8_t *)malloc(NTFS_UPCASE_BYTES);
            if (raw != NULL) {
                size_t got = 0;
                ntfs_upcase_t tmp;
                if (ntfs_attr_pread(&upcase_attr, raw, NTFS_UPCASE_BYTES, 0, &got) != NTFS_OK ||
                    got != NTFS_UPCASE_BYTES ||
                    ntfs_upcase_load(raw, NTFS_UPCASE_BYTES, &tmp) != NTFS_OK ||
                    !ntfs_upcase_is_sane(&tmp)) {
                    upcase_bad = true;
                } else {
                    ctx->vol->upcase = tmp;
                }
                free(raw);
            }
        }
        if (upcase_bad) {
            ntfs_upcase_init_default(&ctx->vol->upcase);
            if (ctx->opts.fix) {
                /* Defer on-disk $UpCase rewrite until after Stage 1 verifies $Bitmap & initializes vol->alloc */
                ctx->need_upcase_repair = true;
            } else {
                chkdsk_add_finding(ctx, 0, CHKDSK_SEV_ERROR, false, NTFS_MFT_UPCASE,
                                   "$UpCase table is corrupt or wrong length; using canonical NTFS 3.1 table in memory.");
            }
        }
        ntfs_attr_close(&upcase_attr);
    } else {
        ntfs_upcase_init_default(&ctx->vol->upcase);
        chkdsk_add_finding(ctx, 0, CHKDSK_SEV_ERROR, false, NTFS_MFT_UPCASE,
                           "$UpCase $DATA attribute is missing or unreadable; using default table in memory.");
    }

    return NTFS_OK;
}

ntfs_err_t chkdsk_preflight(chkdsk_ctx_t *ctx, bool *out_early_exit) {
    *out_early_exit = false;

    /* 1. Linux mount safety check */
    ntfs_err_t err = check_mount_safety(ctx);
    if (err != NTFS_OK) {
        return err;
    }

    /* 2. Open underlying block device or image */
    uint32_t io_flags = ctx->opts.fix ? (NTFS_IO_RDWR | NTFS_IO_EXCL) : NTFS_IO_RDONLY;
    err = ntfs_io_open_posix(ctx->opts.target_path, io_flags, &ctx->raw_io);
    if (err != NTFS_OK) {
        fprintf(stderr, "Error: Cannot open '%s' (%s): %s\n",
                ctx->opts.target_path,
                ctx->opts.fix ? "read-write" : "read-only",
                ntfs_strerror(err));
        return err;
    }

    err = ntfs_io_size(ctx->raw_io, &ctx->device_size);
    if (err != NTFS_OK) {
        return err;
    }
    err = ntfs_io_sector_size(ctx->raw_io, &ctx->device_sector_size);
    if (err != NTFS_OK) {
        ctx->device_sector_size = 512u;
    }

    /* 3. $Boot validation & backup fallback + undo/overlay setup */
    err = verify_and_recover_boot(ctx);
    if (err != NTFS_OK) {
        return err;
    }

    chkdsk_report_progress(ctx, "The type of the file system is NTFS.");

    /* 4. $MFT vs $MFTMirr critical record pre-check */
    err = verify_mft_vs_mftmirr_preflight(ctx);
    if (err != NTFS_OK) {
        return err;
    }

    /* 5. Open ntfs_volume_t in low-level chkdsk mode */
    ntfs_mount_opts_t mopts;
    ntfs_mount_opts_default(&mopts);
    mopts.read_only = (!ctx->opts.fix && ctx->overlay_io == NULL);
    mopts.recover = false;
    mopts.allow_dirty_ro = true;
    mopts.skip_journal = true;
    mopts.skip_alloc = true;

    err = ntfs_volume_open_io(ctx->active_io, false, &mopts, &ctx->vol);
    if (err != NTFS_OK) {
        chkdsk_add_finding(ctx, 0, CHKDSK_SEV_FATAL, false, NTFS_MFT_MFT,
                           "Failed to open NTFS volume metadata: %s", ntfs_strerror(err));
        return err;
    }

    if (ctx->vol->volume_label[0] != '\0') {
        chkdsk_report_progress(ctx, "Volume label is %s.", ctx->vol->volume_label);
    }

    /* 6. Inspect $Volume (FRS 3) */
    if ((ctx->vol->vol_info.flags & NTFS_VOL_IS_DIRTY) != 0) {
        ctx->volume_dirty_initially = true;
        if (!ctx->opts.fix) {
            chkdsk_report_progress(ctx, "The volume is dirty.");
        }
        chkdsk_add_finding(ctx, 0, CHKDSK_SEV_ERROR, ctx->opts.fix, NTFS_MFT_VOLUME,
                           "Volume dirty bit is set in $Volume.");
    }

    /* Handle bare /L (display $LogFile size and exit without modifying disk) */
    if (ctx->opts.show_log_size) {
        uint64_t cur_bytes = 0;
        ntfs_attr_handle_t log_attr;
        if (ntfs_attr_open(ctx->vol, NTFS_MFT_LOGFILE, NTFS_AT_DATA, NULL, 0, &log_attr) == NTFS_OK) {
            cur_bytes = log_attr.data_size;
            ntfs_attr_close(&log_attr);
        }
        uint64_t def_bytes = ntfs_journal_default_size(
            ctx->boot.total_sectors, ctx->boot.bytes_per_sector, ctx->boot.bytes_per_cluster);
        if (ctx->opts.json_output) {
            printf("{\"current_logfile_kib\": %llu, \"default_logfile_kib\": %llu}\n",
                   (unsigned long long)(cur_bytes / 1024ULL),
                   (unsigned long long)(def_bytes / 1024ULL));
        } else {
            printf("The current log file size is %llu kilobytes.\n",
                   (unsigned long long)(cur_bytes / 1024ULL));
            printf("The default log file size for this volume is %llu kilobytes.\n",
                   (unsigned long long)(def_bytes / 1024ULL));
        }
        *out_early_exit = true;
        return NTFS_OK;
    }

    /* Crash-safe write ordering (§4.3 step 1): mark repair active before any mutation */
    if (ctx->opts.fix) {
        (void)update_volume_flags(ctx, NTFS_VOL_IS_DIRTY | NTFS_VOL_CHKDSK_UNDERWAY, 0);
    }

    /* 7. Inspect & optionally replay $LogFile (FRS 2) before Stage 1 */
    {
        ntfs_attr_handle_t log_attr;
        if (ntfs_attr_open(ctx->vol, NTFS_MFT_LOGFILE, NTFS_AT_DATA, NULL, 0, &log_attr) == NTFS_OK) {
            ctx->stat_logfile_kb = log_attr.data_size / 1024ULL;
            ntfs_attr_close(&log_attr);
        }

        ntfs_journal_t *j = NULL;
        ntfs_err_t jerr = ntfs_journal_open(ctx->vol, &j);
        bool attempted_replay = false;
        bool replay_failed = false;
        if (jerr == NTFS_OK && j != NULL) {
            ntfs_journal_status_t st;
            if (ntfs_journal_get_status(j, &st) == NTFS_OK) {
                if (!st.is_virgin_ff && !st.is_clean &&
                    ctx->opts.replay_mode != CHKDSK_REPLAY_NO) {
                    uint64_t redone = 0;
                    uint64_t undone = 0;
                    attempted_replay = true;
                    ntfs_err_t rerr = ntfs_journal_recover(j, &redone, &undone);
                    if (rerr == NTFS_OK) {
                        ctx->log_replayed = true;
                        chkdsk_report_progress(ctx,
                            "Replayed $LogFile before verification (redone=%llu, undone=%llu).",
                            (unsigned long long)redone, (unsigned long long)undone);
                        if (!ctx->opts.fix && (redone > 0 || undone > 0)) {
                            chkdsk_add_finding(ctx, 0, CHKDSK_SEV_ERROR, false, NTFS_MFT_LOGFILE,
                                               "$LogFile had uncheckpointed dirty transactions (redone=%llu, undone=%llu in RO overlay).",
                                               (unsigned long long)redone, (unsigned long long)undone);
                        }
                    } else {
                        replay_failed = true;
                        chkdsk_add_finding(ctx, 0, CHKDSK_SEV_ERROR, ctx->opts.fix, NTFS_MFT_LOGFILE,
                                           "$LogFile replay failed (%s); %s.",
                                           ntfs_strerror(rerr),
                                           ctx->opts.fix ? "will reset during finalization"
                                                         : "read-only mode; run with /F to reset");
                    }
                }
            }
            ntfs_journal_close(j);
        } else if (jerr != NTFS_OK) {
            chkdsk_add_finding(ctx, 0, CHKDSK_SEV_MINOR, ctx->opts.fix, NTFS_MFT_LOGFILE,
                               "$LogFile could not be parsed (%s); skipping replay.",
                               ntfs_strerror(jerr));
        }

        /* Re-open volume after any replay attempt to refresh mft_runlist, mft_record_count, mftmirr_runlist, vol_info */
        if (attempted_replay) {
            ctx->vol->opts.read_only = true;
            (void)ntfs_volume_close(ctx->vol);
            ctx->vol = NULL;
            if (!ctx->opts.fix && replay_failed && ctx->overlay_io != NULL) {
                /* Discard half-replayed COW overlay pages before reopening volume in RO mode */
                (void)ntfs_io_close(ctx->overlay_io);
                ctx->overlay_io = NULL;
                if (ntfs_io_open_cow_overlay(ctx->raw_io, 4096u, &ctx->overlay_io) == NTFS_OK) {
                    ctx->active_io = ctx->overlay_io;
                    uint8_t raw_sec0[4096];
                    ntfs_boot_t tmp_boot;
                    size_t bsz = ctx->boot.bytes_per_sector;
                    if (bsz <= sizeof(raw_sec0) &&
                        (ntfs_io_pread(ctx->raw_io, raw_sec0, bsz, 0) != NTFS_OK ||
                         ntfs_boot_parse(raw_sec0, bsz, ctx->device_size, &tmp_boot) != NTFS_OK)) {
                        uint8_t bkp[4096];
                        if (ntfs_io_pread(ctx->raw_io, bkp, bsz, ctx->boot.backup_boot_offset) == NTFS_OK) {
                            (void)ntfs_io_pwrite(ctx->overlay_io, bkp, bsz, 0);
                        }
                    }
                } else {
                    ctx->active_io = ctx->raw_io;
                }
            }
            ntfs_mount_opts_t reopen_opts;
            ntfs_mount_opts_default(&reopen_opts);
            reopen_opts.read_only = !ctx->opts.fix;
            reopen_opts.recover = false;
            reopen_opts.allow_dirty_ro = true;
            reopen_opts.skip_journal = true;
            reopen_opts.skip_alloc = true;
            err = ntfs_volume_open_io(ctx->active_io, false, &reopen_opts, &ctx->vol);
            if (err != NTFS_OK) {
                chkdsk_add_finding(ctx, 0, CHKDSK_SEV_FATAL, false, NTFS_MFT_MFT,
                                   "Failed to reload volume after $LogFile replay: %s",
                                   ntfs_strerror(err));
                return err;
            }
            ctx->boot = ctx->vol->boot;
        }
    }

    /* Enforce read-only on volume handle after RO overlay replay */
    if (!ctx->opts.fix) {
        ctx->vol->opts.read_only = true;
    }

    /* 8. Verify $Boot (FRS 7), $AttrDef (FRS 4), and $UpCase (FRS 10) */
    err = verify_core_system_files(ctx);
    if (err != NTFS_OK) {
        return err;
    }

    /* Initialize $Extend child MFT numbers */
    (void)ntfs_extend_init(ctx->vol);

    return NTFS_OK;
}
