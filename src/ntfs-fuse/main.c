#include "fuse_inode.h"
#include "fuse_ops.h"
#include "fuse_opts.h"

#include "ntfs/ops.h"
#include "ntfs/types.h"
#include "ntfs/volume.h"

#include <fuse3/fuse_lowlevel.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void main_reclaim_pending_cb(ntfs_mft_no_t mft_no, void *user) {
    ntfs_volume_t *vol = (ntfs_volume_t *)user;
    if (vol != NULL && !vol->opts.read_only) {
        (void)ntfs_op_reclaim_inode(vol, mft_no);
    }
}

int main(int argc, char *argv[]) {
    ntfs_fuse_ctx_t ctx;
    memset(&ctx, 0, sizeof(ctx));

    struct fuse_args fuse_args = FUSE_ARGS_INIT(0, NULL);
    int exit_code = EXIT_FAILURE;

    if (ntfs_fuse_opts_parse(argc, argv, &ctx.opts, &fuse_args) != 0) {
        return EXIT_FAILURE;
    }

    if (ctx.opts.show_help) {
        ntfs_fuse_opts_print_help((argc > 0) ? argv[0] : "ntfs-fuse");
        exit_code = EXIT_SUCCESS;
        goto cleanup_args;
    }

    if (ctx.opts.show_version) {
        ntfs_fuse_opts_print_version();
        exit_code = EXIT_SUCCESS;
        goto cleanup_args;
    }

    /* Open NTFS volume (replays $LogFile if dirty and recover=true) */
    ntfs_err_t err = ntfs_volume_open(ctx.opts.device, &ctx.opts.ntfs, &ctx.vol);
    if (err != NTFS_OK) {
        fprintf(stderr, "ntfs-fuse: failed to open '%s': %s (%d)\n",
                ctx.opts.device, ntfs_strerror(err), (int)err);
        if (err == NTFS_ERR_DIRTY_VOLUME) {
            fprintf(stderr,
                    "ntfs-fuse: volume is dirty; run 'ntfs-chkdsk /F %s' "
                    "or mount with '-o ro,allow_dirty_ro'\n",
                    ctx.opts.device);
        }
        goto cleanup_args;
    }

    /* Query root directory MFT #5 sequence number */
    uint16_t root_seq = 5u;
    ntfs_stat_t root_st;
    memset(&root_st, 0, sizeof(root_st));
    if (ntfs_op_getattr(ctx.vol, NTFS_MFT_ROOT, &root_st) == NTFS_OK) {
        root_seq = root_st.seq_no;
    }

    err = ntfs_inode_table_init(&ctx.inodes, root_seq);
    if (err != NTFS_OK) {
        fprintf(stderr, "ntfs-fuse: failed to initialize inode table: %s\n",
                ntfs_strerror(err));
        goto cleanup_vol;
    }
    ctx.inodes_ready = true;

    err = ntfs_fh_table_init(&ctx.fhs);
    if (err != NTFS_OK) {
        fprintf(stderr, "ntfs-fuse: failed to initialize file handle table: %s\n",
                ntfs_strerror(err));
        goto cleanup_tables;
    }
    ctx.fhs_ready = true;

    /* Create FUSE3 low-level session */
    struct fuse_session *se = fuse_session_new(
        &fuse_args,
        ntfs_fuse_get_ops(),
        sizeof(struct fuse_lowlevel_ops),
        &ctx);
    if (se == NULL) {
        fprintf(stderr, "ntfs-fuse: fuse_session_new failed\n");
        goto cleanup_tables;
    }

    /* Install signal-safe SIGINT / SIGTERM / SIGHUP handlers */
    if (fuse_set_signal_handlers(se) != 0) {
        fprintf(stderr, "ntfs-fuse: fuse_set_signal_handlers failed\n");
        goto cleanup_session;
    }

    if (fuse_session_mount(se, ctx.opts.cmdline.mountpoint) != 0) {
        fprintf(stderr, "ntfs-fuse: failed to mount on '%s'\n",
                ctx.opts.cmdline.mountpoint);
        goto cleanup_signals;
    }

    int stay_fg = (ctx.opts.cmdline.foreground || ctx.opts.debug) ? 1 : 0;
    if (fuse_daemonize(stay_fg) != 0) {
        fprintf(stderr, "ntfs-fuse: fuse_daemonize failed\n");
        goto cleanup_mount;
    }

    /* Run FUSE event loop (multi-threaded by default) */
    int loop_ret = 0;
    if (ctx.opts.cmdline.singlethread) {
        loop_ret = fuse_session_loop(se);
    } else {
        struct fuse_loop_config *cfg = fuse_loop_cfg_create();
        if (cfg == NULL) {
            fprintf(stderr, "ntfs-fuse: fuse_loop_cfg_create failed\n");
            goto cleanup_mount;
        }
        fuse_loop_cfg_set_clone_fd(cfg, ctx.opts.cmdline.clone_fd ? 1u : 0u);
        if (ctx.opts.cmdline.max_threads > 0u) {
            fuse_loop_cfg_set_max_threads(cfg, ctx.opts.cmdline.max_threads);
        }
        if (ctx.opts.cmdline.max_idle_threads > 0u) {
            fuse_loop_cfg_set_idle_threads(cfg, ctx.opts.cmdline.max_idle_threads);
        }
        loop_ret = fuse_session_loop_mt(se, cfg);
        fuse_loop_cfg_destroy(cfg);
    }

    exit_code = (loop_ret == 0) ? EXIT_SUCCESS : EXIT_FAILURE;

cleanup_mount:
    fuse_session_unmount(se);
cleanup_signals:
    fuse_remove_signal_handlers(se);
cleanup_session:
    fuse_session_destroy(se);
cleanup_tables:
    if (ctx.fhs_ready) {
        ntfs_fh_table_destroy(&ctx.fhs, ctx.inodes_ready ? &ctx.inodes : NULL);
        ctx.fhs_ready = false;
    }
    if (ctx.inodes_ready) {
        if (ctx.vol != NULL) {
            ntfs_inode_drain_pending_reclaim(&ctx.inodes,
                                             main_reclaim_pending_cb, ctx.vol);
        }
        ntfs_inode_table_destroy(&ctx.inodes);
        ctx.inodes_ready = false;
    }
cleanup_vol:
    if (ctx.vol != NULL) {
        /* Flush dirty caches, checkpoint $LogFile, clear $Volume dirty bit, close device */
        ntfs_err_t sync_err = ntfs_volume_sync(ctx.vol);
        ntfs_err_t close_err = ntfs_volume_close(ctx.vol);
        ctx.vol = NULL;
        if (sync_err != NTFS_OK) {
            fprintf(stderr, "ntfs-fuse: warning: volume sync failed: %s\n",
                    ntfs_strerror(sync_err));
            exit_code = EXIT_FAILURE;
        }
        if (close_err != NTFS_OK) {
            fprintf(stderr, "ntfs-fuse: warning: clean unmount failed: %s\n",
                    ntfs_strerror(close_err));
            exit_code = EXIT_FAILURE;
        }
    }
cleanup_args:
    fuse_opt_free_args(&fuse_args);
    ntfs_fuse_opts_destroy(&ctx.opts);
    return exit_code;
}
