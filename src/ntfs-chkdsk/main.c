#include "chkdsk.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void chkdsk_ctx_cleanup(chkdsk_ctx_t *ctx) {
    if (ctx == NULL) {
        return;
    }

    if (ctx->vol != NULL) {
        /* Note: we already handled finalization & $Volume flags cleanly; close volume */
        ctx->vol->opts.read_only = true; /* Prevent ntfs_volume_close from rewriting $LogFile after reset */
        (void)ntfs_volume_close(ctx->vol);
        ctx->vol = NULL;
    }

    if (ctx->undo_io != NULL) {
        ntfs_io_close(ctx->undo_io);
        ctx->undo_io = NULL;
    }
    if (ctx->overlay_io != NULL) {
        ntfs_io_close(ctx->overlay_io);
        ctx->overlay_io = NULL;
    }
    if (ctx->raw_io != NULL) {
        ntfs_io_close(ctx->raw_io);
        ctx->raw_io = NULL;
    }
    if (ctx->undo != NULL) {
        chkdsk_undo_destroy(ctx->undo);
        ctx->undo = NULL;
    }

    chkdsk_bitmap_free(&ctx->mft_bitmap);
    chkdsk_bitmap_free(&ctx->vol_bitmap);
    chkdsk_bitmap_free(&ctx->bad_bitmap);

    free(ctx->frs_info);
    free(ctx->crosslinks);
    free(ctx->secid_refs);
    free(ctx->findings);
}

int main(int argc, char *argv[]) {
    chkdsk_ctx_t ctx;
    memset(&ctx, 0, sizeof(ctx));

    int cli_rc = chkdsk_parse_cli(argc, argv, &ctx.opts);
    if (cli_rc != CHKDSK_EXIT_SUCCESS) {
        return cli_rc;
    }

    if (ctx.opts.show_help) {
        chkdsk_print_usage();
        return CHKDSK_EXIT_SUCCESS;
    }
    if (ctx.opts.show_version) {
        chkdsk_print_version();
        return CHKDSK_EXIT_SUCCESS;
    }

    /* Atomic rollback mode (--rollback=<path> or --undo <path>) */
    if (ctx.opts.rollback_path != NULL) {
        return chkdsk_undo_rollback(ctx.opts.rollback_path, ctx.opts.target_path);
    }

    /* Pre-flight: mount check, $Boot, $MFT/$MFTMirr, $LogFile replay, $Volume, $AttrDef, $UpCase */
    bool early_exit = false;
    ntfs_err_t err = chkdsk_preflight(&ctx, &early_exit);
    if (err != NTFS_OK) {
        ctx.unfixable_errors = true;
        chkdsk_exit_code_t code = CHKDSK_EXIT_COULD_NOT_CHK;
        if (ctx.undo != NULL) {
            (void)chkdsk_undo_finalize(ctx.undo, (int)code);
        }
        chkdsk_report_summary(&ctx, code);
        chkdsk_ctx_cleanup(&ctx);
        return (int)code;
    }

    if (early_exit) {
        chkdsk_ctx_cleanup(&ctx);
        return CHKDSK_EXIT_SUCCESS;
    }

    /* Stage 1: Basic file system structure */
    err = chkdsk_stage1(&ctx);
    if (err != NTFS_OK) {
        ctx.unfixable_errors = true;
        goto finish;
    }

    /* Stage 2: File name linkage */
    err = chkdsk_stage2(&ctx);
    if (err != NTFS_OK) {
        ctx.unfixable_errors = true;
        goto finish;
    }

    /* Stage 3: Security descriptors */
    err = chkdsk_stage3(&ctx);
    if (err != NTFS_OK) {
        ctx.unfixable_errors = true;
        goto finish;
    }

    /* Post-Stage-3: $UsnJrnl, $ObjId, $Reparse, $Quota, $MFT:$BITMAP, Volume $Bitmap */
    err = chkdsk_post_stage3_system(&ctx);
    if (err != NTFS_OK) {
        ctx.unfixable_errors = true;
        goto finish;
    }

    /* Stage 4 & Stage 5: Bad clusters & free space scan (/R or /B) */
    err = chkdsk_stage45(&ctx);
    if (err != NTFS_OK) {
        ctx.unfixable_errors = true;
        goto finish;
    }

    /* Finalization sequence (only in /F mode) */
    err = chkdsk_finalize(&ctx);
    if (err != NTFS_OK) {
        ctx.unfixable_errors = true;
    }

finish:
    {
        chkdsk_exit_code_t exit_code = chkdsk_compute_exit_code(&ctx);
        if (ctx.undo != NULL) {
            (void)chkdsk_undo_finalize(ctx.undo, (int)exit_code);
        }
        chkdsk_report_summary(&ctx, exit_code);
        chkdsk_ctx_cleanup(&ctx);
        return (int)exit_code;
    }
}
