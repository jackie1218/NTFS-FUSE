#include "chkdsk.h"
#include "fault_io.h"
#include "test_harness.h"
#include "test_img.h"

#include "ntfs/alloc.h"
#include "ntfs/attr.h"
#include "ntfs/ops.h"
#include "ntfs/runlist.h"
#include "ntfs/types.h"
#include "ntfs/volume.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void cleanup_chkdsk_ctx(chkdsk_ctx_t *ctx, ntfs_io_t **fault_io_ptr) {
    if (ctx->vol != NULL) {
        ctx->vol->opts.read_only = true;
        (void)ntfs_volume_close(ctx->vol);
        ctx->vol = NULL;
    }
    if (fault_io_ptr && *fault_io_ptr) {
        ntfs_io_close(*fault_io_ptr);
        *fault_io_ptr = NULL;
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

static chkdsk_exit_code_t run_chkdsk_with_bad_sector(const char *img_path,
                                                     bool do_recover,
                                                     uint64_t bad_sector_off,
                                                     uint64_t *out_bad_found) {
    chkdsk_ctx_t ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.opts.target_path = img_path;
    ctx.opts.fix = do_recover;
    ctx.opts.explicit_fix = do_recover;
    ctx.opts.recover = do_recover;
    ctx.opts.no_logs = true;

    bool early_exit = false;
    ntfs_io_t *fault_io = NULL;
    ntfs_err_t err = chkdsk_preflight(&ctx, &early_exit);
    if (err != NTFS_OK || early_exit) {
        cleanup_chkdsk_ctx(&ctx, &fault_io);
        return (err == NTFS_OK) ? CHKDSK_EXIT_SUCCESS : CHKDSK_EXIT_COULD_NOT_CHK;
    }

    /* Inject real EIO bad 512B sector into active_io & vol->io */
    err = test_fault_wrap_bad_range(ctx.active_io, bad_sector_off, 512u,
                                    true, true, &fault_io);
    if (err != NTFS_OK) {
        cleanup_chkdsk_ctx(&ctx, &fault_io);
        return CHKDSK_EXIT_COULD_NOT_CHK;
    }
    ctx.active_io = fault_io;
    ctx.vol->io = fault_io;

    if ((err = chkdsk_stage1(&ctx)) != NTFS_OK ||
        (err = chkdsk_stage2(&ctx)) != NTFS_OK ||
        (err = chkdsk_stage3(&ctx)) != NTFS_OK ||
        (err = chkdsk_post_stage3_system(&ctx)) != NTFS_OK ||
        (err = chkdsk_stage45(&ctx)) != NTFS_OK ||
        (err = chkdsk_finalize(&ctx)) != NTFS_OK) {
        ctx.unfixable_errors = true;
    }

    if (out_bad_found) {
        *out_bad_found = ctx.stat_bad_clusters_found;
    }
    chkdsk_exit_code_t code = chkdsk_compute_exit_code(&ctx);
    cleanup_chkdsk_ctx(&ctx, &fault_io);
    return code;
}

static void test_bad_sector_r_salvage_and_relocation(void) {
    test_img_t img;
    TEST_REQUIRE_OK(test_img_create(NULL, 16, 4096, 512, "BADSEC_R", &img));

    /* 1. Populate a 3-cluster (12 KiB) target file with distinct per-sector patterns
     *    plus an uncorrupted sibling file. */
    const size_t file_sz = 12u * 1024u;
    uint8_t *orig_data = (uint8_t *)malloc(file_sz);
    TEST_REQUIRE(orig_data != NULL);
    for (size_t sec = 0; sec < file_sz / 512u; ++sec) {
        memset(orig_data + sec * 512u, (int)(0x21u + sec), 512u);
    }

    const char *sibling_msg = "SIBLING_FILE_MUST_REMAIN_100_PERCENT_INTACT";
    ntfs_mft_no_t f_target = 0, f_sibling = 0;
    ntfs_lcn_t target_lcn1 = NTFS_LCN_HOLE;
    uint32_t bpc = 4096u;

    {
        ntfs_mount_opts_t opts;
        ntfs_mount_opts_default(&opts);
        ntfs_volume_t *vol = NULL;
        TEST_REQUIRE_OK(ntfs_volume_open(img.path, &opts, &vol));
        bpc = vol->boot.bytes_per_cluster;

        size_t nw = 0;
        TEST_REQUIRE_OK(ntfs_op_create(vol, NTFS_MFT_ROOT, "victim_12k.bin", 0644, &f_target, NULL));
        TEST_REQUIRE_OK(ntfs_op_write(vol, f_target, orig_data, file_sz, 0, &nw));
        TEST_CHECK_EQ_U64(nw, file_sz);

        TEST_REQUIRE_OK(ntfs_op_create(vol, NTFS_MFT_ROOT, "sibling.txt", 0644, &f_sibling, NULL));
        TEST_REQUIRE_OK(ntfs_op_write(vol, f_sibling, sibling_msg, strlen(sibling_msg), 0, &nw));

        /* Find physical LCN of VCN 1 (middle cluster, bytes 4096..8191) of victim_12k.bin */
        ntfs_attr_handle_t da;
        TEST_REQUIRE_OK(ntfs_attr_open(vol, f_target, NTFS_AT_DATA, NULL, 0, &da));
        uint64_t contig = 0;
        TEST_REQUIRE_OK(ntfs_runlist_vcn_to_lcn(&da.runlist, 1, &target_lcn1, &contig));
        ntfs_attr_close(&da);

        TEST_REQUIRE_OK(ntfs_volume_close(vol));
    }
    TEST_REQUIRE(target_lcn1 > 0 && target_lcn1 != NTFS_LCN_HOLE);

    /* Inject bad 512B sector at sector 2 inside VCN 1 (offset 1024 inside that 4 KiB cluster) */
    const uint64_t bad_sector_off = (uint64_t)target_lcn1 * (uint64_t)bpc + 2u * 512u;

    /* 2. Run real ntfs-chkdsk /R pipeline with the bad sector injected via fault_io */
    uint64_t bad_found = 0;
    chkdsk_exit_code_t rc = run_chkdsk_with_bad_sector(img.path, true, bad_sector_off, &bad_found);
    TEST_CHECK_EQ_I64((int64_t)rc, (int64_t)CHKDSK_EXIT_ERRS_FIXED);
    TEST_CHECK(bad_found >= 1u);

    /* 3. Reopen volume STILL wrapped with fault_io on bad_sector_off and verify:
     *    - target_lcn1 is recorded in $BadClus:$Bad
     *    - victim_12k.bin reads with ZERO I/O errors (cluster relocated!)
     *    - All 7 healthy sectors of VCN 1 + all sectors of VCN 0 & VCN 2 match bit-for-bit
     *    - Only the 1 bad sector (bytes 5120..5631) is zeroed
     *    - sibling.txt is 100% untouched */
    {
        ntfs_io_t *base_io = NULL;
        ntfs_io_t *fault_io = NULL;
        TEST_REQUIRE_OK(ntfs_io_open_posix(img.path, NTFS_IO_RDONLY, &base_io));
        TEST_REQUIRE_OK(test_fault_wrap_bad_range(base_io, bad_sector_off, 512u,
                                                  true, true, &fault_io));

        ntfs_mount_opts_t opts;
        ntfs_mount_opts_default(&opts);
        opts.read_only = true;
        ntfs_volume_t *vol = NULL;
        TEST_REQUIRE_OK(ntfs_volume_open_io(fault_io, false, &opts, &vol));

        bool is_bad = false;
        TEST_CHECK_OK(ntfs_badclus_is_bad(vol, target_lcn1, &is_bad));
        TEST_CHECK(is_bad);

        /* Build expected post-salvage buffer: identical to orig_data except bad sector zeroed */
        uint8_t *expected = (uint8_t *)malloc(file_sz);
        uint8_t *actual = (uint8_t *)malloc(file_sz);
        if (!expected || !actual) {
            free(actual);
            free(expected);
            (void)ntfs_volume_close(vol);
            ntfs_io_close(fault_io);
            ntfs_io_close(base_io);
            free(orig_data);
            test_img_destroy(&img);
            TEST_REQUIRE(false);
        }
        memcpy(expected, orig_data, file_sz);
        memset(expected + 4096u + 2u * 512u, 0, 512u);

        size_t nr = 0;
        TEST_CHECK_OK(ntfs_op_read(vol, f_target, actual, file_sz, 0, &nr));
        TEST_CHECK_EQ_U64(nr, file_sz);
        TEST_CHECK_MEM_EQ(actual, expected, file_sz);

        char sib_rd[128];
        memset(sib_rd, 0, sizeof(sib_rd));
        TEST_CHECK_OK(ntfs_op_read(vol, f_sibling, sib_rd, strlen(sibling_msg), 0, &nr));
        TEST_CHECK_EQ_U64(nr, strlen(sibling_msg));
        TEST_CHECK_MEM_EQ(sib_rd, sibling_msg, strlen(sibling_msg));

        free(actual);
        free(expected);
        TEST_CHECK_OK(ntfs_volume_close(vol));
        ntfs_io_close(fault_io);
        ntfs_io_close(base_io);
    }

    /* 4. Read-only ntfs-chkdsk recheck (STILL with fault_io active on bad_sector_off!) exits 0 */
    chkdsk_exit_code_t rc_ro = run_chkdsk_with_bad_sector(img.path, false, bad_sector_off, NULL);
    TEST_CHECK_EQ_I64((int64_t)rc_ro, (int64_t)CHKDSK_EXIT_SUCCESS);

    free(orig_data);
    test_img_destroy(&img);
}

int main(void) {
    RUN_TEST(test_bad_sector_r_salvage_and_relocation);
    TEST_SUMMARY("test_chkdsk_badsector");
}
