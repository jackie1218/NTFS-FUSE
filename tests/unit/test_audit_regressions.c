#include "test_harness.h"
#include "test_img.h"

#include "ntfs/attr.h"
#include "ntfs/endian.h"
#include "ntfs/index.h"
#include "ntfs/mft.h"
#include "ntfs/ops.h"
#include "ntfs/reparse.h"
#include "ntfs/runlist.h"
#include "ntfs/security.h"
#include "ntfs/types.h"
#include "ntfs/volume.h"

#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* ==========================================================================
 * 1. Extreme Timestamp Clamping (#50 item 10) & Resident Attr Overflow (#50 item 4)
 * ========================================================================== */
static void test_reg_timestamp_and_attr_overflow(void) {
    struct timespec ts_max = { .tv_sec = (time_t)INT64_MAX, .tv_nsec = 999999999L };
    struct timespec ts_min = { .tv_sec = (time_t)INT64_MIN, .tv_nsec = 0L };
    struct timespec ts_zero = { .tv_sec = 0, .tv_nsec = 0 };

    ntfs_time_t t_max = ntfs_timespec_to_time(ts_max);
    ntfs_time_t t_min = ntfs_timespec_to_time(ts_min);
    ntfs_time_t t_zero = ntfs_timespec_to_time(ts_zero);
    TEST_CHECK(t_max >= NTFS_EPOCH_OFFSET_100NS);
    TEST_CHECK_EQ_U64(t_min, 0ULL);
    TEST_CHECK_EQ_U64(t_zero, NTFS_EPOCH_OFFSET_100NS);

    /* val_len near SIZE_MAX must not wrap NTFS_ALIGN8 */
    uint8_t frs[1024];
    TEST_REQUIRE_OK(ntfs_mft_init_record(frs, sizeof(frs), 30, 1,
                                         NTFS_MFT_REC_IN_USE, 0));
    uint8_t dummy[8] = { 0 };
    TEST_CHECK(ntfs_frs_insert_resident_attr(frs, sizeof(frs), NTFS_AT_DATA,
                                             NULL, 0, 0, dummy, SIZE_MAX - 16u) != NTFS_OK);
}

/* ==========================================================================
 * 2. Cached MFT Write Must Increment On-Disk USN Every Time (#50 item 3)
 * ========================================================================== */
static void test_reg_mft_usn_increments(void) {
    test_img_t img;
    TEST_REQUIRE_OK(test_img_create(NULL, 16, 4096, 512, "USN_REG", &img));

    ntfs_mount_opts_t opts;
    ntfs_mount_opts_default(&opts);
    ntfs_volume_t *vol = NULL;
    TEST_REQUIRE_OK(ntfs_volume_open(img.path, &opts, &vol));

    ntfs_mft_no_t fno = 0;
    TEST_REQUIRE_OK(ntfs_op_create(vol, NTFS_MFT_ROOT, "usn_test.txt", 0644, &fno, NULL));

    uint32_t frs_size = vol->boot.mft_record_size;
    uint8_t *frs = (uint8_t *)malloc(frs_size);
    TEST_REQUIRE(frs != NULL);

    /* Compute disk offset of fno */
    uint64_t byte_in_mft = fno * (uint64_t)frs_size;
    ntfs_lcn_t lcn = 0;
    uint64_t contig = 0;
    TEST_REQUIRE_OK(ntfs_runlist_vcn_to_lcn(&vol->mft_runlist,
                                            (ntfs_vcn_t)(byte_in_mft >> vol->boot.cluster_shift),
                                            &lcn, &contig));
    uint64_t disk_off = ((uint64_t)lcn << vol->boot.cluster_shift) +
                        (byte_in_mft & ((uint64_t)vol->boot.bytes_per_cluster - 1u));

    /* Write 1 -> read raw USN */
    TEST_REQUIRE_OK(ntfs_mft_read_record(vol, fno, frs));
    TEST_REQUIRE_OK(ntfs_mft_write_record(vol, fno, frs));
    uint8_t raw1[1024];
    TEST_REQUIRE_OK(ntfs_io_pread(vol->io, raw1, frs_size > 1024 ? 1024 : frs_size, disk_off));
    uint16_t uo1 = ntfs_le16(raw1 + 4);
    uint16_t usn1 = ntfs_le16(raw1 + uo1);

    /* Read from cache + Write 2 -> raw USN must advance */
    TEST_REQUIRE_OK(ntfs_mft_read_record(vol, fno, frs));
    TEST_REQUIRE_OK(ntfs_mft_write_record(vol, fno, frs));
    uint8_t raw2[1024];
    TEST_REQUIRE_OK(ntfs_io_pread(vol->io, raw2, frs_size > 1024 ? 1024 : frs_size, disk_off));
    uint16_t uo2 = ntfs_le16(raw2 + 4);
    uint16_t usn2 = ntfs_le16(raw2 + uo2);

    TEST_CHECK(usn2 != usn1);

    free(frs);
    TEST_CHECK_OK(ntfs_volume_close(vol));
    test_img_destroy(&img);
}

/* ==========================================================================
 * 3. $I30 Demote to Empty & Regrow Must Not Duplicate $INDEX_ALLOCATION (#51 item 1)
 * ========================================================================== */
static void test_reg_i30_demote_and_regrow(void) {
    test_img_t img;
    TEST_REQUIRE_OK(test_img_create(NULL, 16, 4096, 512, "REGROW_T", &img));

    ntfs_mount_opts_t opts;
    ntfs_mount_opts_default(&opts);
    ntfs_volume_t *vol = NULL;
    TEST_REQUIRE_OK(ntfs_volume_open(img.path, &opts, &vol));

    ntfs_mft_no_t dno = 0;
    TEST_REQUIRE_OK(ntfs_op_mkdir(vol, NTFS_MFT_ROOT, "regrow", 0755, &dno, NULL));

    /* Grow past $INDEX_ROOT into $INDEX_ALLOCATION */
    for (int i = 0; i < 60; ++i) {
        char nm[48];
        snprintf(nm, sizeof(nm), "long_filename_round1_%03d.dat", i);
        ntfs_mft_no_t fno = 0;
        TEST_REQUIRE_OK(ntfs_op_create(vol, dno, nm, 0644, &fno, NULL));
    }
    /* Delete all entries (triggers empty block reclaim / demotion) */
    for (int i = 0; i < 60; ++i) {
        char nm[48];
        snprintf(nm, sizeof(nm), "long_filename_round1_%03d.dat", i);
        TEST_REQUIRE_OK(ntfs_op_unlink(vol, dno, nm));
    }
    TEST_REQUIRE_OK(ntfs_volume_close(vol));

    /* Reopen and regrow directory */
    vol = NULL;
    TEST_REQUIRE_OK(ntfs_volume_open(img.path, &opts, &vol));
    for (int i = 0; i < 60; ++i) {
        char nm[48];
        snprintf(nm, sizeof(nm), "long_filename_round2_%03d.dat", i);
        ntfs_mft_no_t fno = 0;
        TEST_REQUIRE_OK(ntfs_op_create(vol, dno, nm, 0644, &fno, NULL));
    }

    /* Count $INDEX_ALLOCATION and $BITMAP attributes on dno: must be <= 1 each */
    uint8_t *frs = (uint8_t *)malloc(vol->boot.mft_record_size);
    TEST_REQUIRE(frs != NULL);
    TEST_REQUIRE_OK(ntfs_mft_read_record(vol, dno, frs));

    unsigned ia_cnt = 0, bm_cnt = 0;
    ntfs_attr_iter_t it;
    TEST_REQUIRE_OK(ntfs_attr_iter_init(frs, vol->boot.mft_record_size, &it));
    ntfs_attr_hdr_t ah;
    size_t aoff = 0;
    while (ntfs_attr_iter_next(&it, &ah, &aoff) == NTFS_OK) {
        if (ah.type == NTFS_AT_INDEX_ALLOCATION) {
            ia_cnt++;
        } else if (ah.type == NTFS_AT_BITMAP) {
            bm_cnt++;
        }
    }
    TEST_CHECK(ia_cnt <= 1u);
    TEST_CHECK(bm_cnt <= 1u);

    free(frs);
    TEST_CHECK_OK(ntfs_volume_close(vol));
    test_img_destroy(&img);
}

/* ==========================================================================
 * 4. Rename Hardlink No-Op, Dir-Into-Self Rejection & Fallocate KEEP_SIZE (#57 #7, #8)
 * ========================================================================== */
static void test_reg_rename_and_fallocate(void) {
    test_img_t img;
    TEST_REQUIRE_OK(test_img_create(NULL, 16, 4096, 512, "REN_FALC", &img));

    ntfs_mount_opts_t opts;
    ntfs_mount_opts_default(&opts);
    ntfs_volume_t *vol = NULL;
    TEST_REQUIRE_OK(ntfs_volume_open(img.path, &opts, &vol));

    /* Hardlink rename no-op: POSIX requires both links survive */
    ntfs_mft_no_t fno = 0;
    TEST_REQUIRE_OK(ntfs_op_create(vol, NTFS_MFT_ROOT, "link1.txt", 0644, &fno, NULL));
    TEST_REQUIRE_OK(ntfs_op_link(vol, fno, NTFS_MFT_ROOT, "link2.txt", NULL));
    TEST_CHECK_OK(ntfs_op_rename(vol, NTFS_MFT_ROOT, "link1.txt",
                                 NTFS_MFT_ROOT, "link2.txt", 0));
    ntfs_mft_no_t l1 = 0, l2 = 0;
    TEST_CHECK_OK(ntfs_op_lookup(vol, NTFS_MFT_ROOT, "link1.txt", &l1, NULL));
    TEST_CHECK_OK(ntfs_op_lookup(vol, NTFS_MFT_ROOT, "link2.txt", &l2, NULL));
    TEST_CHECK_EQ_U64(l1, fno);
    TEST_CHECK_EQ_U64(l2, fno);

    /* Moving directory into its own descendant must fail with NTFS_ERR_INVAL */
    ntfs_mft_no_t d1 = 0, d2 = 0;
    TEST_REQUIRE_OK(ntfs_op_mkdir(vol, NTFS_MFT_ROOT, "parent", 0755, &d1, NULL));
    TEST_REQUIRE_OK(ntfs_op_mkdir(vol, d1, "child", 0755, &d2, NULL));
    TEST_CHECK_ERR(ntfs_op_rename(vol, NTFS_MFT_ROOT, "parent", d2, "moved_parent", 0),
                   NTFS_ERR_INVAL);

    /* fallocate FALLOC_FL_KEEP_SIZE and PUNCH_HOLE | KEEP_SIZE */
    ntfs_mft_no_t fa = 0;
    TEST_REQUIRE_OK(ntfs_op_create(vol, NTFS_MFT_ROOT, "falloc.bin", 0644, &fa, NULL));
    uint8_t data[6000];
    memset(data, 0x77, sizeof(data));
    size_t nw = 0;
    TEST_REQUIRE_OK(ntfs_op_write(vol, fa, data, 100, 0, &nw));

    TEST_CHECK_OK(ntfs_op_fallocate(vol, fa, FALLOC_FL_KEEP_SIZE, 0, 16384));
    ntfs_stat_t st;
    TEST_CHECK_OK(ntfs_op_getattr(vol, fa, &st));
    TEST_CHECK_EQ_U64(st.size, 100ULL);
    TEST_CHECK(st.allocated_bytes >= 16384ULL);

    TEST_REQUIRE_OK(ntfs_op_write(vol, fa, data, sizeof(data), 0, &nw));
    TEST_CHECK_OK(ntfs_op_fallocate(vol, fa, FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE,
                                    4096, 8192));
    TEST_CHECK_OK(ntfs_op_getattr(vol, fa, &st));
    TEST_CHECK_EQ_U64(st.size, sizeof(data));

    TEST_CHECK_OK(ntfs_volume_close(vol));
    test_img_destroy(&img);
}

/* ==========================================================================
 * 5. Dirty RO Mount Rejection Without allow_dirty_ro (#57 item 3)
 * ========================================================================== */
static void test_reg_dirty_ro_reject(void) {
    test_img_t img;
    TEST_REQUIRE_OK(test_img_create(NULL, 16, 4096, 512, "DIRTY_RO", &img));
    TEST_REQUIRE_OK(test_corrupt_mark_dirty(img.path));

    ntfs_mount_opts_t opts;
    ntfs_mount_opts_default(&opts);
    opts.read_only = true;
    opts.recover = true;
    opts.allow_dirty_ro = false;

    ntfs_volume_t *vol = NULL;
    TEST_CHECK_ERR(ntfs_volume_open(img.path, &opts, &vol), NTFS_ERR_DIRTY_VOLUME);
    if (vol) {
        (void)ntfs_volume_close(vol);
    }

    /* With allow_dirty_ro = true it must succeed */
    opts.allow_dirty_ro = true;
    TEST_CHECK_OK(ntfs_volume_open(img.path, &opts, &vol));
    if (vol) {
        TEST_CHECK_OK(ntfs_volume_close(vol));
    }

    test_img_destroy(&img);
}

/* ==========================================================================
 * 6. force_exec Always-+x Enforcement Across Permission Modes (#254-#257)
 * ========================================================================== */
static void test_reg_force_exec_permissions(void) {
    test_img_t img;
    TEST_REQUIRE_OK(test_img_create(NULL, 16, 4096, 512, "EXEC_T", &img));

    /* A. Default mode (force_exec=true) even with fmask=0133 and READONLY */
    {
        ntfs_mount_opts_t opts;
        ntfs_mount_opts_default(&opts);
        TEST_CHECK(opts.force_exec);
        opts.permissions = NTFS_PERM_DEFAULT;
        opts.fmask = 0133;

        ntfs_volume_t *vol = NULL;
        TEST_REQUIRE_OK(ntfs_volume_open(img.path, &opts, &vol));

        ntfs_mft_no_t fno = 0, dno = 0;
        ntfs_stat_t st;
        TEST_REQUIRE_OK(ntfs_op_create(vol, NTFS_MFT_ROOT, "app.exe", 0644, &fno, &st));
        TEST_CHECK_EQ_U64(st.mode & 0111u, 0111u);

        /* Mark READONLY via DOS attrs -> +x must still be enforced */
        ntfs_setattr_req_t sr;
        memset(&sr, 0, sizeof(sr));
        sr.mask = NTFS_SETATTR_DOS_ATTRS;
        sr.dos_attrs = NTFS_FA_READONLY;
        TEST_CHECK_OK(ntfs_op_setattr(vol, fno, &sr, &st));
        TEST_CHECK_EQ_U64(st.mode & 0111u, 0111u);

        TEST_REQUIRE_OK(ntfs_op_mkdir(vol, NTFS_MFT_ROOT, "bindir", 0755, &dno, &st));
        TEST_CHECK_EQ_U64(st.mode & 0111u, 0111u);

        TEST_CHECK_OK(ntfs_volume_close(vol));
    }

    /* B. WSL mode with force_exec=true: chmod 0644 keeps +x; FIFO does not get +x */
    {
        ntfs_mount_opts_t opts;
        ntfs_mount_opts_default(&opts);
        opts.permissions = NTFS_PERM_WSL;
        opts.force_exec = true;

        ntfs_volume_t *vol = NULL;
        TEST_REQUIRE_OK(ntfs_volume_open(img.path, &opts, &vol));

        ntfs_mft_no_t fno = 0, fifo_no = 0;
        ntfs_stat_t st;
        TEST_REQUIRE_OK(ntfs_op_create(vol, NTFS_MFT_ROOT, "script.sh", 0644, &fno, &st));
        TEST_CHECK_EQ_U64(st.mode & 0111u, 0111u);

        ntfs_setattr_req_t sr;
        memset(&sr, 0, sizeof(sr));
        sr.mask = NTFS_SETATTR_MODE;
        sr.mode = S_IFREG | 0644;
        TEST_CHECK_OK(ntfs_op_setattr(vol, fno, &sr, &st));
        TEST_CHECK_EQ_U64(st.mode & 0111u, 0111u);

        /* Non-regular/non-dir (FIFO) must NOT have +x forced */
        TEST_REQUIRE_OK(ntfs_op_mknod(vol, NTFS_MFT_ROOT, "pipe.fifo", S_IFIFO | 0644, 0, &fifo_no, &st));
        TEST_CHECK_EQ_U64(st.mode & 0111u, 0u);

        TEST_CHECK_OK(ntfs_volume_close(vol));
    }

    /* C. ACL mode with force_exec=true: +x always set on files & dirs */
    {
        ntfs_mount_opts_t opts;
        ntfs_mount_opts_default(&opts);
        opts.permissions = NTFS_PERM_ACL;
        opts.force_exec = true;

        ntfs_volume_t *vol = NULL;
        TEST_REQUIRE_OK(ntfs_volume_open(img.path, &opts, &vol));

        ntfs_mft_no_t fno = 0;
        ntfs_stat_t st;
        TEST_REQUIRE_OK(ntfs_op_lookup(vol, NTFS_MFT_ROOT, "app.exe", &fno, &st));
        TEST_CHECK_EQ_U64(st.mode & 0111u, 0111u);

        TEST_CHECK_OK(ntfs_volume_close(vol));
    }

    /* D. WSL mode with force_exec=false: chmod 0644 drops execute bits cleanly */
    {
        ntfs_mount_opts_t opts;
        ntfs_mount_opts_default(&opts);
        opts.permissions = NTFS_PERM_WSL;
        opts.force_exec = false;

        ntfs_volume_t *vol = NULL;
        TEST_REQUIRE_OK(ntfs_volume_open(img.path, &opts, &vol));

        ntfs_mft_no_t fno = 0;
        ntfs_stat_t st;
        TEST_REQUIRE_OK(ntfs_op_lookup(vol, NTFS_MFT_ROOT, "script.sh", &fno, &st));

        ntfs_setattr_req_t sr;
        memset(&sr, 0, sizeof(sr));
        sr.mask = NTFS_SETATTR_MODE;
        sr.mode = S_IFREG | 0644;
        TEST_CHECK_OK(ntfs_op_setattr(vol, fno, &sr, &st));
        TEST_CHECK_EQ_U64(st.mode & 0777u, 0644u);

        TEST_CHECK_OK(ntfs_volume_close(vol));
    }

    test_img_destroy(&img);
}

int main(void) {
    RUN_TEST(test_reg_timestamp_and_attr_overflow);
    RUN_TEST(test_reg_mft_usn_increments);
    RUN_TEST(test_reg_i30_demote_and_regrow);
    RUN_TEST(test_reg_rename_and_fallocate);
    RUN_TEST(test_reg_dirty_ro_reject);
    RUN_TEST(test_reg_force_exec_permissions);
    TEST_SUMMARY("test_audit_regressions");
}
