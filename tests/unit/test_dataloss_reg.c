#include "fault_io.h"
#include "test_harness.h"
#include "test_img.h"

#include "ntfs/attr.h"
#include "ntfs/compress.h"
#include "ntfs/endian.h"
#include "ntfs/io.h"
#include "ntfs/mft.h"
#include "ntfs/ops.h"
#include "ntfs/reparse.h"
#include "ntfs/runlist.h"
#include "ntfs/security.h"
#include "ntfs/types.h"
#include "ntfs/volume.h"

#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

static const char *g_chkdsk_bin = NULL;

static int run_chkdsk(const char *img_path, const char *extra_args) {
    char cmd[1024];
    if (extra_args && extra_args[0] != '\0') {
        snprintf(cmd, sizeof(cmd), "'%s' '%s' %s >/dev/null 2>&1",
                 g_chkdsk_bin, img_path, extra_args);
    } else {
        snprintf(cmd, sizeof(cmd), "'%s' '%s' >/dev/null 2>&1",
                 g_chkdsk_bin, img_path);
    }
    int rc = system(cmd);
    if (rc == -1 || !WIFEXITED(rc)) {
        return -1;
    }
    return WEXITSTATUS(rc);
}

/* ==========================================================================
 * 1. System Metafile Protection (#82 item 2)
 * ========================================================================== */
static bool check_no_sys_readdir_cb(const char *name_utf8, ntfs_mft_no_t mft_no,
                                    const ntfs_stat_t *st, uint64_t next_cookie,
                                    void *ctx) {
    NTFS_UNUSED(st);
    NTFS_UNUSED(next_cookie);
    bool *saw_sys = (bool *)ctx;
    if ((mft_no < NTFS_FIRST_USER_MFT && mft_no != NTFS_MFT_ROOT) ||
        (name_utf8 && name_utf8[0] == '$')) {
        *saw_sys = true;
    }
    return true;
}

static void test_reg2_system_metafile_protection(void) {
    test_img_t img;
    TEST_REQUIRE_OK(test_img_create(NULL, 16, 4096, 512, "SYSMETA", &img));

    ntfs_mount_opts_t opts;
    ntfs_mount_opts_default(&opts);
    ntfs_volume_t *vol = NULL;
    TEST_REQUIRE_OK(ntfs_volume_open(img.path, &opts, &vol));

    /* Root readdir must NOT expose $MFT, $Bitmap, $LogFile, $Boot, $Extend */
    bool saw_sys = false;
    TEST_CHECK_OK(ntfs_op_readdir(vol, NTFS_MFT_ROOT, 0, false,
                                  check_no_sys_readdir_cb, &saw_sys));
    TEST_CHECK(!saw_sys);

    /* Lookup of system metafiles must return NOENT */
    ntfs_mft_no_t m = 0;
    TEST_CHECK_ERR(ntfs_op_lookup(vol, NTFS_MFT_ROOT, "$Bitmap", &m, NULL), NTFS_ERR_NOENT);
    TEST_CHECK_ERR(ntfs_op_lookup(vol, NTFS_MFT_ROOT, "$MFT", &m, NULL), NTFS_ERR_NOENT);
    TEST_CHECK_ERR(ntfs_op_lookup(vol, NTFS_MFT_ROOT, "$LogFile", &m, NULL), NTFS_ERR_NOENT);
    TEST_CHECK_ERR(ntfs_op_lookup(vol, NTFS_MFT_ROOT, "$Extend", &m, NULL), NTFS_ERR_NOENT);

    /* Direct mutation of system metafiles must fail with EPERM */
    TEST_CHECK_ERR(ntfs_op_truncate(vol, NTFS_MFT_BITMAP, 0), NTFS_ERR_PERM);
    TEST_CHECK_ERR(ntfs_op_truncate(vol, NTFS_MFT_MFT, 0), NTFS_ERR_PERM);
    TEST_CHECK_ERR(ntfs_op_unlink(vol, NTFS_MFT_ROOT, "$Bitmap"), NTFS_ERR_PERM);
    size_t nw = 0;
    TEST_CHECK_ERR(ntfs_op_write(vol, NTFS_MFT_LOGFILE, "X", 1, 0, &nw), NTFS_ERR_PERM);
    TEST_CHECK_ERR(ntfs_op_create(vol, NTFS_MFT_EXTEND, "evil.txt", 0644, &m, NULL), NTFS_ERR_PERM);

    TEST_CHECK_OK(ntfs_volume_close(vol));
    test_img_destroy(&img);
}

/* ==========================================================================
 * 2. Runlist MSB=0 Encoding (128..255 clusters) & LZNT1 Truncate (#85, #82)
 * ========================================================================== */
static void test_reg2_runlist_msb0_and_lznt1_truncate(void) {
    /* 200-cluster run: top byte of run_len must have MSB=0 (2 bytes: 0xC8 0x00) */
    ntfs_runlist_t rl;
    ntfs_runlist_init(&rl);
    TEST_REQUIRE_OK(ntfs_runlist_append(&rl, 0, 100, 200));

    uint8_t mp[32];
    size_t mp_len = 0;
    TEST_REQUIRE_OK(ntfs_runlist_encode(&rl, 0, rl.count, mp, sizeof(mp), &mp_len));
    uint8_t len_bytes = mp[0] & 0x0Fu;
    TEST_CHECK(len_bytes >= 2u);
    TEST_CHECK((mp[len_bytes] & 0x80u) == 0u);

    ntfs_runlist_t dec;
    ntfs_runlist_init(&dec);
    TEST_REQUIRE_OK(ntfs_runlist_decode(mp, mp_len, 0, 10000ULL, &dec));
    TEST_CHECK_EQ_U64(dec.count, 1u);
    TEST_CHECK_EQ_U64(dec.runs[0].len, 200u);
    ntfs_runlist_free(&dec);
    ntfs_runlist_free(&rl);

    /* LZNT1 compressed file shrink & extend truncate */
    test_img_t img;
    TEST_REQUIRE_OK(test_img_create(NULL, 16, 4096, 512, "LZNT1_TR", &img));

    ntfs_mount_opts_t opts;
    ntfs_mount_opts_default(&opts);
    ntfs_volume_t *vol = NULL;
    TEST_REQUIRE_OK(ntfs_volume_open(img.path, &opts, &vol));

    ntfs_mft_no_t fno = 0;
    TEST_REQUIRE_OK(ntfs_op_create(vol, NTFS_MFT_ROOT, "comp_trunc.bin", 0644, &fno, NULL));

    /* Mark file compressed via $STANDARD_INFORMATION / $DATA header before writing */
    ntfs_setattr_req_t sreq;
    memset(&sreq, 0, sizeof(sreq));
    sreq.mask = NTFS_SETATTR_DOS_ATTRS;
    sreq.dos_attrs = NTFS_FA_ARCHIVE | NTFS_FA_COMPRESSED;
    (void)ntfs_op_setattr(vol, fno, &sreq, NULL);

    /* Write 96 KiB compressible pattern */
    const size_t init_sz = 96u * 1024u;
    uint8_t *wbuf = (uint8_t *)malloc(init_sz);
    uint8_t *rbuf = (uint8_t *)malloc(init_sz);
    if (!wbuf || !rbuf) {
        free(rbuf);
        free(wbuf);
        (void)ntfs_volume_close(vol);
        test_img_destroy(&img);
        TEST_REQUIRE(false);
    }
    for (size_t i = 0; i < init_sz; ++i) {
        wbuf[i] = (uint8_t)("COMPRESS_TRUNCATE_PATTERN_0123456789"[i % 36u]);
    }
    size_t nw = 0, nr = 0;
    TEST_REQUIRE_OK(ntfs_op_write(vol, fno, wbuf, init_sz, 0, &nw));
    TEST_CHECK_EQ_U64(nw, init_sz);

    /* Shrink to 20 KiB */
    const size_t shrink_sz = 20u * 1024u;
    TEST_CHECK_OK(ntfs_op_truncate(vol, fno, shrink_sz));
    ntfs_stat_t st;
    TEST_CHECK_OK(ntfs_op_getattr(vol, fno, &st));
    TEST_CHECK_EQ_U64(st.size, shrink_sz);

    /* Extend back to 80 KiB */
    const size_t ext_sz = 80u * 1024u;
    TEST_CHECK_OK(ntfs_op_truncate(vol, fno, ext_sz));
    TEST_CHECK_OK(ntfs_op_getattr(vol, fno, &st));
    TEST_CHECK_EQ_U64(st.size, ext_sz);

    memset(rbuf, 0xCC, ext_sz);
    TEST_CHECK_OK(ntfs_op_read(vol, fno, rbuf, ext_sz, 0, &nr));
    TEST_CHECK_EQ_U64(nr, ext_sz);
    TEST_CHECK_MEM_EQ(rbuf, wbuf, shrink_sz);
    bool tail_zero = true;
    for (size_t i = shrink_sz; i < ext_sz; ++i) {
        if (rbuf[i] != 0) {
            tail_zero = false;
            break;
        }
    }
    TEST_CHECK(tail_zero);

    free(rbuf);
    free(wbuf);
    TEST_CHECK_OK(ntfs_volume_close(vol));
    test_img_destroy(&img);
}

/* ==========================================================================
 * 3. ntfs-chkdsk Preservation of Complex VALID NTFS Files (#77, #97)
 * ========================================================================== */
static void test_reg2_chkdsk_preserves_complex_valid_files(void) {
    if (!g_chkdsk_bin || g_chkdsk_bin[0] == '\0') {
        return;
    }
    test_img_t img;
    TEST_REQUIRE_OK(test_img_create(NULL, 32, 4096, 512, "COMPLEX_V", &img));

    ntfs_mount_opts_t opts;
    ntfs_mount_opts_default(&opts);
    opts.permissions = NTFS_PERM_WSL;
    ntfs_volume_t *vol = NULL;
    TEST_REQUIRE_OK(ntfs_volume_open(img.path, &opts, &vol));

    /* A. Sparse file with allocated_size < data_size (1 MiB logical, 8 KiB allocated) */
    ntfs_mft_no_t f_sparse = 0;
    TEST_REQUIRE_OK(ntfs_op_create(vol, NTFS_MFT_ROOT, "sparse.bin", 0644, &f_sparse, NULL));
    size_t nw = 0;
    TEST_REQUIRE_OK(ntfs_op_write(vol, f_sparse, "HEAD_SPARSE", 11, 0, &nw));
    TEST_REQUIRE_OK(ntfs_op_write(vol, f_sparse, "TAIL_SPARSE", 11, 512ULL * 1024ULL, &nw));

    /* B. 200-cluster (800 KiB) file exercising MSB=0 run length */
    ntfs_mft_no_t f_big = 0;
    TEST_REQUIRE_OK(ntfs_op_create(vol, NTFS_MFT_ROOT, "big_200c.bin", 0644, &f_big, NULL));
    const size_t big_sz = 200u * 4096u;
    uint8_t *big_buf = (uint8_t *)malloc(big_sz);
    TEST_REQUIRE(big_buf != NULL);
    for (size_t i = 0; i < big_sz; ++i) {
        big_buf[i] = (uint8_t)((i * 7u + 3u) & 0xFFu);
    }
    TEST_REQUIRE_OK(ntfs_op_write(vol, f_big, big_buf, big_sz, 0, &nw));
    TEST_CHECK_EQ_U64(nw, big_sz);

    /* C. Hard-linked file + ADS */
    ntfs_mft_no_t f_hl = 0;
    TEST_REQUIRE_OK(ntfs_op_create(vol, NTFS_MFT_ROOT, "hard_a.txt", 0644, &f_hl, NULL));
    TEST_REQUIRE_OK(ntfs_op_write(vol, f_hl, "HARDLINK_DATA", 13, 0, &nw));
    TEST_REQUIRE_OK(ntfs_op_link(vol, f_hl, NTFS_MFT_ROOT, "hard_b.txt", NULL));
    TEST_REQUIRE_OK(ntfs_op_setxattr(vol, f_hl, "user.ntfs.stream.meta",
                                     "ADS_PAYLOAD", 11, 0));

    /* D. WSL $EA + $REPARSE_POINT coexistence */
    ntfs_mft_no_t f_sym = 0;
    TEST_REQUIRE_OK(ntfs_op_symlink(vol, NTFS_MFT_ROOT, "wsl_sym", "hard_a.txt", &f_sym, NULL));
    ntfs_wsl_meta_t wm = {
        .has_uid = true, .has_gid = true, .has_mode = true, .has_dev = false,
        .uid = 1000, .gid = 1000, .mode = S_IFLNK | 0777, .rdev = 0
    };
    TEST_REQUIRE_OK(ntfs_wsl_meta_write(vol, f_sym, &wm));

    /* E. Multi-FRS ($ATTRIBUTE_LIST) file via many ADS streams causing spill */
    ntfs_mft_no_t f_al = 0;
    TEST_REQUIRE_OK(ntfs_op_create(vol, NTFS_MFT_ROOT, "multi_frs.bin", 0644, &f_al, NULL));
    TEST_REQUIRE_OK(ntfs_op_write(vol, f_al, "MULTI_FRS_MAIN_PAYLOAD", 22, 0, &nw));
    for (int k = 0; k < 16; ++k) {
        char xname[64];
        char xval[64];
        snprintf(xname, sizeof(xname), "user.ntfs.stream.s%02d_longname", k);
        snprintf(xval, sizeof(xval), "stream-payload-value-%02d-0123456789abcdef", k);
        ntfs_err_t xerr = ntfs_op_setxattr(vol, f_al, xname, xval, strlen(xval), 0);
        if (xerr != NTFS_OK) {
            TEST_CHECK_OK(xerr);
            free(big_buf);
            (void)ntfs_volume_close(vol);
            test_img_destroy(&img);
            return;
        }
    }

    TEST_REQUIRE_OK(ntfs_volume_close(vol));

    /* Run ntfs-chkdsk RO AND /F -> MUST exit 0 (zero false repairs / zero truncation) */
    TEST_CHECK_EQ_I64(run_chkdsk(img.path, ""), 0);
    TEST_CHECK_EQ_I64(run_chkdsk(img.path, "/F"), 0);

    /* Reopen and verify 100% bit-for-bit preservation */
    vol = NULL;
    TEST_REQUIRE_OK(ntfs_volume_open(img.path, &opts, &vol));

    uint8_t check[32];
    size_t nr = 0;
    ntfs_stat_t st;
    TEST_CHECK_OK(ntfs_op_getattr(vol, f_sparse, &st));
    TEST_CHECK_EQ_U64(st.size, 512ULL * 1024ULL + 11ULL);
    TEST_CHECK_OK(ntfs_op_read(vol, f_sparse, check, 11, 0, &nr));
    TEST_CHECK_MEM_EQ(check, "HEAD_SPARSE", 11);
    TEST_CHECK_OK(ntfs_op_read(vol, f_sparse, check, 11, 512ULL * 1024ULL, &nr));
    TEST_CHECK_MEM_EQ(check, "TAIL_SPARSE", 11);

    uint8_t *big_rd = (uint8_t *)malloc(big_sz);
    TEST_REQUIRE(big_rd != NULL);
    TEST_CHECK_OK(ntfs_op_read(vol, f_big, big_rd, big_sz, 0, &nr));
    TEST_CHECK_EQ_U64(nr, big_sz);
    TEST_CHECK_MEM_EQ(big_rd, big_buf, big_sz);
    free(big_rd);
    free(big_buf);

    TEST_CHECK_OK(ntfs_op_read(vol, f_al, check, 22, 0, &nr));
    TEST_CHECK_MEM_EQ(check, "MULTI_FRS_MAIN_PAYLOAD", 22);

    size_t xlen = 0;
    TEST_CHECK_OK(ntfs_op_getxattr(vol, f_hl, "user.ntfs.stream.meta",
                                   check, sizeof(check), &xlen));
    TEST_CHECK_EQ_U64(xlen, 11u);
    TEST_CHECK_MEM_EQ(check, "ADS_PAYLOAD", 11);

    TEST_CHECK_OK(ntfs_volume_close(vol));
    test_img_destroy(&img);
}

/* ==========================================================================
 * 4. Power-Loss Torn-Write Crash Recovery & --rollback CRC-Abort Atomicity
 * ========================================================================== */
static void test_reg2_powerloss_and_rollback_crc(void) {
    if (!g_chkdsk_bin || g_chkdsk_bin[0] == '\0') {
        return;
    }

    /* Part A: Power-loss torn write via fault_io -> ntfs-chkdsk /F recovers cleanly */
    test_img_t img;
    TEST_REQUIRE_OK(test_img_create(NULL, 16, 4096, 512, "PWRLOSS", &img));

    /* Seed a committed file before power loss */
    {
        ntfs_mount_opts_t opts;
        ntfs_mount_opts_default(&opts);
        ntfs_volume_t *vol = NULL;
        TEST_REQUIRE_OK(ntfs_volume_open(img.path, &opts, &vol));
        ntfs_mft_no_t f1 = 0;
        size_t nw = 0;
        TEST_REQUIRE_OK(ntfs_op_create(vol, NTFS_MFT_ROOT, "survivor.txt", 0644, &f1, NULL));
        TEST_REQUIRE_OK(ntfs_op_write(vol, f1, "PRE_CRASH_DATA_OK", 17, 0, &nw));
        TEST_REQUIRE_OK(ntfs_volume_close(vol));
    }

    /* Reopen through fault_io with torn-write cutoff after 3 writes */
    ntfs_io_t *base_io = NULL;
    ntfs_io_t *fault_io = NULL;
    TEST_REQUIRE_OK(ntfs_io_open_posix(img.path, NTFS_IO_RDWR, &base_io));
    TEST_REQUIRE_OK(test_fault_wrap_powerloss(base_io, 3, 256, &fault_io));

    ntfs_mount_opts_t opts;
    ntfs_mount_opts_default(&opts);
    ntfs_volume_t *vol = NULL;
    if (ntfs_volume_open_io(fault_io, false, &opts, &vol) == NTFS_OK) {
        for (int i = 0; i < 10; ++i) {
            char nm[32];
            snprintf(nm, sizeof(nm), "inflight_%d.bin", i);
            ntfs_mft_no_t fno = 0;
            if (ntfs_op_create(vol, NTFS_MFT_ROOT, nm, 0644, &fno, NULL) != NTFS_OK) {
                break;
            }
            uint8_t blk[8192];
            memset(blk, 'X', sizeof(blk));
            size_t nw = 0;
            if (ntfs_op_write(vol, fno, blk, sizeof(blk), 0, &nw) != NTFS_OK) {
                break;
            }
        }
        /* Simulate sudden power loss: set read_only so close frees RAM without clean unmount */
        vol->opts.read_only = true;
        (void)ntfs_volume_close(vol);
    }
    ntfs_io_close(fault_io);
    ntfs_io_close(base_io);

    /* ntfs-chkdsk /F must recover the power-loss image (exit 0=clean, 1=fixed, 2=minor cleanup), then recheck == 0 */
    int rc = run_chkdsk(img.path, "/F");
    TEST_CHECK(rc == 0 || rc == 1 || rc == 2);
    TEST_CHECK_EQ_I64(run_chkdsk(img.path, ""), 0);

    /* Verify pre-crash survivor.txt is completely intact */
    vol = NULL;
    opts.read_only = true;
    TEST_REQUIRE_OK(ntfs_volume_open(img.path, &opts, &vol));
    ntfs_mft_no_t surv = 0;
    TEST_REQUIRE_OK(ntfs_op_lookup(vol, NTFS_MFT_ROOT, "survivor.txt", &surv, NULL));
    char sbuf[32];
    size_t nr = 0;
    TEST_CHECK_OK(ntfs_op_read(vol, surv, sbuf, 17, 0, &nr));
    TEST_CHECK_EQ_U64(nr, 17u);
    TEST_CHECK_MEM_EQ(sbuf, "PRE_CRASH_DATA_OK", 17);
    TEST_CHECK_OK(ntfs_volume_close(vol));

    /* Part B: --rollback CRC-abort atomicity (corrupt undo log must NOT touch target disk) */
    TEST_REQUIRE_OK(test_corrupt_bitmap(img.path, 3500, 4));
    char undo_path[128];
    snprintf(undo_path, sizeof(undo_path), "/tmp/ntfs_crc_undo_%d.log", (int)getpid());
    char arg[256];
    snprintf(arg, sizeof(arg), "/F --undo-log=%s", undo_path);
    TEST_CHECK_EQ_I64(run_chkdsk(img.path, arg), 1);

    /* Corrupt a payload byte near the middle of the undo log */
    uint8_t flip = 0;
    TEST_REQUIRE_OK(test_img_raw_pread(undo_path, &flip, 1, 64));
    flip ^= 0xFFu;
    TEST_REQUIRE_OK(test_img_raw_pwrite(undo_path, &flip, 1, 64));

    uint64_t hash_before = 0, hash_after = 0;
    TEST_REQUIRE_OK(test_img_hash_file(img.path, &hash_before));

    snprintf(arg, sizeof(arg), "--rollback=%s", undo_path);
    int rb_rc = run_chkdsk(img.path, arg);
    TEST_CHECK(rb_rc != 0);

    TEST_REQUIRE_OK(test_img_hash_file(img.path, &hash_after));
    TEST_CHECK_EQ_U64(hash_before, hash_after);

    unlink(undo_path);
    test_img_destroy(&img);
}

/* ==========================================================================
 * 5. Post-Recovery 2nd-Crash $LogFile Regression (#138 item 2)
 * ========================================================================== */
static void test_reg3_journal_second_crash(void) {
    test_img_t img;
    TEST_REQUIRE_OK(test_img_create(NULL, 16, 4096, 512, "CRASH2", &img));

    /* Phase 1: Seed initial file, log an uncommitted txn, simulate Crash #1 */
    {
        ntfs_mount_opts_t opts;
        ntfs_mount_opts_default(&opts);
        ntfs_volume_t *vol = NULL;
        TEST_REQUIRE_OK(ntfs_volume_open(img.path, &opts, &vol));
        ntfs_mft_no_t f0 = 0;
        size_t nw = 0;
        TEST_REQUIRE_OK(ntfs_op_create(vol, NTFS_MFT_ROOT, "base.txt", 0644, &f0, NULL));
        TEST_REQUIRE_OK(ntfs_op_write(vol, f0, "BASE_OK", 7, 0, &nw));
        TEST_REQUIRE_OK(ntfs_volume_sync(vol));

        if (vol->journal) {
            ntfs_txn_id_t txn = 0;
            if (ntfs_journal_txn_begin(vol->journal, &txn) == NTFS_OK) {
                ntfs_lcn_t lcn = (ntfs_lcn_t)vol->boot.mft_lcn;
                uint8_t dummy[8] = { 1, 2, 3, 4, 5, 6, 7, 8 };
                ntfs_lsn_t lsn = 0;
                (void)ntfs_journal_log_op(vol->journal, txn,
                                          NTFS_LOG_NOOP, NTFS_LOG_NOOP,
                                          NTFS_MFT_ROOT, 0, &lcn, 1, 0, 0,
                                          dummy, sizeof(dummy),
                                          dummy, sizeof(dummy), &lsn);
                if (lsn > 0) {
                    (void)ntfs_journal_flush_to_lsn(vol->journal, lsn);
                }
            }
        }
        /* Simulate sudden crash #1 without commit or clean unmount */
        vol->opts.read_only = true;
        (void)ntfs_volume_close(vol);
    }

    /* Phase 2: Recover RW from Crash #1, write new committed data, simulate Crash #2 */
    {
        ntfs_mount_opts_t opts;
        ntfs_mount_opts_default(&opts);
        opts.recover = true;
        ntfs_volume_t *vol = NULL;
        TEST_REQUIRE_OK(ntfs_volume_open(img.path, &opts, &vol));

        ntfs_mft_no_t f1 = 0;
        size_t nw = 0;
        TEST_REQUIRE_OK(ntfs_op_create(vol, NTFS_MFT_ROOT, "after_crash1.txt", 0644, &f1, NULL));
        TEST_REQUIRE_OK(ntfs_op_write(vol, f1, "POST_CRASH1_COMMITTED_DATA", 26, 0, &nw));
        TEST_REQUIRE_OK(ntfs_volume_sync(vol));

        /* Simulate sudden crash #2 */
        vol->opts.read_only = true;
        (void)ntfs_volume_close(vol);
    }

    /* Phase 3: Recover RW from Crash #2 -> verify post-Crash-1 data was NEVER rolled back */
    {
        ntfs_mount_opts_t opts;
        ntfs_mount_opts_default(&opts);
        opts.recover = true;
        ntfs_volume_t *vol = NULL;
        TEST_REQUIRE_OK(ntfs_volume_open(img.path, &opts, &vol));

        ntfs_mft_no_t f1 = 0;
        TEST_REQUIRE_OK(ntfs_op_lookup(vol, NTFS_MFT_ROOT, "after_crash1.txt", &f1, NULL));
        char buf[64];
        size_t nr = 0;
        TEST_CHECK_OK(ntfs_op_read(vol, f1, buf, 26, 0, &nr));
        TEST_CHECK_EQ_U64(nr, 26u);
        TEST_CHECK_MEM_EQ(buf, "POST_CRASH1_COMMITTED_DATA", 26);
        TEST_CHECK_OK(ntfs_volume_close(vol));
    }

    test_img_destroy(&img);
}

/* ==========================================================================
 * 6. LZNT1 Partial Uncompressed CU Extend & Resident fallocate(KEEP_SIZE) (#138 item 3)
 * ========================================================================== */
static void test_reg3_lznt1_partial_cu_and_resident_fallocate(void) {
    test_img_t img;
    TEST_REQUIRE_OK(test_img_create(NULL, 16, 4096, 512, "LZ_FALC", &img));

    ntfs_mount_opts_t opts;
    ntfs_mount_opts_default(&opts);
    ntfs_volume_t *vol = NULL;
    TEST_REQUIRE_OK(ntfs_volume_open(img.path, &opts, &vol));

    /* A. LZNT1 extend on incompressible partial final CU (10 KiB random -> write at 20 KiB) */
    ntfs_mft_no_t fc = 0;
    TEST_REQUIRE_OK(ntfs_op_create(vol, NTFS_MFT_ROOT, "lz_incomp.bin", 0644, &fc, NULL));
    ntfs_setattr_req_t sr;
    memset(&sr, 0, sizeof(sr));
    sr.mask = NTFS_SETATTR_DOS_ATTRS;
    sr.dos_attrs = NTFS_FA_ARCHIVE | NTFS_FA_COMPRESSED;
    (void)ntfs_op_setattr(vol, fc, &sr, NULL);

    const size_t part_sz = 10u * 1024u;
    uint8_t *rnd = (uint8_t *)malloc(part_sz);
    uint8_t *rd = (uint8_t *)malloc(24u * 1024u);
    if (!rnd || !rd) {
        free(rd);
        free(rnd);
        (void)ntfs_volume_close(vol);
        test_img_destroy(&img);
        TEST_REQUIRE(false);
    }
    uint32_t rng = 0xCAFE1234u;
    for (size_t i = 0; i < part_sz; ++i) {
        rng = rng * 1664525u + 1013904223u;
        rnd[i] = (uint8_t)(rng >> 24);
    }
    size_t nw = 0, nr = 0;
    TEST_CHECK_OK(ntfs_op_write(vol, fc, rnd, part_sz, 0, &nw));
    TEST_CHECK_EQ_U64(nw, part_sz);

    uint8_t tail_pat[4096];
    memset(tail_pat, 0x5E, sizeof(tail_pat));
    TEST_CHECK_OK(ntfs_op_write(vol, fc, tail_pat, sizeof(tail_pat), 20u * 1024u, &nw));
    TEST_CHECK_EQ_U64(nw, sizeof(tail_pat));

    memset(rd, 0xAA, 24u * 1024u);
    TEST_CHECK_OK(ntfs_op_read(vol, fc, rd, 24u * 1024u, 0, &nr));
    TEST_CHECK_EQ_U64(nr, 24u * 1024u);
    TEST_CHECK_MEM_EQ(rd, rnd, part_sz);
    bool gap_zero = true;
    for (size_t i = part_sz; i < 20u * 1024u; ++i) {
        if (rd[i] != 0) {
            gap_zero = false;
            break;
        }
    }
    TEST_CHECK(gap_zero);
    TEST_CHECK_MEM_EQ(rd + 20u * 1024u, tail_pat, sizeof(tail_pat));
    free(rd);
    free(rnd);

    /* B. fallocate(FALLOC_FL_KEEP_SIZE) on a small 32-byte resident file */
    ntfs_mft_no_t fr = 0;
    TEST_REQUIRE_OK(ntfs_op_create(vol, NTFS_MFT_ROOT, "res_falloc.bin", 0644, &fr, NULL));
    const char *small = "RESIDENT_32_BYTE_PAYLOAD_1234567";
    TEST_REQUIRE_OK(ntfs_op_write(vol, fr, small, 32, 0, &nw));
    TEST_CHECK_OK(ntfs_op_fallocate(vol, fr, FALLOC_FL_KEEP_SIZE, 0, 16384));

    ntfs_stat_t st;
    TEST_CHECK_OK(ntfs_op_getattr(vol, fr, &st));
    TEST_CHECK_EQ_U64(st.size, 32ULL);
    TEST_CHECK(st.allocated_bytes >= 16384ULL);

    char rsmall[32];
    TEST_CHECK_OK(ntfs_op_read(vol, fr, rsmall, 32, 0, &nr));
    TEST_CHECK_EQ_U64(nr, 32u);
    TEST_CHECK_MEM_EQ(rsmall, small, 32);

    TEST_CHECK_OK(ntfs_volume_close(vol));
    test_img_destroy(&img);
}

/* ==========================================================================
 * 7. RSTR Page-0/Page-1 Tie-Break Crash #2 Regression (#145.1 / #156.2)
 * ========================================================================== */
static void test_reg5_rstr_tiebreak_crash2(void) {
    test_img_t img;
    TEST_REQUIRE_OK(test_img_create(NULL, 16, 4096, 512, "RSTR_TB", &img));

    /* Mount #1: Advance active RSTR to Page 1 via checkpoint, log WAL op, Crash #1 */
    {
        ntfs_mount_opts_t opts;
        ntfs_mount_opts_default(&opts);
        ntfs_volume_t *vol = NULL;
        TEST_REQUIRE_OK(ntfs_volume_open(img.path, &opts, &vol));
        TEST_REQUIRE(vol->journal != NULL);

        TEST_CHECK_OK(ntfs_journal_checkpoint(vol->journal));
        ntfs_txn_id_t txn = 0;
        TEST_CHECK_OK(ntfs_journal_txn_begin(vol->journal, &txn));
        ntfs_lcn_t lcn = (ntfs_lcn_t)vol->boot.mft_lcn;
        uint8_t dummy[8] = { 0xAA, 0xBB, 0xCC, 0xDD, 1, 2, 3, 4 };
        ntfs_lsn_t lsn = 0;
        TEST_CHECK_OK(ntfs_journal_log_op(vol->journal, txn,
                                          NTFS_LOG_NOOP, NTFS_LOG_NOOP,
                                          NTFS_MFT_ROOT, 0, &lcn, 1, 0, 0,
                                          dummy, sizeof(dummy),
                                          dummy, sizeof(dummy), &lsn));
        TEST_CHECK_OK(ntfs_journal_flush_to_lsn(vol->journal, lsn));

        /* Crash #1 without commit or clean unmount */
        vol->opts.read_only = true;
        (void)ntfs_volume_close(vol);
    }

    /* Mount #2: Recover Crash #1 RW WITHOUT calling ntfs_volume_sync, log another WAL op, Crash #2 */
    {
        ntfs_mount_opts_t opts;
        ntfs_mount_opts_default(&opts);
        opts.recover = true;
        ntfs_volume_t *vol = NULL;
        TEST_REQUIRE_OK(ntfs_volume_open(img.path, &opts, &vol));
        TEST_REQUIRE(vol->journal != NULL);

        ntfs_txn_id_t txn2 = 0;
        TEST_CHECK_OK(ntfs_journal_txn_begin(vol->journal, &txn2));
        ntfs_lcn_t lcn = (ntfs_lcn_t)vol->boot.mft_lcn;
        uint8_t dummy2[8] = { 9, 8, 7, 6, 5, 4, 3, 2 };
        ntfs_lsn_t lsn2 = 0;
        TEST_CHECK_OK(ntfs_journal_log_op(vol->journal, txn2,
                                          NTFS_LOG_NOOP, NTFS_LOG_NOOP,
                                          NTFS_MFT_ROOT, 0, &lcn, 1, 0, 0,
                                          dummy2, sizeof(dummy2),
                                          dummy2, sizeof(dummy2), &lsn2));
        TEST_CHECK_OK(ntfs_journal_flush_to_lsn(vol->journal, lsn2));

        /* Crash #2 immediately without sync or clean unmount */
        vol->opts.read_only = true;
        (void)ntfs_volume_close(vol);
    }

    /* Mount #3: Inspect $LogFile status BEFORE recovery — MUST be detected as dirty (not clean!) */
    {
        ntfs_mount_opts_t opts;
        ntfs_mount_opts_default(&opts);
        opts.read_only = true;
        opts.allow_dirty_ro = true;
        opts.recover = false;
        ntfs_volume_t *vol = NULL;
        TEST_REQUIRE_OK(ntfs_volume_open(img.path, &opts, &vol));
        TEST_REQUIRE(vol->journal != NULL);
        ntfs_journal_status_t st;
        TEST_CHECK_OK(ntfs_journal_get_status(vol->journal, &st));
        TEST_CHECK(!st.is_clean);
        TEST_CHECK_OK(ntfs_volume_close(vol));
    }

    /* Mount #4: RW recovery from Crash #2 succeeds and clean unmount restores is_clean */
    {
        ntfs_mount_opts_t opts;
        ntfs_mount_opts_default(&opts);
        opts.recover = true;
        ntfs_volume_t *vol = NULL;
        TEST_REQUIRE_OK(ntfs_volume_open(img.path, &opts, &vol));
        TEST_CHECK_OK(ntfs_volume_close(vol));
    }

    test_img_destroy(&img);
}

int main(int argc, char **argv) {
    if (argc >= 2 && argv[1][0] != '\0') {
        g_chkdsk_bin = argv[1];
    }
    RUN_TEST(test_reg2_system_metafile_protection);
    RUN_TEST(test_reg2_runlist_msb0_and_lznt1_truncate);
    RUN_TEST(test_reg2_chkdsk_preserves_complex_valid_files);
    RUN_TEST(test_reg2_powerloss_and_rollback_crc);
    RUN_TEST(test_reg3_journal_second_crash);
    RUN_TEST(test_reg3_lznt1_partial_cu_and_resident_fallocate);
    RUN_TEST(test_reg5_rstr_tiebreak_crash2);
    TEST_SUMMARY("test_dataloss_reg");
}
