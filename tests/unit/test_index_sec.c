#include "test_harness.h"
#include "test_img.h"

#include "ntfs/attr.h"
#include "ntfs/endian.h"
#include "ntfs/extend.h"
#include "ntfs/index.h"
#include "ntfs/mft.h"
#include "ntfs/name.h"
#include "ntfs/ops.h"
#include "ntfs/reparse.h"
#include "ntfs/security.h"
#include "ntfs/types.h"
#include "ntfs/volume.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* ==========================================================================
 * 1. $I30 B+ Tree Insert / Split / Enumerate / Delete / Rebalance
 * ========================================================================== */
typedef struct enum_ctx {
    size_t count;
    size_t stop_after;
    uint64_t last_cookie;
} enum_ctx_t;

static bool count_enum_cb(ntfs_mft_ref_t ref, const ntfs_file_name_t *fn,
                          uint64_t cookie, void *ctx) {
    NTFS_UNUSED(ref);
    NTFS_UNUSED(fn);
    enum_ctx_t *ec = (enum_ctx_t *)ctx;
    ec->count++;
    ec->last_cookie = cookie;
    if (ec->stop_after > 0 && ec->count >= ec->stop_after) {
        return false;
    }
    return true;
}

static void test_i30_btree_split_delete(void) {
    test_img_t img;
    TEST_REQUIRE_OK(test_img_create(NULL, 16, 4096, 512, "IDX_TEST", &img));

    ntfs_mount_opts_t opts;
    ntfs_mount_opts_default(&opts);
    ntfs_volume_t *vol = NULL;
    TEST_REQUIRE_OK(ntfs_volume_open(img.path, &opts, &vol));

    ntfs_mft_no_t dir_no = 0;
    ntfs_stat_t st;
    TEST_REQUIRE_OK(ntfs_op_mkdir(vol, NTFS_MFT_ROOT, "bigdir", 0755, &dir_no, &st));

    bool empty = false;
    TEST_CHECK_OK(ntfs_dir_is_empty(vol, dir_no, &empty));
    TEST_CHECK(empty);

    /* Insert 120 files (triggers $INDEX_ROOT -> $INDEX_ALLOCATION promotion and multi-block splits) */
    const int N = 120;
    for (int i = 0; i < N; ++i) {
        char fname[64];
        /* Interleaved naming pattern exercises non-sequential B+ tree insertion */
        int k = (i * 37) % N;
        snprintf(fname, sizeof(fname), "entry_%04d_payload_file.dat", k);
        ntfs_mft_no_t fno = 0;
        TEST_REQUIRE_OK(ntfs_op_create(vol, dir_no, fname, 0644, &fno, &st));
    }

    TEST_CHECK_OK(ntfs_dir_is_empty(vol, dir_no, &empty));
    TEST_CHECK(!empty);

    /* Verify every single entry is discoverable via lookup */
    for (int i = 0; i < N; ++i) {
        char fname[64];
        snprintf(fname, sizeof(fname), "entry_%04d_payload_file.dat", i);
        ntfs_mft_no_t fno = 0;
        TEST_CHECK_OK(ntfs_op_lookup(vol, dir_no, fname, &fno, &st));
        TEST_CHECK(fno >= NTFS_FIRST_USER_MFT);
    }

    /* Full directory enumeration */
    enum_ctx_t ec = { 0, 0, 0 };
    TEST_CHECK_OK(ntfs_dir_enum(vol, dir_no, 0, count_enum_cb, &ec));
    TEST_CHECK_EQ_U64(ec.count, (uint64_t)N);

    /* Resumed enumeration via cookie */
    enum_ctx_t ec_p1 = { 0, 40, 0 };
    TEST_CHECK_OK(ntfs_dir_enum(vol, dir_no, 0, count_enum_cb, &ec_p1));
    TEST_CHECK_EQ_U64(ec_p1.count, 40u);

    /* Delete even-numbered files (forces internal key successor replacement & node compaction) */
    for (int i = 0; i < N; i += 2) {
        char fname[64];
        snprintf(fname, sizeof(fname), "entry_%04d_payload_file.dat", i);
        TEST_CHECK_OK(ntfs_op_unlink(vol, dir_no, fname));
    }

    /* Verify odd files remain and even files return NOENT */
    for (int i = 0; i < N; ++i) {
        char fname[64];
        snprintf(fname, sizeof(fname), "entry_%04d_payload_file.dat", i);
        ntfs_mft_no_t fno = 0;
        ntfs_err_t err = ntfs_op_lookup(vol, dir_no, fname, &fno, NULL);
        if ((i % 2) == 0) {
            TEST_CHECK_ERR(err, NTFS_ERR_NOENT);
        } else {
            TEST_CHECK_OK(err);
        }
    }

    /* Delete remaining odd files and verify directory is empty & removable */
    for (int i = 1; i < N; i += 2) {
        char fname[64];
        snprintf(fname, sizeof(fname), "entry_%04d_payload_file.dat", i);
        TEST_CHECK_OK(ntfs_op_unlink(vol, dir_no, fname));
    }

    TEST_CHECK_OK(ntfs_dir_is_empty(vol, dir_no, &empty));
    TEST_CHECK(empty);
    TEST_CHECK_OK(ntfs_op_rmdir(vol, NTFS_MFT_ROOT, "bigdir"));

    TEST_CHECK_OK(ntfs_volume_close(vol));
    test_img_destroy(&img);
}

/* ==========================================================================
 * 2. Case-Insensitive vs FILE_CS_FLAG_CASE_SENSITIVE_DIR
 * ========================================================================== */
static void test_case_sensitivity_modes(void) {
    test_img_t img;
    TEST_REQUIRE_OK(test_img_create(NULL, 16, 4096, 512, "CASE_TEST", &img));

    ntfs_mount_opts_t opts;
    ntfs_mount_opts_default(&opts);
    opts.case_mode = NTFS_CASE_WINDOWS;
    ntfs_volume_t *vol = NULL;
    TEST_REQUIRE_OK(ntfs_volume_open(img.path, &opts, &vol));

    /* Default (Windows case-insensitive) directory */
    ntfs_mft_no_t ci_dir = 0;
    ntfs_stat_t st;
    TEST_REQUIRE_OK(ntfs_op_mkdir(vol, NTFS_MFT_ROOT, "ci_dir", 0755, &ci_dir, &st));

    ntfs_mft_no_t f1 = 0;
    TEST_REQUIRE_OK(ntfs_op_create(vol, ci_dir, "MiXeD.txt", 0644, &f1, &st));

    ntfs_mft_no_t found = 0;
    TEST_CHECK_OK(ntfs_op_lookup(vol, ci_dir, "mixed.txt", &found, NULL));
    TEST_CHECK_EQ_U64(found, f1);
    TEST_CHECK_ERR(ntfs_op_create(vol, ci_dir, "MIXED.TXT", 0644, &found, NULL), NTFS_ERR_EXIST);

    /* Per-directory case-sensitive directory via FILE_CS_FLAG_CASE_SENSITIVE_DIR */
    ntfs_mft_no_t cs_dir = 0;
    TEST_REQUIRE_OK(ntfs_op_mkdir(vol, NTFS_MFT_ROOT, "cs_dir", 0755, &cs_dir, &st));

    /* Enable FILE_CS_FLAG_CASE_SENSITIVE_DIR via system.wsl_case_sensitive xattr or direct $SI */
    uint8_t *frs = (uint8_t *)malloc(vol->boot.mft_record_size);
    TEST_REQUIRE(frs != NULL);
    TEST_REQUIRE_OK(ntfs_mft_read_record(vol, cs_dir, frs));
    ntfs_attr_hdr_t si_hdr;
    size_t si_off = 0;
    TEST_REQUIRE_OK(ntfs_frs_find_attr(frs, vol->boot.mft_record_size,
                                       NTFS_AT_STANDARD_INFORMATION, NULL, 0,
                                       &si_hdr, &si_off));
    ntfs_put_le32(frs + si_off + si_hdr.value_offset + 0x28u,
                  NTFS_FILE_CS_FLAG_CASE_SENSITIVE_DIR);
    TEST_REQUIRE_OK(ntfs_mft_write_record(vol, cs_dir, frs));
    free(frs);

    ntfs_mft_no_t c1 = 0, c2 = 0;
    TEST_CHECK_OK(ntfs_op_create(vol, cs_dir, "Alpha.txt", 0644, &c1, NULL));
    TEST_CHECK_OK(ntfs_op_create(vol, cs_dir, "alpha.txt", 0644, &c2, NULL));
    TEST_CHECK(c1 != c2);

    ntfs_mft_no_t l1 = 0, l2 = 0;
    TEST_CHECK_OK(ntfs_op_lookup(vol, cs_dir, "Alpha.txt", &l1, NULL));
    TEST_CHECK_OK(ntfs_op_lookup(vol, cs_dir, "alpha.txt", &l2, NULL));
    TEST_CHECK_EQ_U64(l1, c1);
    TEST_CHECK_EQ_U64(l2, c2);
    TEST_CHECK_ERR(ntfs_op_lookup(vol, cs_dir, "ALPHA.TXT", &l1, NULL), NTFS_ERR_NOENT);

    TEST_CHECK_OK(ntfs_volume_close(vol));
    test_img_destroy(&img);
}

/* ==========================================================================
 * 3. $Secure ($SDS / $SDH / $SII) & WSL POSIX Metadata EAs
 * ========================================================================== */
static void test_secure_and_wsl_meta(void) {
    /* Pure SD build, hash, and validation */
    uint8_t sd_file[512], sd_dir[512];
    size_t sd_file_len = 0, sd_dir_len = 0;
    TEST_REQUIRE_OK(ntfs_sd_build_default(false, sd_file, sizeof(sd_file), &sd_file_len));
    TEST_REQUIRE_OK(ntfs_sd_build_default(true, sd_dir, sizeof(sd_dir), &sd_dir_len));
    TEST_CHECK(sd_file_len >= 20u);
    TEST_CHECK(sd_dir_len >= 20u);
    TEST_CHECK_OK(ntfs_sd_validate(sd_file, sd_file_len));
    TEST_CHECK_OK(ntfs_sd_validate(sd_dir, sd_dir_len));

    uint32_t h1 = ntfs_sd_hash(sd_file, (uint32_t)sd_file_len);
    uint32_t h2 = ntfs_sd_hash(sd_file, (uint32_t)sd_file_len);
    TEST_CHECK_EQ_U64(h1, h2);

    /* Reject truncated SD */
    TEST_CHECK(ntfs_sd_validate(sd_file, 8) != NTFS_OK);

    /* Live volume $Secure insert/dedup/lookup + WSL EAs */
    test_img_t img;
    TEST_REQUIRE_OK(test_img_create(NULL, 16, 4096, 512, "SEC_TEST", &img));

    ntfs_mount_opts_t opts;
    ntfs_mount_opts_default(&opts);
    opts.permissions = NTFS_PERM_WSL;
    ntfs_volume_t *vol = NULL;
    TEST_REQUIRE_OK(ntfs_volume_open(img.path, &opts, &vol));

    uint32_t id1 = 0, id2 = 0;
    TEST_CHECK_OK(ntfs_secure_insert(vol, sd_file, sd_file_len, &id1));
    TEST_CHECK(id1 >= NTFS_SEC_ID_FIRST_VALID);

    /* Inserting identical SD must deduplicate and return same security_id */
    TEST_CHECK_OK(ntfs_secure_insert(vol, sd_file, sd_file_len, &id2));
    TEST_CHECK_EQ_U64(id1, id2);

    uint8_t fetched[512];
    size_t fetched_len = 0;
    TEST_CHECK_OK(ntfs_secure_lookup(vol, id1, fetched, sizeof(fetched), &fetched_len));
    TEST_CHECK_EQ_U64(fetched_len, sd_file_len);
    TEST_CHECK_MEM_EQ(fetched, sd_file, sd_file_len);

    /* WSL POSIX metadata EA write & read */
    ntfs_mft_no_t fno = 0;
    TEST_REQUIRE_OK(ntfs_op_create(vol, NTFS_MFT_ROOT, "wsl_meta.bin", 0600, &fno, NULL));

    ntfs_wsl_meta_t wm = {
        .has_uid = true,
        .has_gid = true,
        .has_mode = true,
        .has_dev = false,
        .uid = 1000,
        .gid = 1000,
        .mode = S_IFREG | 0751,
        .rdev = 0
    };
    TEST_CHECK_OK(ntfs_wsl_meta_write(vol, fno, &wm));

    ntfs_wsl_meta_t rd;
    memset(&rd, 0, sizeof(rd));
    TEST_CHECK_OK(ntfs_wsl_meta_read(vol, fno, &rd));
    TEST_CHECK(rd.has_uid && rd.uid == 1000);
    TEST_CHECK(rd.has_gid && rd.gid == 1000);
    TEST_CHECK(rd.has_mode && (rd.mode & 07777) == 0751);

    TEST_CHECK_OK(ntfs_volume_close(vol));
    test_img_destroy(&img);
}

/* ==========================================================================
 * 4. Reparse Points (Win32 Symlinks, WSL Symlinks/Specials, Cloud) & $Extend
 * ========================================================================== */
static void test_reparse_and_extend(void) {
    uint8_t buf[512];
    size_t len = 0;
    ntfs_reparse_info_t info;

    /* WSL symlink build + parse */
    const char *lx_target = "../target/file.txt";
    TEST_CHECK_OK(ntfs_reparse_build_lx_symlink(lx_target, strlen(lx_target),
                                                buf, sizeof(buf), &len));
    TEST_CHECK_OK(ntfs_reparse_parse(buf, len, &info));
    TEST_CHECK_EQ_U64(info.tag, NTFS_REPARSE_TAG_LX_SYMLINK);
    TEST_CHECK_EQ_U64(info.target_len, strlen(lx_target));
    TEST_CHECK_MEM_EQ(info.target_utf8, lx_target, info.target_len);

    /* Win32 relative symlink build + parse */
    const char *win_rel = "subdir/doc.txt";
    TEST_CHECK_OK(ntfs_reparse_build_win_symlink(win_rel, strlen(win_rel), true,
                                                 buf, sizeof(buf), &len));
    TEST_CHECK_OK(ntfs_reparse_parse(buf, len, &info));
    TEST_CHECK_EQ_U64(info.tag, NTFS_REPARSE_TAG_SYMLINK);
    TEST_CHECK((info.symlink_flags & NTFS_SYMLINK_FLAG_RELATIVE) != 0);
    TEST_CHECK(strcmp(info.target_utf8, win_rel) == 0);

    /* WSL special file tags */
    TEST_CHECK_OK(ntfs_reparse_build_lx_special(NTFS_REPARSE_TAG_LX_FIFO, buf, sizeof(buf), &len));
    TEST_CHECK_OK(ntfs_reparse_parse(buf, len, &info));
    TEST_CHECK_EQ_U64(info.tag, NTFS_REPARSE_TAG_LX_FIFO);

    TEST_CHECK_OK(ntfs_reparse_build_lx_special(NTFS_REPARSE_TAG_AF_UNIX, buf, sizeof(buf), &len));
    TEST_CHECK_OK(ntfs_reparse_parse(buf, len, &info));
    TEST_CHECK_EQ_U64(info.tag, NTFS_REPARSE_TAG_AF_UNIX);

    /* Cloud tag helper */
    TEST_CHECK(ntfs_reparse_is_cloud(NTFS_REPARSE_TAG_CLOUD));
    TEST_CHECK(ntfs_reparse_is_cloud(0x9000101Au));
    TEST_CHECK(!ntfs_reparse_is_cloud(NTFS_REPARSE_TAG_SYMLINK));

    /* Live volume reparse + $Extend */
    test_img_t img;
    TEST_REQUIRE_OK(test_img_create(NULL, 16, 4096, 512, "REP_TEST", &img));

    ntfs_mount_opts_t opts;
    ntfs_mount_opts_default(&opts);
    ntfs_volume_t *vol = NULL;
    TEST_REQUIRE_OK(ntfs_volume_open(img.path, &opts, &vol));

    /* $Extend init */
    TEST_CHECK_OK(ntfs_extend_init(vol));

    /* Symlink op round-trip */
    ntfs_mft_no_t sym_no = 0;
    TEST_REQUIRE_OK(ntfs_op_symlink(vol, NTFS_MFT_ROOT, "link_a", "/usr/bin/env", &sym_no, NULL));

    char rlink[256];
    size_t rlen = 0;
    TEST_CHECK_OK(ntfs_op_readlink(vol, sym_no, rlink, sizeof(rlink), &rlen));
    TEST_CHECK_EQ_U64(rlen, strlen("/usr/bin/env"));
    TEST_CHECK_MEM_EQ(rlink, "/usr/bin/env", rlen);

    /* Delete reparse point cleanly */
    TEST_CHECK_OK(ntfs_reparse_delete(vol, sym_no));
    TEST_CHECK_ERR(ntfs_reparse_read(vol, sym_no, &info), NTFS_ERR_NOENT);

    TEST_CHECK_OK(ntfs_volume_close(vol));
    test_img_destroy(&img);
}

int main(void) {
    RUN_TEST(test_i30_btree_split_delete);
    RUN_TEST(test_case_sensitivity_modes);
    RUN_TEST(test_secure_and_wsl_meta);
    RUN_TEST(test_reparse_and_extend);
    TEST_SUMMARY("test_index_sec");
}
