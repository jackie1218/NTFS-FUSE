#include "test_harness.h"
#include "test_img.h"

#include "ntfs/attr.h"
#include "ntfs/endian.h"
#include "ntfs/index.h"
#include "ntfs/journal.h"
#include "ntfs/mft.h"
#include "ntfs/ops.h"
#include "ntfs/security.h"
#include "ntfs/types.h"
#include "ntfs/usa.h"
#include "ntfs/volume.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

static const char *g_chkdsk_bin = NULL;

static int run_cmd_rc(const char *cmd) {
    int rc = system(cmd);
    if (rc == -1 || !WIFEXITED(rc)) {
        return -1;
    }
    return WEXITSTATUS(rc);
}

static uint32_t win_seq_number_bits(uint64_t file_size) {
    uint32_t bits = 0;
    uint64_t tmp = file_size;
    while (tmp != 0) {
        tmp >>= 1;
        bits++;
    }
    return 67u - bits;
}

static ntfs_lsn_t make_lsn(uint64_t seq, uint64_t file_off, uint32_t seq_bits) {
    uint64_t off_bits = 64u - seq_bits;
    return (ntfs_lsn_t)((seq << off_bits) | ((file_off >> 3) & ((1ULL << off_bits) - 1ULL)));
}

/* Build a valid Windows 10/11 self-relative SD with ACL_REVISION3 (3) DACL +
 * SYSTEM_MANDATORY_LABEL_ACE_TYPE (0x11) SACL + unique RID for distinctness. */
static size_t build_win11_sd(uint8_t *buf, size_t cap, uint32_t unique_rid) {
    if (cap < 128u) {
        return 0;
    }
    memset(buf, 0, 128u);

    /* Layout:
     * 0x00: SECURITY_DESCRIPTOR header (20B)
     * 0x14: Owner SID (S-1-5-21-1-2-unique_rid: 24B, 4 sub-authorities)
     * 0x2C: Group SID (S-1-5-18 SYSTEM: 12B, 1 sub-authority)
     * 0x38: SACL (28B: 8B ACL header + 20B SYSTEM_MANDATORY_LABEL_ACE type 0x11)
     * 0x54: DACL (28B: 8B ACL header with ACL_REVISION3=3 + 20B ACCESS_ALLOWED_ACE)
     * Total = 0x70 = 112 bytes (4-byte aligned)
     */
    const uint32_t owner_off = 0x14u;
    const uint32_t group_off = 0x2Cu;
    const uint32_t sacl_off  = 0x38u;
    const uint32_t dacl_off  = 0x54u;
    const size_t   total_len = 0x70u;

    buf[0] = 1u; /* Revision */
    buf[1] = 0u; /* Sbz1 */
    /* Control: SE_SELF_RELATIVE (0x8000) | SE_SACL_PRESENT (0x0010) | SE_DACL_PRESENT (0x0004) */
    ntfs_put_le16(buf + 2, 0x8014u);
    ntfs_put_le32(buf + 4, owner_off);
    ntfs_put_le32(buf + 8, group_off);
    ntfs_put_le32(buf + 12, sacl_off);
    ntfs_put_le32(buf + 16, dacl_off);

    /* Owner SID: S-1-5-21-1-2-unique_rid (24B) */
    uint8_t *osid = buf + owner_off;
    osid[0] = 1u; /* Revision */
    osid[1] = 4u; /* SubAuthorityCount */
    osid[7] = 5u; /* SECURITY_NT_AUTHORITY */
    ntfs_put_le32(osid + 8, 21u);
    ntfs_put_le32(osid + 12, 1u);
    ntfs_put_le32(osid + 16, 2u);
    ntfs_put_le32(osid + 20, unique_rid);

    /* Group SID: S-1-5-18 (12B) */
    uint8_t *gsid = buf + group_off;
    gsid[0] = 1u;
    gsid[1] = 1u;
    gsid[7] = 5u;
    ntfs_put_le32(gsid + 8, 18u);

    /* SACL (28B): ACL_REVISION=2, 1 ACE (SYSTEM_MANDATORY_LABEL_ACE_TYPE = 0x11) */
    uint8_t *sacl = buf + sacl_off;
    sacl[0] = 2u;                  /* ACL_REVISION */
    ntfs_put_le16(sacl + 2, 28u);  /* AclSize */
    ntfs_put_le16(sacl + 4, 1u);   /* AceCount */
    uint8_t *sace = sacl + 8;
    sace[0] = 0x11u;               /* SYSTEM_MANDATORY_LABEL_ACE_TYPE */
    sace[1] = 0u;                  /* AceFlags */
    ntfs_put_le16(sace + 2, 20u);  /* AceSize */
    ntfs_put_le32(sace + 4, 1u);   /* SYSTEM_MANDATORY_LABEL_NO_WRITE_UP */
    /* Integrity SID: S-1-16-8192 (Medium Mandatory Level, 12B) */
    sace[8] = 1u;
    sace[9] = 1u;
    sace[15] = 16u;
    ntfs_put_le32(sace + 16, 8192u);

    /* DACL (28B): ACL_REVISION3=3, 1 ACE (ACCESS_ALLOWED_ACE_TYPE = 0x00) */
    uint8_t *dacl = buf + dacl_off;
    dacl[0] = 3u;                  /* ACL_REVISION3 (3) */
    ntfs_put_le16(dacl + 2, 28u);  /* AclSize */
    ntfs_put_le16(dacl + 4, 1u);   /* AceCount */
    uint8_t *dace = dacl + 8;
    dace[0] = 0x00u;               /* ACCESS_ALLOWED_ACE_TYPE */
    dace[1] = 0x03u;               /* OBJECT_INHERIT | CONTAINER_INHERIT */
    ntfs_put_le16(dace + 2, 20u);  /* AceSize */
    ntfs_put_le32(dace + 4, 0x001F01FFu); /* FILE_ALL_ACCESS */
    dace[8] = 1u;
    dace[9] = 1u;
    dace[15] = 5u;
    ntfs_put_le32(dace + 16, 18u);

    return total_len;
}

/* ==========================================================================
 * 1. Real Windows 10/11 LFS 2.0 $LogFile with Fast-Copy Page (Pages 2..33)
 *    & Ring Start at Page 34 (0x22000) (#286 / #288)
 * ========================================================================== */
static void test_win11_lfs20_fastcopy_replay(void) {
    test_img_t img;
    TEST_REQUIRE_OK(test_img_create(NULL, 16, 4096, 512, "WIN11_LFS", &img));

    {
        ntfs_mount_opts_t opts;
        ntfs_mount_opts_default(&opts);
        opts.skip_journal = true;
        ntfs_volume_t *vol = NULL;
        TEST_REQUIRE_OK(ntfs_volume_open(img.path, &opts, &vol));

        ntfs_attr_handle_t log_attr;
        TEST_REQUIRE_OK(ntfs_attr_open(vol, NTFS_MFT_LOGFILE, NTFS_AT_DATA, NULL, 0, &log_attr));
        uint64_t fsize = log_attr.data_size;
        TEST_REQUIRE(fsize >= 0x40000ULL);

        const uint32_t pg = 4096u;
        const uint32_t seq_bits = win_seq_number_bits(fsize);
        const uint64_t ring_p34 = 0x22ULL * pg; /* Page 34 = 0x22000 */
        const uint64_t rec_off = 0x40ULL;
        const uint64_t seq = 1ULL;
        const ntfs_lsn_t restart_lsn = make_lsn(seq, ring_p34 + rec_off, seq_bits);

        uint8_t *zero_pg = (uint8_t *)calloc(1, pg);
        uint8_t *fc = (uint8_t *)calloc(1, pg);
        uint8_t *rstr = (uint8_t *)calloc(1, pg);
        if (!zero_pg || !fc || !rstr) {
            free(rstr);
            free(fc);
            free(zero_pg);
            ntfs_attr_close(&log_attr);
            (void)ntfs_volume_close(vol);
            test_img_destroy(&img);
            TEST_REQUIRE(false);
        }

        for (uint64_t p = 0; p < 36; ++p) {
            size_t nw = 0;
            TEST_CHECK_OK(ntfs_attr_pwrite(&log_attr, zero_pg, pg, p * pg, &nw));
        }

        /* Fast-Copy Page at slot Page 5 (0x5000) targeting Ring Page 34 (0x22000) */
        memcpy(fc, "RCRD", 4);
        ntfs_put_le16(fc + 0x04, 0x28u);
        ntfs_put_le16(fc + 0x06, 9u);
        ntfs_put_sle64(fc + 0x08, restart_lsn);
        ntfs_put_le32(fc + 0x10, 1u);
        ntfs_put_le16(fc + 0x14, 1u);
        ntfs_put_le16(fc + 0x16, 1u);
        ntfs_put_le16(fc + 0x18, (uint16_t)(rec_off + 0x30u + 0x40u));
        ntfs_put_sle64(fc + 0x20, restart_lsn);
        ntfs_put_le16(fc + 0x28, 1u);
        ntfs_put_le32(fc + 0x3C, (uint32_t)ring_p34);

        uint8_t *rh = fc + rec_off;
        ntfs_put_sle64(rh + 0x00, restart_lsn);
        ntfs_put_le32(rh + 0x18, 0x40u);
        ntfs_put_le32(rh + 0x20, NTFS_LFS_CLIENT_RESTART);

        uint8_t *nra = rh + 0x30u;
        ntfs_put_le32(nra + 0x00, 1u);
        ntfs_put_le32(nra + 0x04, 0u);
        ntfs_put_sle64(nra + 0x08, restart_lsn);

        TEST_CHECK_OK(ntfs_usa_fixup(fc, pg, 0x28u));
        size_t nw = 0;
        TEST_CHECK_OK(ntfs_attr_pwrite(&log_attr, fc, pg, 5ULL * pg, &nw));

        /* Windows 10/11 LFS 2.0 RSTR Page 0 & Page 1 (usa_off=0x1E, restart_offset=0x30) */
        memcpy(rstr, "RSTR", 4);
        ntfs_put_le16(rstr + 0x04, 0x1Eu);
        ntfs_put_le16(rstr + 0x06, 9u);
        ntfs_put_le32(rstr + 0x10, pg);
        ntfs_put_le32(rstr + 0x14, pg);
        ntfs_put_le16(rstr + 0x18, 0x30u);
        ntfs_put_le16(rstr + 0x1A, 0u);
        ntfs_put_le16(rstr + 0x1C, 2u);
        ntfs_put_le16(rstr + 0x1E, 1u);

        uint8_t *ra = rstr + 0x30u;
        ntfs_put_sle64(ra + 0x00, restart_lsn);
        ntfs_put_le16(ra + 0x08, 1u);
        ntfs_put_le16(ra + 0x0A, 0xFFFFu);
        ntfs_put_le16(ra + 0x0C, 0u);
        ntfs_put_le16(ra + 0x0E, 0u);
        ntfs_put_le32(ra + 0x10, seq_bits);
        ntfs_put_le16(ra + 0x14, 0xE0u);
        ntfs_put_le16(ra + 0x16, 0x40u);
        ntfs_put_le64(ra + 0x18, fsize);
        ntfs_put_le32(ra + 0x20, 0x40u);
        ntfs_put_le16(ra + 0x24, 0x30u);
        ntfs_put_le16(ra + 0x26, 0x40u);
        ntfs_put_le32(ra + 0x28, 1u);

        uint8_t *cr = ra + 0x40u;
        ntfs_put_sle64(cr + 0x00, restart_lsn);
        ntfs_put_sle64(cr + 0x08, restart_lsn);
        ntfs_put_le16(cr + 0x10, 0xFFFFu);
        ntfs_put_le16(cr + 0x12, 0xFFFFu);
        ntfs_put_le32(cr + 0x1C, 8u);
        static const uint8_t ntfs_u16[8] = { 'N', 0, 'T', 0, 'F', 0, 'S', 0 };
        memcpy(cr + 0x20, ntfs_u16, 8);

        TEST_CHECK_OK(ntfs_usa_fixup(rstr, pg, 0x1Eu));
        TEST_CHECK_OK(ntfs_attr_pwrite(&log_attr, rstr, pg, 0, &nw));
        TEST_CHECK_OK(ntfs_attr_pwrite(&log_attr, rstr, pg, pg, &nw));

        free(rstr);
        free(fc);
        free(zero_pg);
        ntfs_attr_close(&log_attr);
        TEST_REQUIRE_OK(ntfs_volume_close(vol));
    }

    /* Open RW with recover=true: must reconcile Fast-Copy Page 5 -> Page 34 and replay cleanly */
    {
        ntfs_mount_opts_t opts;
        ntfs_mount_opts_default(&opts);
        opts.recover = true;
        ntfs_volume_t *vol = NULL;
        TEST_REQUIRE_OK(ntfs_volume_open(img.path, &opts, &vol));
        TEST_REQUIRE(vol->journal != NULL);

        ntfs_journal_status_t st;
        TEST_CHECK_OK(ntfs_journal_get_status(vol->journal, &st));
        TEST_CHECK_EQ_U64(st.major_version, 2u);
        TEST_CHECK_EQ_U64(st.minor_version, 0u);
        TEST_CHECK_OK(ntfs_volume_close(vol));
    }

    /* Reopen RO: must be clean LFS 2.0 */
    {
        ntfs_mount_opts_t opts;
        ntfs_mount_opts_default(&opts);
        opts.read_only = true;
        ntfs_volume_t *vol = NULL;
        TEST_REQUIRE_OK(ntfs_volume_open(img.path, &opts, &vol));
        ntfs_journal_status_t st;
        TEST_CHECK_OK(ntfs_journal_get_status(vol->journal, &st));
        TEST_CHECK_EQ_U64(st.major_version, 2u);
        TEST_CHECK(st.is_clean);
        TEST_CHECK_OK(ntfs_volume_close(vol));
    }

    if (g_chkdsk_bin && g_chkdsk_bin[0] != '\0') {
        char cmd[1024];
        snprintf(cmd, sizeof(cmd), "'%s' '%s' >/dev/null 2>&1", g_chkdsk_bin, img.path);
        TEST_CHECK_EQ_I64(run_cmd_rc(cmd), 0);
    }

    test_img_destroy(&img);
}

/* ==========================================================================
 * 2. ntfs-chkdsk Output Branding (#284)
 * ========================================================================== */
static void test_win11_chkdsk_branding(void) {
    if (!g_chkdsk_bin || g_chkdsk_bin[0] == '\0') {
        return;
    }
    test_img_t img;
    TEST_REQUIRE_OK(test_img_create(NULL, 16, 4096, 512, "BRAND_T", &img));

    char out_path[128];
    snprintf(out_path, sizeof(out_path), "/tmp/ntfs_brand_%d.txt", (int)getpid());
    char cmd[1024];
    snprintf(cmd, sizeof(cmd), "'%s' '%s' >'%s' 2>&1", g_chkdsk_bin, img.path, out_path);
    TEST_CHECK_EQ_I64(run_cmd_rc(cmd), 0);

    FILE *fp = fopen(out_path, "rb");
    TEST_REQUIRE(fp != NULL);
    char text[4096];
    size_t n = fread(text, 1, sizeof(text) - 1u, fp);
    text[n] = '\0';
    fclose(fp);
    unlink(out_path);

    TEST_CHECK(strstr(text, "ntfs-chkdsk") != NULL);
    TEST_CHECK(strstr(text, "Windows has scanned") == NULL);
    TEST_CHECK(strstr(text, "Windows finished") == NULL);

    test_img_destroy(&img);
}

/* ==========================================================================
 * 3. Windows 10/11 $Secure: ACL_REVISION3, Mandatory Label SACL (0x11),
 *    $SDS Tombstone/Skip Entry & Final-Chunk Slack Preservation (#289 / #290)
 * ========================================================================== */
static void test_win11_sds_tombstone_and_acls(void) {
    if (!g_chkdsk_bin || g_chkdsk_bin[0] == '\0') {
        return;
    }
    test_img_t img;
    TEST_REQUIRE_OK(test_img_create(NULL, 16, 4096, 512, "WIN11_ACL", &img));

    uint8_t sd1[128], sd2[128];
    size_t sd1_len = build_win11_sd(sd1, sizeof(sd1), 1001u);
    size_t sd2_len = build_win11_sd(sd2, sizeof(sd2), 1002u);
    TEST_CHECK_OK(ntfs_sd_validate(sd1, sd1_len));
    TEST_CHECK_OK(ntfs_sd_validate(sd2, sd2_len));

    uint32_t sid1 = 0, sid2 = 0;
    {
        ntfs_mount_opts_t opts;
        ntfs_mount_opts_default(&opts);
        ntfs_volume_t *vol = NULL;
        TEST_REQUIRE_OK(ntfs_volume_open(img.path, &opts, &vol));

        TEST_REQUIRE_OK(ntfs_secure_insert(vol, sd1, sd1_len, &sid1));

        /* Inject a valid Windows $SDS tombstone/skip entry (sec_id=0, hash=0, off=0, len=128)
         * right after existing entries, then insert sd2 AFTER the tombstone! */
        static const uint8_t sds_nm[8] = { '$', 0, 'S', 0, 'D', 0, 'S', 0 };
        ntfs_attr_handle_t sds;
        TEST_REQUIRE_OK(ntfs_attr_open(vol, NTFS_MFT_SECURE, NTFS_AT_DATA, sds_nm, 4, &sds));
        if (sds.data_size > NTFS_SDS_CHUNK_SIZE && sds.data_size + 256u < NTFS_SDS_MIRROR_STRIDE) {
            uint64_t used = sds.data_size - NTFS_SDS_CHUNK_SIZE;
            uint8_t tomb[128];
            memset(tomb, 0, sizeof(tomb));
            ntfs_put_le32(tomb + 0x00, 0u);   /* hash = 0 */
            ntfs_put_le32(tomb + 0x04, 0u);   /* sec_id = 0 (tombstone/skip) */
            ntfs_put_le64(tomb + 0x08, 0ULL); /* offset = 0 */
            ntfs_put_le32(tomb + 0x10, 128u); /* length = 128 */
            size_t nw = 0;
            TEST_CHECK_OK(ntfs_attr_pwrite(&sds, tomb, sizeof(tomb), used, &nw));
            TEST_CHECK_OK(ntfs_attr_pwrite(&sds, tomb, sizeof(tomb),
                                           NTFS_SDS_CHUNK_SIZE + used, &nw));
        }
        ntfs_attr_close(&sds);

        TEST_REQUIRE_OK(ntfs_secure_insert(vol, sd2, sd2_len, &sid2));
        TEST_CHECK(sid2 > sid1);
        TEST_REQUIRE_OK(ntfs_volume_close(vol));
    }

    /* ntfs-chkdsk RO and /F must BOTH exit 0 (ZERO false positives, ZERO ACL loss!) */
    char cmd[1024];
    snprintf(cmd, sizeof(cmd), "'%s' '%s' >/dev/null 2>&1", g_chkdsk_bin, img.path);
    TEST_CHECK_EQ_I64(run_cmd_rc(cmd), 0);
    snprintf(cmd, sizeof(cmd), "'%s' '%s' /F >/dev/null 2>&1", g_chkdsk_bin, img.path);
    TEST_CHECK_EQ_I64(run_cmd_rc(cmd), 0);

    /* Both real Windows 11 SDs must survive byte-for-byte intact! */
    {
        ntfs_mount_opts_t opts;
        ntfs_mount_opts_default(&opts);
        opts.read_only = true;
        ntfs_volume_t *vol = NULL;
        TEST_REQUIRE_OK(ntfs_volume_open(img.path, &opts, &vol));

        uint8_t got[256];
        size_t got_len = 0;
        TEST_CHECK_OK(ntfs_secure_lookup(vol, sid1, got, sizeof(got), &got_len));
        TEST_CHECK_EQ_U64(got_len, sd1_len);
        TEST_CHECK_MEM_EQ(got, sd1, sd1_len);

        TEST_CHECK_OK(ntfs_secure_lookup(vol, sid2, got, sizeof(got), &got_len));
        TEST_CHECK_EQ_U64(got_len, sd2_len);
        TEST_CHECK_MEM_EQ(got, sd2, sd2_len);

        TEST_CHECK_OK(ntfs_volume_close(vol));
    }

    test_img_destroy(&img);
}

/* ==========================================================================
 * 4. Multi-Level $Secure ($SII + $SDH) Rebuild + ntfsinfo -f -i 9 Cross-Check
 * ========================================================================== */
static void test_win11_secure_rebuild_and_ntfsinfo(void) {
    if (!g_chkdsk_bin || g_chkdsk_bin[0] == '\0') {
        return;
    }
    test_img_t img;
    TEST_REQUIRE_OK(test_img_create(NULL, 32, 4096, 512, "SEC_REBLD", &img));

    const uint32_t N_SDS = 300u;
    uint32_t sids[300];
    memset(sids, 0, sizeof(sids));

    {
        ntfs_mount_opts_t opts;
        ntfs_mount_opts_default(&opts);
        ntfs_volume_t *vol = NULL;
        TEST_REQUIRE_OK(ntfs_volume_open(img.path, &opts, &vol));

        for (uint32_t i = 0; i < N_SDS; ++i) {
            uint8_t sd[128];
            size_t len = build_win11_sd(sd, sizeof(sd), 2000u + i);
            TEST_CHECK_OK(ntfs_secure_insert(vol, sd, len, &sids[i]));
        }

        /* Corrupt $SII $INDEX_ROOT to force full $SII + $SDH rebuild */
        uint8_t *frs = (uint8_t *)malloc(vol->boot.mft_record_size);
        if (frs) {
            if (ntfs_mft_read_record(vol, NTFS_MFT_SECURE, frs) == NTFS_OK) {
                static const uint8_t sii_nm[8] = { '$', 0, 'S', 0, 'I', 0, 'I', 0 };
                ntfs_attr_hdr_t ih;
                size_t ioff = 0;
                if (ntfs_frs_find_attr(frs, vol->boot.mft_record_size,
                                       NTFS_AT_INDEX_ROOT, sii_nm, 4, &ih, &ioff) == NTFS_OK &&
                    !ih.non_resident && ih.value_length >= 32u) {
                    ntfs_put_le32(frs + ioff + ih.value_offset + 20u, 0xFFFFu);
                    (void)ntfs_mft_write_record(vol, NTFS_MFT_SECURE, frs);
                }
            }
            free(frs);
        }
        TEST_REQUIRE_OK(ntfs_volume_close(vol));
    }

    char cmd[1024];
    snprintf(cmd, sizeof(cmd), "'%s' '%s' /F >/dev/null 2>&1", g_chkdsk_bin, img.path);
    TEST_CHECK_EQ_I64(run_cmd_rc(cmd), 1);
    snprintf(cmd, sizeof(cmd), "'%s' '%s' >/dev/null 2>&1", g_chkdsk_bin, img.path);
    TEST_CHECK_EQ_I64(run_cmd_rc(cmd), 0);

    /* Third-party ntfs-3g ntfsinfo -f -i 9 MUST parse MFT #9 ($Secure) cleanly! */
    snprintf(cmd, sizeof(cmd), "ntfsinfo -f -i 9 '%s' >/dev/null 2>&1", img.path);
    TEST_CHECK_EQ_I64(run_cmd_rc(cmd), 0);

    /* Verify all 300 SDs still resolve byte-for-byte intact */
    {
        ntfs_mount_opts_t opts;
        ntfs_mount_opts_default(&opts);
        opts.read_only = true;
        ntfs_volume_t *vol = NULL;
        TEST_REQUIRE_OK(ntfs_volume_open(img.path, &opts, &vol));

        for (uint32_t i = 0; i < N_SDS; ++i) {
            uint8_t exp[128], got[256];
            size_t exp_len = build_win11_sd(exp, sizeof(exp), 2000u + i);
            size_t got_len = 0;
            TEST_CHECK_OK(ntfs_secure_lookup(vol, sids[i], got, sizeof(got), &got_len));
            TEST_CHECK_EQ_U64(got_len, exp_len);
            TEST_CHECK_MEM_EQ(got, exp, exp_len);
        }
        TEST_CHECK_OK(ntfs_volume_close(vol));
    }

    test_img_destroy(&img);
}

/* ==========================================================================
 * 5. Large-Cluster (64 KiB) Volume Preservation (#289 / #290)
 * ========================================================================== */
static void test_win11_64k_cluster_volume(void) {
    if (!g_chkdsk_bin || g_chkdsk_bin[0] == '\0') {
        return;
    }
    test_img_t img;
    TEST_REQUIRE_OK(test_img_create(NULL, 32, 65536, 512, "CLUS64K", &img));

    {
        ntfs_mount_opts_t opts;
        ntfs_mount_opts_default(&opts);
        ntfs_volume_t *vol = NULL;
        TEST_REQUIRE_OK(ntfs_volume_open(img.path, &opts, &vol));
        ntfs_mft_no_t dno = 0, fno = 0;
        size_t nw = 0;
        TEST_REQUIRE_OK(ntfs_op_mkdir(vol, NTFS_MFT_ROOT, "dir64k", 0755, &dno, NULL));
        TEST_REQUIRE_OK(ntfs_op_create(vol, dno, "hello.txt", 0644, &fno, NULL));
        TEST_REQUIRE_OK(ntfs_op_write(vol, fno, "64K_CLUSTER_OK", 14, 0, &nw));
        TEST_REQUIRE_OK(ntfs_volume_close(vol));
    }

    char cmd[1024];
    snprintf(cmd, sizeof(cmd), "'%s' '%s' >/dev/null 2>&1", g_chkdsk_bin, img.path);
    TEST_CHECK_EQ_I64(run_cmd_rc(cmd), 0);
    snprintf(cmd, sizeof(cmd), "'%s' '%s' /F >/dev/null 2>&1", g_chkdsk_bin, img.path);
    TEST_CHECK_EQ_I64(run_cmd_rc(cmd), 0);

    test_img_destroy(&img);
}

int main(int argc, char **argv) {
    if (argc >= 2 && argv[1][0] != '\0') {
        g_chkdsk_bin = argv[1];
    }
    RUN_TEST(test_win11_lfs20_fastcopy_replay);
    RUN_TEST(test_win11_chkdsk_branding);
    RUN_TEST(test_win11_sds_tombstone_and_acls);
    RUN_TEST(test_win11_secure_rebuild_and_ntfsinfo);
    RUN_TEST(test_win11_64k_cluster_volume);
    TEST_SUMMARY("test_win11_compat");
}
