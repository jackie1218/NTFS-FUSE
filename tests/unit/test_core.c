#include "test_harness.h"
#include "test_img.h"

#include "ntfs/attr.h"
#include "ntfs/boot.h"
#include "ntfs/endian.h"
#include "ntfs/io.h"
#include "ntfs/mft.h"
#include "ntfs/name.h"
#include "ntfs/ops.h"
#include "ntfs/runlist.h"
#include "ntfs/types.h"
#include "ntfs/usa.h"
#include "ntfs/volume.h"

#include <stdint.h>
#include <stdlib.h>
#include <string.h>

/* ==========================================================================
 * 1. USA Fixup Tests
 * ========================================================================== */
static void test_usa_fixup_roundtrip(void) {
    uint8_t buf[1024];
    memset(buf, 0x33, sizeof(buf));

    /* Set up valid FILE header fields for USA at offset 0x30, count 3 (1 USN + 2 sectors) */
    memcpy(buf, "FILE", 4);
    ntfs_put_le16(buf + 4, 0x30u);
    ntfs_put_le16(buf + 6, 3u);
    /* Initial USN = 0x0001 */
    ntfs_put_le16(buf + 0x30, 0x0001u);
    /* Distinctive sector tails */
    buf[510] = 0xABu;
    buf[511] = 0xCDu;
    buf[1022] = 0xEFu;
    buf[1023] = 0x12u;

    uint16_t off = 0, cnt = 0;
    TEST_CHECK_OK(ntfs_usa_validate_header(buf, sizeof(buf), 0x30u, &off, &cnt));
    TEST_CHECK_EQ_U64(off, 0x30u);
    TEST_CHECK_EQ_U64(cnt, 3u);

    TEST_CHECK_OK(ntfs_usa_fixup(buf, sizeof(buf), 0x30u));
    uint16_t new_usn = ntfs_le16(buf + 0x30);
    TEST_CHECK(new_usn != 0x0000u && new_usn != 0xFFFFu && new_usn != 0x0001u);
    /* Sector tails must now equal new_usn */
    TEST_CHECK_EQ_U64(ntfs_le16(buf + 510), new_usn);
    TEST_CHECK_EQ_U64(ntfs_le16(buf + 1022), new_usn);
    /* Original tails saved in USA[1..2] */
    TEST_CHECK_EQ_U64(buf[0x32], 0xABu);
    TEST_CHECK_EQ_U64(buf[0x33], 0xCDu);
    TEST_CHECK_EQ_U64(buf[0x34], 0xEFu);
    TEST_CHECK_EQ_U64(buf[0x35], 0x12u);

    /* Unfixup restores original tails */
    uint16_t out_usn = 0;
    TEST_CHECK_OK(ntfs_usa_unfixup(buf, sizeof(buf), 0x30u, &out_usn));
    TEST_CHECK_EQ_U64(out_usn, new_usn);
    TEST_CHECK_EQ_U64(buf[510], 0xABu);
    TEST_CHECK_EQ_U64(buf[511], 0xCDu);
    TEST_CHECK_EQ_U64(buf[1022], 0xEFu);
    TEST_CHECK_EQ_U64(buf[1023], 0x12u);

    /* Torn write detection: corrupt second sector tail after fixup */
    TEST_CHECK_OK(ntfs_usa_fixup(buf, sizeof(buf), 0x30u));
    buf[1022] ^= 0x01u;
    TEST_CHECK_ERR(ntfs_usa_unfixup(buf, sizeof(buf), 0x30u, NULL), NTFS_ERR_BAD_USA);

    /* USN wraparound skips 0xFFFF and 0x0000 */
    ntfs_put_le16(buf + 0x30, 0xFFFEu);
    TEST_CHECK_OK(ntfs_usa_fixup(buf, sizeof(buf), 0x30u));
    uint16_t wrapped = ntfs_le16(buf + 0x30);
    TEST_CHECK(wrapped != 0xFFFFu && wrapped != 0x0000u);
    TEST_CHECK_EQ_U64(wrapped, 0x0001u);

    /* 4096-byte INDX block (USA stride is always 512 bytes -> count = 9) */
    uint8_t indx[4096];
    memset(indx, 0x55, sizeof(indx));
    memcpy(indx, "INDX", 4);
    ntfs_put_le16(indx + 4, 0x28u);
    ntfs_put_le16(indx + 6, 9u);
    ntfs_put_le16(indx + 0x28, 7u);
    indx[4094] = 0x77u;
    indx[4095] = 0x88u;
    TEST_CHECK_OK(ntfs_usa_fixup(indx, sizeof(indx), 0x28u));
    TEST_CHECK_OK(ntfs_usa_unfixup(indx, sizeof(indx), 0x28u, NULL));
    TEST_CHECK_EQ_U64(indx[4094], 0x77u);
    TEST_CHECK_EQ_U64(indx[4095], 0x88u);

    /* Invalid USA header (wrong count) */
    ntfs_put_le16(buf + 6, 2u);
    TEST_CHECK(ntfs_usa_validate_header(buf, sizeof(buf), 0x30u, NULL, NULL) != NTFS_OK);
}

/* ==========================================================================
 * 2. $Boot Parsing & Backup Boot Sector Recovery
 * ========================================================================== */
static void test_boot_parse_and_backup(void) {
    uint8_t bpb[512];
    const uint64_t total_sectors = 32767; /* 16 MiB - 1 sector */
    const uint64_t dev_size = (total_sectors + 1ULL) * 512ULL;

    test_img_make_synthetic_boot(bpb, 512, 4096, total_sectors, 4, 2048, 1024, 4096);

    ntfs_boot_t boot;
    TEST_CHECK_OK(ntfs_boot_parse(bpb, sizeof(bpb), dev_size, &boot));
    TEST_CHECK_EQ_U64(boot.bytes_per_sector, 512u);
    TEST_CHECK_EQ_U64(boot.sectors_per_cluster, 8u);
    TEST_CHECK_EQ_U64(boot.bytes_per_cluster, 4096u);
    TEST_CHECK_EQ_U64(boot.cluster_shift, 12u);
    TEST_CHECK_EQ_U64(boot.mft_record_size, 1024u);
    TEST_CHECK_EQ_U64(boot.index_block_size, 4096u);
    TEST_CHECK_EQ_U64(boot.mft_lcn, 4u);
    TEST_CHECK_EQ_U64(boot.mftmirr_lcn, 2048u);
    TEST_CHECK(boot.mftmirr_records >= 4u);

    /* Large cluster size encoding (64 KiB = 128 sectors, and 256 KiB = 512 sectors -> 0xF7) */
    uint8_t bpb_big[512];
    test_img_make_synthetic_boot(bpb_big, 512, 262144, 1048575, 2, 100, 1024, 4096);
    ntfs_boot_t boot_big;
    TEST_CHECK_OK(ntfs_boot_parse(bpb_big, sizeof(bpb_big), 1048576ULL * 512ULL, &boot_big));
    TEST_CHECK_EQ_U64(boot_big.bytes_per_cluster, 262144u);

    /* Invalid OEM ID rejected */
    uint8_t bad[512];
    memcpy(bad, bpb, sizeof(bad));
    memcpy(bad + 3, "FAT32   ", 8);
    TEST_CHECK_ERR(ntfs_boot_parse(bad, sizeof(bad), dev_size, &boot), NTFS_ERR_BAD_BOOT);

    /* Invalid signature rejected */
    memcpy(bad, bpb, sizeof(bad));
    bad[510] = 0x00u;
    TEST_CHECK_ERR(ntfs_boot_parse(bad, sizeof(bad), dev_size, &boot), NTFS_ERR_BAD_BOOT);

    /* In-memory IO: primary boot corrupt, backup at last sector intact -> fallback & repair */
    ntfs_io_t *mem_io = NULL;
    TEST_REQUIRE_OK(ntfs_io_open_mem(dev_size, 512, NULL, false, &mem_io));
    /* Write valid backup at last sector only; leave sector 0 zeroed */
    TEST_REQUIRE_OK(ntfs_io_pwrite(mem_io, bpb, sizeof(bpb), dev_size - 512ULL));

    bool used_backup = false;
    TEST_CHECK_ERR(ntfs_boot_read(mem_io, false, &boot, &used_backup), NTFS_ERR_BAD_BOOT);
    TEST_CHECK_OK(ntfs_boot_read(mem_io, true, &boot, &used_backup));
    TEST_CHECK(used_backup);
    TEST_CHECK_EQ_U64(boot.mft_lcn, 4u);

    /* Repair primary from backup */
    TEST_CHECK_OK(ntfs_boot_repair_primary(mem_io, &boot));
    used_backup = true;
    TEST_CHECK_OK(ntfs_boot_read(mem_io, false, &boot, &used_backup));
    TEST_CHECK(!used_backup);

    /* Corrupt backup and sync from primary */
    uint8_t zeros[512];
    memset(zeros, 0, sizeof(zeros));
    TEST_CHECK_OK(ntfs_io_pwrite(mem_io, zeros, sizeof(zeros), dev_size - 512ULL));
    TEST_CHECK_OK(ntfs_boot_sync_backup(mem_io, &boot));
    uint8_t check_bk[512];
    TEST_CHECK_OK(ntfs_io_pread(mem_io, check_bk, sizeof(check_bk), dev_size - 512ULL));
    TEST_CHECK_MEM_EQ(check_bk, bpb, 512);

    ntfs_io_close(mem_io);
}

/* ==========================================================================
 * 3. UTF-16LE / WTF-8 / $UpCase / Win32 Names / 8.3 Generation
 * ========================================================================== */
static void test_names_utf16_upcase_8dot3(void) {
    /* ASCII + BMP + 4-byte supplementary emoji (U+1F600) round-trip */
    const char *src = "Hello_\xC3\xA9_\xE4\xB8\xAD_\xF0\x9F\x98\x80.txt";
    uint8_t u16[256];
    size_t u16_chars = 0;
    TEST_CHECK_OK(ntfs_utf8_to_utf16le(src, strlen(src), u16, 128, &u16_chars));
    TEST_CHECK(u16_chars > 0);

    char roundtrip[256];
    size_t rt_len = 0;
    TEST_CHECK_OK(ntfs_utf16le_to_utf8(u16, u16_chars, roundtrip, sizeof(roundtrip), &rt_len));
    TEST_CHECK_EQ_U64(rt_len, strlen(src));
    TEST_CHECK_MEM_EQ(roundtrip, src, rt_len);

    /* WTF-8 unpaired high surrogate U+D800 round-trip */
    const uint8_t lone_surr[4] = { 0x00u, 0xD8u, 'A', 0x00u };
    char wtf8[32];
    size_t wtf8_len = 0;
    TEST_CHECK_OK(ntfs_utf16le_to_utf8(lone_surr, 2, wtf8, sizeof(wtf8), &wtf8_len));
    uint8_t back_u16[16];
    size_t back_chars = 0;
    TEST_CHECK_OK(ntfs_utf8_to_utf16le(wtf8, wtf8_len, back_u16, 8, &back_chars));
    TEST_CHECK_EQ_U64(back_chars, 2u);
    TEST_CHECK_MEM_EQ(back_u16, lone_surr, 4);

    /* $UpCase default init, sanity, serialize & load */
    ntfs_upcase_t *up = (ntfs_upcase_t *)malloc(sizeof(*up));
    ntfs_upcase_t *up2 = (ntfs_upcase_t *)malloc(sizeof(*up2));
    uint8_t *raw_up = (uint8_t *)malloc(NTFS_UPCASE_BYTES);
    if (!up || !up2 || !raw_up) {
        free(raw_up);
        free(up2);
        free(up);
        TEST_REQUIRE(false);
    }

    ntfs_upcase_init_default(up);
    TEST_CHECK(ntfs_upcase_is_sane(up));
    TEST_CHECK_EQ_U64(up->map['a'], 'A');
    TEST_CHECK_EQ_U64(up->map['z'], 'Z');

    ntfs_upcase_serialize(up, raw_up);
    TEST_CHECK_OK(ntfs_upcase_load(raw_up, NTFS_UPCASE_BYTES, up2));
    TEST_CHECK_MEM_EQ(up->map, up2->map, NTFS_UPCASE_BYTES);

    /* Case-insensitive vs $I30 collation */
    uint8_t na[32], nb[32];
    size_t la = 0, lb = 0;
    TEST_CHECK_OK(ntfs_utf8_to_utf16le("Alpha.txt", 9, na, 16, &la));
    TEST_CHECK_OK(ntfs_utf8_to_utf16le("alpha.txt", 9, nb, 16, &lb));
    TEST_CHECK(ntfs_upcase_cmp_utf16le(up, na, la, nb, lb) == 0);
    /* In $I30 collation, tie-break uses raw UTF-16LE ('A' 0x41 < 'a' 0x61) */
    TEST_CHECK(ntfs_collate_filename(up, na, la, nb, lb) < 0);
    TEST_CHECK(ntfs_cmp_utf16le_exact(na, la, nb, lb) < 0);

    /* Win32 name validation */
    uint8_t tmp[64];
    size_t tl = 0;
    TEST_CHECK_OK(ntfs_utf8_to_utf16le("valid_file.txt", 14, tmp, 32, &tl));
    TEST_CHECK(ntfs_name_is_valid_win32(tmp, tl));

    TEST_CHECK_OK(ntfs_utf8_to_utf16le("bad:name.txt", 12, tmp, 32, &tl));
    TEST_CHECK(!ntfs_name_is_valid_win32(tmp, tl));

    TEST_CHECK_OK(ntfs_utf8_to_utf16le("trailing.", 9, tmp, 32, &tl));
    TEST_CHECK(!ntfs_name_is_valid_win32(tmp, tl));

    TEST_CHECK_OK(ntfs_utf8_to_utf16le("CON.txt", 7, tmp, 32, &tl));
    TEST_CHECK(!ntfs_name_is_valid_win32(tmp, tl));

    /* 8.3 short name detection & generation */
    TEST_CHECK_OK(ntfs_utf8_to_utf16le("SHORT.TXT", 9, tmp, 32, &tl));
    TEST_CHECK(ntfs_name_is_8dot3(tmp, tl));

    TEST_CHECK_OK(ntfs_utf8_to_utf16le("VeryLongDocumentName.markdown", 29, tmp, 32, &tl));
    TEST_CHECK(!ntfs_name_is_8dot3(tmp, tl));

    uint8_t s1[32], s5[32];
    size_t s1_len = 0, s5_len = 0;
    TEST_CHECK_OK(ntfs_generate_8dot3(up, tmp, tl, 1, s1, &s1_len));
    TEST_CHECK(s1_len > 0 && s1_len <= 12);
    TEST_CHECK(ntfs_name_is_8dot3(s1, s1_len));

    TEST_CHECK_OK(ntfs_generate_8dot3(up, tmp, tl, 5, s5, &s5_len));
    TEST_CHECK(s5_len > 0 && s5_len <= 12);
    TEST_CHECK(ntfs_name_is_8dot3(s5, s5_len));
    TEST_CHECK(ntfs_cmp_utf16le_exact(s1, s1_len, s5, s5_len) != 0);

    free(raw_up);
    free(up2);
    free(up);
}

/* ==========================================================================
 * 4. Signed Mapping Pairs & Sparse Runlist Tests
 * ========================================================================== */
static void test_runlist_encode_decode(void) {
    ntfs_runlist_t rl;
    ntfs_runlist_init(&rl);

    /* Positive LCN, sparse hole, negative delta LCN, large LCN */
    TEST_CHECK_OK(ntfs_runlist_append(&rl, 0, 1000, 16));
    TEST_CHECK_OK(ntfs_runlist_append(&rl, 16, NTFS_LCN_HOLE, 8));
    TEST_CHECK_OK(ntfs_runlist_append(&rl, 24, 200, 4));     /* negative delta: 200 - 1000 = -800 */
    TEST_CHECK_OK(ntfs_runlist_append(&rl, 28, 500000, 32)); /* large positive delta */

    TEST_CHECK_EQ_U64(ntfs_runlist_total_clusters(&rl), 60u);
    TEST_CHECK_EQ_U64(ntfs_runlist_physical_clusters(&rl), 52u);

    /* Encode -> Decode round-trip */
    size_t need = 0;
    TEST_CHECK_OK(ntfs_runlist_encode(&rl, 0, rl.count, NULL, 0, &need));
    TEST_CHECK(need > 1 && need < 64);

    uint8_t mp[64];
    size_t written = 0;
    TEST_CHECK_OK(ntfs_runlist_encode(&rl, 0, rl.count, mp, sizeof(mp), &written));
    TEST_CHECK_EQ_U64(written, need);
    TEST_CHECK_EQ_U64(mp[written - 1], 0x00u);

    ntfs_runlist_t dec;
    ntfs_runlist_init(&dec);
    TEST_CHECK_OK(ntfs_runlist_decode(mp, written, 0, 1000000ULL, &dec));
    TEST_CHECK_EQ_U64(dec.count, rl.count);
    for (size_t i = 0; i < rl.count; ++i) {
        TEST_CHECK_EQ_I64(dec.runs[i].vcn, rl.runs[i].vcn);
        TEST_CHECK_EQ_I64(dec.runs[i].lcn, rl.runs[i].lcn);
        TEST_CHECK_EQ_U64(dec.runs[i].len, rl.runs[i].len);
    }

    /* VCN -> LCN lookup */
    ntfs_lcn_t lcn = 0;
    uint64_t contig = 0;
    TEST_CHECK_OK(ntfs_runlist_vcn_to_lcn(&dec, 5, &lcn, &contig));
    TEST_CHECK_EQ_I64(lcn, 1005);
    TEST_CHECK_EQ_U64(contig, 11u);

    TEST_CHECK_OK(ntfs_runlist_vcn_to_lcn(&dec, 18, &lcn, &contig));
    TEST_CHECK_EQ_I64(lcn, NTFS_LCN_HOLE);
    TEST_CHECK_EQ_U64(contig, 6u);

    TEST_CHECK_OK(ntfs_runlist_vcn_to_lcn(&dec, 25, &lcn, &contig));
    TEST_CHECK_EQ_I64(lcn, 201);
    TEST_CHECK_EQ_U64(contig, 3u);

    TEST_CHECK_ERR(ntfs_runlist_vcn_to_lcn(&dec, 60, &lcn, &contig), NTFS_ERR_NOENT);

    /* Bounds check rejects out-of-volume LCN */
    ntfs_runlist_t bad_dec;
    ntfs_runlist_init(&bad_dec);
    TEST_CHECK(ntfs_runlist_decode(mp, written, 0, 10000ULL, &bad_dec) != NTFS_OK);
    ntfs_runlist_free(&bad_dec);

    /* Truncation splits run cleanly */
    TEST_CHECK_OK(ntfs_runlist_truncate(&dec, 26));
    TEST_CHECK_EQ_U64(ntfs_runlist_total_clusters(&dec), 26u);
    TEST_CHECK_EQ_U64(dec.count, 3u);
    TEST_CHECK_EQ_U64(dec.runs[2].len, 2u);

    /* Merge extends runlist */
    ntfs_runlist_t ext;
    ntfs_runlist_init(&ext);
    TEST_CHECK_OK(ntfs_runlist_append(&ext, 26, 700, 10));
    TEST_CHECK_OK(ntfs_runlist_merge(&dec, &ext));
    TEST_CHECK_EQ_U64(ntfs_runlist_total_clusters(&dec), 36u);

    ntfs_runlist_free(&ext);
    ntfs_runlist_free(&dec);
    ntfs_runlist_free(&rl);
}

/* ==========================================================================
 * 5. MFT, $MFTMirr, Resident/Non-Resident Attributes & VDL Zeroing
 * ========================================================================== */
static void test_mft_and_attrs_vdl(void) {
    /* Pure in-memory MFT record init + header parse + validation */
    uint8_t frs[1024];
    TEST_CHECK_OK(ntfs_mft_init_record(frs, sizeof(frs), 42, 3,
                                       NTFS_MFT_REC_IN_USE, 0));
    ntfs_mft_hdr_t hdr;
    TEST_CHECK_OK(ntfs_mft_parse_hdr(frs, sizeof(frs), &hdr));
    TEST_CHECK_EQ_U64(hdr.magic, NTFS_MFT_MAGIC_FILE);
    TEST_CHECK_EQ_U64(hdr.mft_record_number, 42u);
    TEST_CHECK_EQ_U64(hdr.sequence_number, 3u);
    TEST_CHECK_OK(ntfs_mft_validate_record(frs, sizeof(frs), 42, true));

    /* Live mkntfs volume test: MFT/$MFTMirr, resident->non-resident, VDL zeroing */
    test_img_t img;
    TEST_REQUIRE_OK(test_img_create(NULL, 16, 4096, 512, "CORE_TEST", &img));

    ntfs_mount_opts_t opts;
    ntfs_mount_opts_default(&opts);
    ntfs_volume_t *vol = NULL;
    TEST_REQUIRE_OK(ntfs_volume_open(img.path, &opts, &vol));

    /* Read system MFT records 0..3 and verify $MFTMirr sync */
    uint8_t *rec = (uint8_t *)malloc(vol->boot.mft_record_size);
    TEST_REQUIRE(rec != NULL);
    for (ntfs_mft_no_t i = 0; i < 4; ++i) {
        TEST_CHECK_OK(ntfs_mft_read_record(vol, i, rec));
        TEST_CHECK_OK(ntfs_mft_validate_record(rec, vol->boot.mft_record_size, i, false));
    }
    TEST_CHECK_OK(ntfs_mft_sync_mirror(vol));

    /* Create a file, write resident payload, promote to non-resident, test VDL zeroing */
    ntfs_mft_no_t fno = 0;
    ntfs_stat_t st;
    TEST_REQUIRE_OK(ntfs_op_create(vol, NTFS_MFT_ROOT, "vdl_test.bin", 0644, &fno, &st));

    /* Small resident write (128 bytes) */
    uint8_t small_w[128];
    memset(small_w, 0x5A, sizeof(small_w));
    size_t n = 0;
    TEST_CHECK_OK(ntfs_op_write(vol, fno, small_w, sizeof(small_w), 0, &n));
    TEST_CHECK_EQ_U64(n, sizeof(small_w));

    uint8_t small_r[128];
    memset(small_r, 0, sizeof(small_r));
    TEST_CHECK_OK(ntfs_op_read(vol, fno, small_r, sizeof(small_r), 0, &n));
    TEST_CHECK_EQ_U64(n, sizeof(small_r));
    TEST_CHECK_MEM_EQ(small_r, small_w, sizeof(small_w));

    /* Write past 16 KiB offset (promotes to non-resident & creates VDL/hole gap [128..16384)) */
    const uint64_t tail_off = 16384ULL;
    uint8_t tail_w[512];
    for (size_t i = 0; i < sizeof(tail_w); ++i) {
        tail_w[i] = (uint8_t)(i & 0xFFu);
    }
    TEST_CHECK_OK(ntfs_op_write(vol, fno, tail_w, sizeof(tail_w), tail_off, &n));
    TEST_CHECK_EQ_U64(n, sizeof(tail_w));

    /* Read back entire file: [0..128) == 0x5A, [128..16384) == 0x00, [16384..16896) == tail_w */
    uint8_t *full = (uint8_t *)malloc(tail_off + sizeof(tail_w));
    TEST_REQUIRE(full != NULL);
    memset(full, 0xEE, tail_off + sizeof(tail_w));
    TEST_CHECK_OK(ntfs_op_read(vol, fno, full, tail_off + sizeof(tail_w), 0, &n));
    TEST_CHECK_EQ_U64(n, tail_off + sizeof(tail_w));
    TEST_CHECK_MEM_EQ(full, small_w, sizeof(small_w));
    bool gap_all_zero = true;
    for (size_t i = sizeof(small_w); i < tail_off; ++i) {
        if (full[i] != 0) {
            gap_all_zero = false;
            break;
        }
    }
    TEST_CHECK(gap_all_zero);
    TEST_CHECK_MEM_EQ(full + tail_off, tail_w, sizeof(tail_w));

    /* Truncate down to 4096 bytes and verify size */
    TEST_CHECK_OK(ntfs_op_truncate(vol, fno, 4096ULL));
    TEST_CHECK_OK(ntfs_op_getattr(vol, fno, &st));
    TEST_CHECK_EQ_U64(st.size, 4096ULL);

    /* Truncate up to 20000 bytes and verify extended bytes read as zero (VDL invariant) */
    TEST_CHECK_OK(ntfs_op_truncate(vol, fno, 20000ULL));
    uint8_t ext_r[4096];
    memset(ext_r, 0xCC, sizeof(ext_r));
    TEST_CHECK_OK(ntfs_op_read(vol, fno, ext_r, sizeof(ext_r), 16000ULL, &n));
    TEST_CHECK_EQ_U64(n, 4000u);
    bool ext_zero = true;
    for (size_t i = 0; i < n; ++i) {
        if (ext_r[i] != 0) {
            ext_zero = false;
            break;
        }
    }
    TEST_CHECK(ext_zero);

    free(full);
    free(rec);
    TEST_CHECK_OK(ntfs_volume_close(vol));
    test_img_destroy(&img);
}

int main(void) {
    RUN_TEST(test_usa_fixup_roundtrip);
    RUN_TEST(test_boot_parse_and_backup);
    RUN_TEST(test_names_utf16_upcase_8dot3);
    RUN_TEST(test_runlist_encode_decode);
    RUN_TEST(test_mft_and_attrs_vdl);
    TEST_SUMMARY("test_core");
}
