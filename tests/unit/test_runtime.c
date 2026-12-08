#include "fault_io.h"
#include "test_harness.h"
#include "test_img.h"

#include "ntfs/alloc.h"
#include "ntfs/cache.h"
#include "ntfs/compress.h"
#include "ntfs/endian.h"
#include "ntfs/io.h"
#include "ntfs/journal.h"
#include "ntfs/mft.h"
#include "ntfs/ops.h"
#include "ntfs/runlist.h"
#include "ntfs/types.h"
#include "ntfs/volume.h"

#include <stdint.h>
#include <stdlib.h>
#include <string.h>

/* ==========================================================================
 * 1. $Bitmap, MFT Zone Allocation, $MFT Expansion & $BadClus
 * ========================================================================== */
static void test_alloc_bitmap_and_mft_zone(void) {
    test_img_t img;
    TEST_REQUIRE_OK(test_img_create(NULL, 16, 4096, 512, "ALLOC_TEST", &img));

    ntfs_mount_opts_t opts;
    ntfs_mount_opts_default(&opts);
    opts.mft_zone_tier = 1; /* 12.5% */
    ntfs_volume_t *vol = NULL;
    TEST_REQUIRE_OK(ntfs_volume_open(img.path, &opts, &vol));
    TEST_REQUIRE(vol->alloc != NULL);

    uint64_t free_before = ntfs_alloc_free_clusters(vol->alloc);
    TEST_CHECK(free_before > 100);

    ntfs_lcn_t zone_start = 0, zone_end = 0;
    ntfs_alloc_mft_zone(vol->alloc, &zone_start, &zone_end);
    TEST_CHECK(zone_end > zone_start);

    /* Allocate general data clusters: should avoid MFT zone when ample free space exists */
    ntfs_runlist_t data_rl;
    ntfs_runlist_init(&data_rl);
    TEST_REQUIRE_OK(ntfs_alloc_clusters(vol->alloc, 16, 0, 0, NTFS_ALLOC_DATA, &data_rl));
    TEST_CHECK_EQ_U64(ntfs_runlist_physical_clusters(&data_rl), 16u);
    TEST_CHECK_EQ_U64(ntfs_alloc_free_clusters(vol->alloc), free_before - 16u);

    /* Verify allocated bits are set in $Bitmap */
    for (size_t i = 0; i < data_rl.count; ++i) {
        bool is_alloc = false;
        TEST_CHECK_OK(ntfs_bitmap_is_allocated(vol->alloc, data_rl.runs[i].lcn, &is_alloc));
        TEST_CHECK(is_alloc);
    }

    /* Free clusters and verify free count restored */
    TEST_CHECK_OK(ntfs_free_clusters(vol->alloc, &data_rl));
    TEST_CHECK_EQ_U64(ntfs_alloc_free_clusters(vol->alloc), free_before);
    for (size_t i = 0; i < data_rl.count; ++i) {
        bool is_alloc = true;
        TEST_CHECK_OK(ntfs_bitmap_is_allocated(vol->alloc, data_rl.runs[i].lcn, &is_alloc));
        TEST_CHECK(!is_alloc);
    }
    ntfs_runlist_free(&data_rl);

    /* $MFT expansion */
    uint64_t mft_before = vol->mft_record_count;
    TEST_CHECK_OK(ntfs_mft_expand(vol, 32));
    TEST_CHECK(vol->mft_record_count >= mft_before + 32u);

    /* $BadClus mark / query / clear */
    ntfs_lcn_t test_bad = (ntfs_lcn_t)(vol->boot.total_clusters - 10u);
    bool is_bad = false;
    TEST_CHECK_OK(ntfs_badclus_mark(vol, test_bad, 2));
    TEST_CHECK_OK(ntfs_badclus_is_bad(vol, test_bad, &is_bad));
    TEST_CHECK(is_bad);
    TEST_CHECK_OK(ntfs_badclus_clear_all(vol));
    TEST_CHECK_OK(ntfs_badclus_is_bad(vol, test_bad, &is_bad));
    TEST_CHECK(!is_bad);

    TEST_CHECK_OK(ntfs_volume_close(vol));
    test_img_destroy(&img);
}

/* ==========================================================================
 * 2. $LogFile (LFS 1.1/2.0) Transactions, Clean Unmount & ARIES Recovery
 * ========================================================================== */
static void test_journal_lfs_and_recovery(void) {
    /* Default $LogFile size formula sanity */
    uint64_t sz_small = ntfs_journal_default_size(32768, 512, 4096);
    uint64_t sz_large = ntfs_journal_default_size(209715200ULL, 512, 4096); /* 100 GiB */
    TEST_CHECK(sz_small >= 2u * 1024u * 1024u);
    TEST_CHECK(sz_large >= sz_small && sz_large <= 64u * 1024u * 1024u);

    test_img_t img;
    TEST_REQUIRE_OK(test_img_create(NULL, 16, 4096, 512, "LOG_TEST", &img));

    ntfs_mount_opts_t opts;
    ntfs_mount_opts_default(&opts);
    ntfs_volume_t *vol = NULL;
    TEST_REQUIRE_OK(ntfs_volume_open(img.path, &opts, &vol));
    TEST_REQUIRE(vol->journal != NULL);

    /* Inspect journal status */
    ntfs_journal_status_t st;
    TEST_CHECK_OK(ntfs_journal_get_status(vol->journal, &st));
    TEST_CHECK(st.file_size >= 4096u);

    /* Committed WAL transaction */
    ntfs_txn_id_t txn = 0;
    TEST_CHECK_OK(ntfs_journal_txn_begin(vol->journal, &txn));
    uint8_t redo_payload[16] = { 1, 2, 3, 4, 5, 6, 7, 8 };
    uint8_t undo_payload[16] = { 0 };
    ntfs_lcn_t lcn = (ntfs_lcn_t)vol->boot.mft_lcn;
    ntfs_lsn_t lsn = 0;
    TEST_CHECK_OK(ntfs_journal_log_op(vol->journal, txn,
                                      NTFS_LOG_NOOP, NTFS_LOG_NOOP,
                                      NTFS_MFT_ROOT, 0, &lcn, 1,
                                      0, 0,
                                      redo_payload, sizeof(redo_payload),
                                      undo_payload, sizeof(undo_payload),
                                      &lsn));
    TEST_CHECK(lsn > 0);
    TEST_CHECK_OK(ntfs_journal_txn_commit(vol->journal, txn));
    TEST_CHECK_OK(ntfs_journal_flush_to_lsn(vol->journal, lsn));

    /* Aborted WAL transaction */
    ntfs_txn_id_t txn2 = 0;
    TEST_CHECK_OK(ntfs_journal_txn_begin(vol->journal, &txn2));
    TEST_CHECK_OK(ntfs_journal_txn_abort(vol->journal, txn2));

    /* Checkpoint & clean unmount -> verify RESTART_VOLUME_IS_CLEAN */
    TEST_CHECK_OK(ntfs_journal_checkpoint(vol->journal));
    TEST_CHECK_OK(ntfs_journal_clean_unmount(vol->journal));
    TEST_CHECK_OK(ntfs_journal_get_status(vol->journal, &st));
    TEST_CHECK(st.is_clean);

    TEST_CHECK_OK(ntfs_volume_close(vol));

    /* Reopen and run recovery (should succeed with 0 errors on clean volume) */
    vol = NULL;
    TEST_REQUIRE_OK(ntfs_volume_open(img.path, &opts, &vol));
    uint64_t redone = 0, undone = 0;
    TEST_CHECK_OK(ntfs_journal_recover(vol->journal, &redone, &undone));

    /* Reset $LogFile to 0xFF */
    TEST_CHECK_OK(ntfs_journal_reset(vol, 0));
    TEST_CHECK_OK(ntfs_volume_close(vol));
    test_img_destroy(&img);
}

/* ==========================================================================
 * 3. LZNT1 Compression/Decompression & WOF XPRESS/LZX Decompression
 * ========================================================================== */
static void test_lznt1_and_wof(void) {
    const size_t cu_size = 65536u;
    uint8_t *src = (uint8_t *)malloc(cu_size);
    uint8_t *comp = (uint8_t *)malloc(cu_size + 4096u);
    uint8_t *decomp = (uint8_t *)malloc(cu_size);
    if (!src || !comp || !decomp) {
        free(decomp);
        free(comp);
        free(src);
        TEST_REQUIRE(false);
    }

    /* Case A: Highly compressible pattern */
    for (size_t i = 0; i < cu_size; ++i) {
        src[i] = (uint8_t)("The quick brown fox jumps over the lazy dog. "[i % 45u]);
    }
    size_t comp_len = 0;
    TEST_CHECK_OK(ntfs_lznt1_compress_cu(src, cu_size, comp, cu_size + 4096u, &comp_len));
    TEST_CHECK(comp_len > 0 && comp_len < cu_size / 2u);

    memset(decomp, 0xCC, cu_size);
    TEST_CHECK_OK(ntfs_lznt1_decompress_cu(comp, comp_len, decomp, cu_size));
    TEST_CHECK_MEM_EQ(decomp, src, cu_size);

    /* Case B: All-zero buffer */
    memset(src, 0, cu_size);
    TEST_CHECK_OK(ntfs_lznt1_compress_cu(src, cu_size, comp, cu_size + 4096u, &comp_len));
    TEST_CHECK(comp_len < cu_size / 4u);
    memset(decomp, 0xAA, cu_size);
    TEST_CHECK_OK(ntfs_lznt1_decompress_cu(comp, comp_len, decomp, cu_size));
    TEST_CHECK_MEM_EQ(decomp, src, cu_size);

    /* Case C: Incompressible pseudo-random data (stored as uncompressed chunks) */
    uint32_t rng = 0x12345678u;
    for (size_t i = 0; i < cu_size; ++i) {
        rng = rng * 1664525u + 1013904223u;
        src[i] = (uint8_t)(rng >> 24);
    }
    TEST_CHECK_OK(ntfs_lznt1_compress_cu(src, cu_size, comp, cu_size + 4096u, &comp_len));
    memset(decomp, 0, cu_size);
    TEST_CHECK_OK(ntfs_lznt1_decompress_cu(comp, comp_len, decomp, cu_size));
    TEST_CHECK_MEM_EQ(decomp, src, cu_size);

    /* Case D: Mixed chunks (chunk 0 compressible, chunk 1 random, chunk 2 zero, chunk 3 partial) */
    const size_t mix_size = 4096u * 3u + 137u;
    memset(src, 'Z', 4096u);
    for (size_t i = 4096u; i < 8192u; ++i) {
        rng = rng * 1664525u + 1013904223u;
        src[i] = (uint8_t)(rng >> 24);
    }
    memset(src + 8192u, 0, 4096u);
    for (size_t i = 12288u; i < mix_size; ++i) {
        src[i] = (uint8_t)(i & 0x3Fu);
    }
    TEST_CHECK_OK(ntfs_lznt1_compress_cu(src, mix_size, comp, cu_size + 4096u, &comp_len));
    memset(decomp, 0xEE, mix_size);
    TEST_CHECK_OK(ntfs_lznt1_decompress_cu(comp, comp_len, decomp, mix_size));
    TEST_CHECK_MEM_EQ(decomp, src, mix_size);

    /* Case E: WOF XPRESS Huffman & LZX malformed/truncated input safety (must return error, never crash) */
    uint8_t bad_wof[16] = { 0xFFu, 0xFFu, 0x00u, 0x01u, 0x02u, 0x03u };
    TEST_CHECK(ntfs_xpress_huff_decompress(bad_wof, sizeof(bad_wof), decomp, 4096u) != NTFS_OK);
    TEST_CHECK(ntfs_lzx_decompress(bad_wof, sizeof(bad_wof), decomp, 32768u) != NTFS_OK);

    free(decomp);
    free(comp);
    free(src);
}

/* ==========================================================================
 * 4. Sharded LRU Caches (MFT & INDX)
 * ========================================================================== */
typedef struct flush_tracker {
    uint64_t flush_count;
    ntfs_mft_no_t last_mft;
    ntfs_vcn_t last_vcn;
} flush_tracker_t;

static ntfs_err_t mft_flush_cb(void *ctx, ntfs_mft_no_t mft_no,
                               const uint8_t *data, size_t len) {
    NTFS_UNUSED(data);
    NTFS_UNUSED(len);
    flush_tracker_t *ft = (flush_tracker_t *)ctx;
    ft->flush_count++;
    ft->last_mft = mft_no;
    return NTFS_OK;
}

static ntfs_err_t indx_flush_cb(void *ctx, ntfs_mft_no_t dir_mft_no,
                                ntfs_vcn_t vcn, const uint8_t *data, size_t len) {
    NTFS_UNUSED(data);
    NTFS_UNUSED(len);
    flush_tracker_t *ft = (flush_tracker_t *)ctx;
    ft->flush_count++;
    ft->last_mft = dir_mft_no;
    ft->last_vcn = vcn;
    return NTFS_OK;
}

static void test_lru_caches(void) {
    flush_tracker_t mft_ft = { 0, 0, 0 };
    ntfs_mft_cache_t *mc = NULL;
    TEST_REQUIRE_OK(ntfs_mft_cache_create(8, 1024, mft_flush_cb, &mft_ft, &mc));

    uint8_t rec[1024], out[1024];
    for (ntfs_mft_no_t i = 1; i <= 12; ++i) {
        memset(rec, (int)i, sizeof(rec));
        TEST_CHECK_OK(ntfs_mft_cache_put(mc, i, rec, true, (ntfs_lsn_t)(i * 10)));
    }
    /* Inserting 12 dirty entries into an 8-entry cache must have flushed evicted entries */
    TEST_CHECK(mft_ft.flush_count >= 4u);

    /* Most recent entry (12) must be a hit */
    TEST_CHECK(ntfs_mft_cache_get(mc, 12, out));
    TEST_CHECK_EQ_U64(out[0], 12u);

    /* Flush up to LSN 100 and then flush all */
    TEST_CHECK_OK(ntfs_mft_cache_flush_to_lsn(mc, 100));
    TEST_CHECK_OK(ntfs_mft_cache_flush_all(mc));
    TEST_CHECK(mft_ft.flush_count >= 12u);

    /* Invalidation */
    ntfs_mft_cache_invalidate(mc, 12);
    TEST_CHECK(!ntfs_mft_cache_get(mc, 12, out));
    ntfs_mft_cache_invalidate_all(mc);
    ntfs_mft_cache_destroy(mc);

    /* INDX block cache */
    flush_tracker_t idx_ft = { 0, 0, 0 };
    ntfs_indx_cache_t *ic = NULL;
    TEST_REQUIRE_OK(ntfs_indx_cache_create(4, 4096, indx_flush_cb, &idx_ft, &ic));

    uint8_t blk[4096], blk_out[4096];
    memset(blk, 0x42, sizeof(blk));
    TEST_CHECK_OK(ntfs_indx_cache_put(ic, 5, 0, blk, true, 50));
    TEST_CHECK(ntfs_indx_cache_get(ic, 5, 0, blk_out));
    TEST_CHECK_EQ_U64(blk_out[0], 0x42u);
    TEST_CHECK_OK(ntfs_indx_cache_flush_all(ic));
    TEST_CHECK_EQ_U64(idx_ft.flush_count, 1u);
    ntfs_indx_cache_invalidate_dir(ic, 5);
    TEST_CHECK(!ntfs_indx_cache_get(ic, 5, 0, blk_out));
    ntfs_indx_cache_destroy(ic);
}

/* ==========================================================================
 * 5. Fault-Injection IO & COW Overlay Zero-Write Guarantee
 * ========================================================================== */
static void test_fault_io_and_cow_overlay(void) {
    uint8_t init_data[8192];
    memset(init_data, 0x11, sizeof(init_data));

    ntfs_io_t *base = NULL;
    TEST_REQUIRE_OK(ntfs_io_open_mem(sizeof(init_data), 512, init_data, false, &base));

    /* COW overlay: writes stay in RAM, base remains untouched */
    ntfs_io_t *cow = NULL;
    TEST_REQUIRE_OK(ntfs_io_open_cow_overlay(base, 4096, &cow));
    uint8_t mod[512];
    memset(mod, 0x99, sizeof(mod));
    TEST_CHECK_OK(ntfs_io_pwrite(cow, mod, sizeof(mod), 512));

    uint8_t r_cow[512], r_base[512];
    TEST_CHECK_OK(ntfs_io_pread(cow, r_cow, sizeof(r_cow), 512));
    TEST_CHECK_OK(ntfs_io_pread(base, r_base, sizeof(r_base), 512));
    TEST_CHECK_EQ_U64(r_cow[0], 0x99u);
    TEST_CHECK_EQ_U64(r_base[0], 0x11u);
    TEST_CHECK_EQ_U64(base->bytes_written, 0u);
    ntfs_io_close(cow);

    /* Power-loss fault injector: fails after 1 write with 128-byte torn write */
    ntfs_io_t *fio = NULL;
    TEST_REQUIRE_OK(test_fault_wrap_powerloss(base, 1, 128, &fio));
    TEST_CHECK_OK(ntfs_io_pwrite(fio, mod, sizeof(mod), 0));
    TEST_CHECK(ntfs_io_pwrite(fio, mod, sizeof(mod), 1024) != NTFS_OK);

    /* Clear fault and verify bad-range fault injection */
    TEST_CHECK_OK(test_fault_clear(fio));
    ntfs_io_close(fio);

    TEST_REQUIRE_OK(test_fault_wrap_bad_range(base, 4096, 512, true, true, &fio));
    TEST_CHECK(ntfs_io_pread(fio, r_base, 512, 4096) != NTFS_OK);
    TEST_CHECK(ntfs_io_pwrite(fio, mod, 512, 4096) != NTFS_OK);
    TEST_CHECK_OK(ntfs_io_pread(fio, r_base, 512, 0));
    ntfs_io_close(fio);

    ntfs_io_close(base);
}

int main(void) {
    RUN_TEST(test_alloc_bitmap_and_mft_zone);
    RUN_TEST(test_journal_lfs_and_recovery);
    RUN_TEST(test_lznt1_and_wof);
    RUN_TEST(test_lru_caches);
    RUN_TEST(test_fault_io_and_cow_overlay);
    TEST_SUMMARY("test_runtime");
}
