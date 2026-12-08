#include "test_harness.h"
#include "test_img.h"

#include "ntfs/attr.h"
#include "ntfs/boot.h"
#include "ntfs/compress.h"
#include "ntfs/endian.h"
#include "ntfs/index.h"
#include "ntfs/io.h"
#include "ntfs/journal.h"
#include "ntfs/mft.h"
#include "ntfs/name.h"
#include "ntfs/ops.h"
#include "ntfs/reparse.h"
#include "ntfs/runlist.h"
#include "ntfs/security.h"
#include "ntfs/types.h"
#include "ntfs/usa.h"
#include "ntfs/volume.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

/* Deterministic xorshift64* PRNG for reproducible fuzzing */
typedef struct rng64 {
    uint64_t s;
} rng64_t;

static uint64_t rng_next(rng64_t *r) {
    uint64_t x = r->s;
    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    r->s = x;
    return x * 0x2545F4914F6CDD1DULL;
}

static void rng_fill(rng64_t *r, uint8_t *buf, size_t len) {
    size_t i = 0;
    while (i + 8 <= len) {
        uint64_t v = rng_next(r);
        memcpy(buf + i, &v, 8);
        i += 8;
    }
    while (i < len) {
        buf[i++] = (uint8_t)(rng_next(r) & 0xFFu);
    }
}

static void rng_mutate(rng64_t *r, uint8_t *buf, size_t len, unsigned mutations) {
    if (len == 0) {
        return;
    }
    for (unsigned m = 0; m < mutations; ++m) {
        uint64_t choice = rng_next(r) % 5u;
        size_t pos = (size_t)(rng_next(r) % len);
        if (choice == 0) {
            /* Bit flip */
            buf[pos] ^= (uint8_t)(1u << (rng_next(r) & 7u));
        } else if (choice == 1) {
            /* Random byte */
            buf[pos] = (uint8_t)(rng_next(r) & 0xFFu);
        } else if (choice == 2) {
            /* Boundary values: 0x00, 0xFF, 0x7F, 0x80 */
            static const uint8_t edges[4] = { 0x00u, 0xFFu, 0x7Fu, 0x80u };
            buf[pos] = edges[rng_next(r) & 3u];
        } else if (choice == 3 && len >= 4) {
            /* Corrupt 4-byte integer */
            size_t p = pos % (len - 3u);
            uint32_t v = (uint32_t)rng_next(r);
            ntfs_put_le32(buf + p, v);
        } else {
            /* Zero small run */
            size_t zlen = 1u + (size_t)(rng_next(r) % 16u);
            if (pos + zlen > len) {
                zlen = len - pos;
            }
            memset(buf + pos, 0, zlen);
        }
    }
}

/* ==========================================================================
 * 1. Low-Level Parser Fuzzing (Boot, USA, MFT, Attrs, Runlist, Index, SD, Reparse)
 * ========================================================================== */
static void test_fuzz_parsers(void) {
    rng64_t rng = { 0xDEADBEEFCAFEBABEULL };
    uint8_t valid_boot[512];
    test_img_make_synthetic_boot(valid_boot, 512, 4096, 32767, 4, 2048, 1024, 4096);

    /* 500 mutated $Boot sectors */
    for (int i = 0; i < 500; ++i) {
        uint8_t buf[512];
        if ((i & 1) == 0) {
            memcpy(buf, valid_boot, sizeof(buf));
            rng_mutate(&rng, buf, sizeof(buf), 1u + (unsigned)(rng_next(&rng) % 8u));
        } else {
            rng_fill(&rng, buf, sizeof(buf));
        }
        ntfs_boot_t boot;
        (void)ntfs_boot_parse(buf, sizeof(buf), 32768ULL * 512ULL, &boot);
    }

    /* 500 mutated USA & MFT records + attribute iterators */
    uint8_t base_frs[1024];
    TEST_REQUIRE_OK(ntfs_mft_init_record(base_frs, sizeof(base_frs), 24, 1,
                                         NTFS_MFT_REC_IN_USE, 0));
    for (int i = 0; i < 500; ++i) {
        uint8_t frs[1024];
        if ((i % 3) != 0) {
            memcpy(frs, base_frs, sizeof(frs));
            rng_mutate(&rng, frs, sizeof(frs), 1u + (unsigned)(rng_next(&rng) % 16u));
        } else {
            rng_fill(&rng, frs, sizeof(frs));
        }
        uint16_t uo = 0, uc = 0, usn = 0;
        (void)ntfs_usa_validate_header(frs, sizeof(frs), 0x30u, &uo, &uc);
        (void)ntfs_usa_unfixup(frs, sizeof(frs), 0x30u, &usn);

        ntfs_mft_hdr_t mh;
        (void)ntfs_mft_parse_hdr(frs, sizeof(frs), &mh);
        (void)ntfs_mft_validate_record(frs, sizeof(frs), 24, true);

        ntfs_attr_iter_t it;
        if (ntfs_attr_iter_init(frs, sizeof(frs), &it) == NTFS_OK) {
            ntfs_attr_hdr_t ah;
            size_t aoff = 0;
            unsigned guard = 0;
            while (ntfs_attr_iter_next(&it, &ah, &aoff) == NTFS_OK && guard++ < 64u) {
                if (!ah.non_resident && aoff + ah.value_offset + ah.value_length <= sizeof(frs)) {
                    const uint8_t *val = frs + aoff + ah.value_offset;
                    ntfs_std_info_t si;
                    ntfs_file_name_t fn;
                    ntfs_vol_info_t vi;
                    ntfs_ea_info_t eai;
                    ntfs_ea_entry_t eae;
                    (void)ntfs_std_info_parse(val, ah.value_length, &si);
                    (void)ntfs_file_name_parse(val, ah.value_length, &fn);
                    (void)ntfs_vol_info_parse(val, ah.value_length, &vi);
                    (void)ntfs_ea_info_parse(val, ah.value_length, &eai);
                    (void)ntfs_ea_find(val, ah.value_length, "$LXUID", &eae);
                }
            }
        }
    }

    /* 500 mutated mapping pairs */
    for (int i = 0; i < 500; ++i) {
        uint8_t mp[128];
        size_t len = 1u + (size_t)(rng_next(&rng) % sizeof(mp));
        rng_fill(&rng, mp, len);
        ntfs_runlist_t rl;
        ntfs_runlist_init(&rl);
        if (ntfs_runlist_decode(mp, len, 0, 1000000ULL, &rl) == NTFS_OK && rl.count > 0) {
            uint8_t enc[256];
            size_t enc_len = 0;
            (void)ntfs_runlist_encode(&rl, 0, rl.count, enc, sizeof(enc), &enc_len);
            ntfs_lcn_t lcn = 0;
            uint64_t contig = 0;
            (void)ntfs_runlist_vcn_to_lcn(&rl, 0, &lcn, &contig);
        }
        ntfs_runlist_free(&rl);
    }

    /* 500 mutated index root / INDX block / entry / SD / reparse payloads */
    uint8_t *blk = (uint8_t *)malloc(4096);
    TEST_REQUIRE(blk != NULL);
    for (int i = 0; i < 500; ++i) {
        size_t len = 1u + (size_t)(rng_next(&rng) % 512u);
        rng_fill(&rng, blk, len);
        ntfs_index_root_t ir;
        ntfs_index_block_hdr_t ib;
        ntfs_index_entry_t ie;
        ntfs_reparse_info_t rp;
        (void)ntfs_index_root_parse(blk, len, &ir);
        (void)ntfs_index_block_parse(blk, len, &ib);
        (void)ntfs_index_entry_parse(blk, len, &ie);
        (void)ntfs_sd_validate(blk, len);
        (void)ntfs_sd_hash(blk, (uint32_t)len);
        (void)ntfs_reparse_parse(blk, len, &rp);
    }
    free(blk);

    TEST_CHECK(true);
}

/* ==========================================================================
 * 2. Codec & Name Fuzzing (LZNT1, WOF XPRESS/LZX, UTF-16LE/WTF-8/8.3)
 * ========================================================================== */
static void test_fuzz_codecs_and_names(void) {
    rng64_t rng = { 0x1122334455667788ULL };

    uint8_t *in_buf = (uint8_t *)malloc(65536u);
    uint8_t *out_buf = (uint8_t *)malloc(65536u);
    ntfs_upcase_t *up = (ntfs_upcase_t *)malloc(sizeof(*up));
    if (!in_buf || !out_buf || !up) {
        free(up);
        free(out_buf);
        free(in_buf);
        TEST_REQUIRE(false);
    }
    ntfs_upcase_init_default(up);

    /* 500 mutated LZNT1 & WOF XPRESS/LZX decompression inputs */
    for (int i = 0; i < 500; ++i) {
        size_t in_len = 1u + (size_t)(rng_next(&rng) % 4096u);
        rng_fill(&rng, in_buf, in_len);
        if ((i & 1) == 0 && in_len >= 4) {
            /* Craft plausible LZNT1 chunk header (signature 0x3000 + compressed bit 0x8000) */
            uint16_t chunk_len = (uint16_t)((in_len - 2u) > 4095u ? 4095u : (in_len - 2u));
            uint16_t hdr = (uint16_t)(0xB000u | (chunk_len ? (chunk_len - 1u) : 0u));
            ntfs_put_le16(in_buf, hdr);
        }
        (void)ntfs_lznt1_decompress_cu(in_buf, in_len, out_buf, 65536u);
        (void)ntfs_xpress_huff_decompress(in_buf, in_len, out_buf, 4096u);
        (void)ntfs_lzx_decompress(in_buf, in_len, out_buf, 32768u);
    }

    /* 500 random UTF-16LE / UTF-8 / 8.3 name inputs */
    for (int i = 0; i < 500; ++i) {
        uint8_t raw[128];
        size_t n = 1u + (size_t)(rng_next(&rng) % 64u);
        rng_fill(&rng, raw, n * 2u);
        char utf8[512];
        size_t u8_len = 0;
        (void)ntfs_utf16le_to_utf8(raw, n, utf8, sizeof(utf8), &u8_len);

        uint8_t u16[512];
        size_t u16_chars = 0;
        (void)ntfs_utf8_to_utf16le((const char *)raw, n, u16, 255, &u16_chars);
        (void)ntfs_name_is_valid_win32(raw, n);
        (void)ntfs_name_is_8dot3(raw, n);

        uint8_t short_u16[32];
        size_t short_chars = 0;
        (void)ntfs_generate_8dot3(up, raw, n, 1u + (unsigned)(i % 8), short_u16, &short_chars);
    }

    free(up);
    free(out_buf);
    free(in_buf);
    TEST_CHECK(true);
}

/* ==========================================================================
 * 3. Full NTFS Volume Image Mutation Fuzzing (libntfs + optional ntfs-chkdsk)
 * ========================================================================== */
static bool fuzz_readdir_cb(const char *name_utf8, ntfs_mft_no_t mft_no,
                            const ntfs_stat_t *st, uint64_t next_cookie, void *ctx) {
    NTFS_UNUSED(name_utf8);
    NTFS_UNUSED(mft_no);
    NTFS_UNUSED(st);
    NTFS_UNUSED(next_cookie);
    unsigned *cnt = (unsigned *)ctx;
    return (++(*cnt) < 256u);
}

static const char *g_chkdsk_bin = NULL;

static void test_fuzz_volume_and_chkdsk(void) {
    test_img_t base_img;
    TEST_REQUIRE_OK(test_img_create(NULL, 4, 4096, 512, "FUZZ_VOL", &base_img));

    /* Seed a couple of files on the base image */
    {
        ntfs_mount_opts_t opts;
        ntfs_mount_opts_default(&opts);
        ntfs_volume_t *vol = NULL;
        TEST_REQUIRE_OK(ntfs_volume_open(base_img.path, &opts, &vol));
        ntfs_mft_no_t f1 = 0, d1 = 0;
        TEST_REQUIRE_OK(ntfs_op_create(vol, NTFS_MFT_ROOT, "alpha.txt", 0644, &f1, NULL));
        size_t nw = 0;
        TEST_REQUIRE_OK(ntfs_op_write(vol, f1, "fuzz-seed-payload", 17, 0, &nw));
        TEST_REQUIRE_OK(ntfs_op_mkdir(vol, NTFS_MFT_ROOT, "sub", 0755, &d1, NULL));
        TEST_REQUIRE_OK(ntfs_volume_close(vol));
    }

    uint8_t *base_bytes = (uint8_t *)malloc((size_t)base_img.size_bytes);
    uint8_t *mut_bytes = (uint8_t *)malloc((size_t)base_img.size_bytes);
    if (!base_bytes || !mut_bytes) {
        free(mut_bytes);
        free(base_bytes);
        test_img_destroy(&base_img);
        TEST_REQUIRE(false);
    }
    TEST_REQUIRE_OK(test_img_raw_pread(base_img.path, base_bytes,
                                       (size_t)base_img.size_bytes, 0));

    rng64_t rng = { 0xCAFEBABE12345678ULL };

    /* 40 mutated in-memory volumes fed into libntfs */
    for (int i = 0; i < 40; ++i) {
        memcpy(mut_bytes, base_bytes, (size_t)base_img.size_bytes);
        /* Mutate targeted metadata regions (first 512 KiB) + random volume offsets */
        size_t meta_span = (size_t)base_img.size_bytes < 524288u
                         ? (size_t)base_img.size_bytes : 524288u;
        rng_mutate(&rng, mut_bytes, meta_span, 4u + (unsigned)(rng_next(&rng) % 32u));
        rng_mutate(&rng, mut_bytes, (size_t)base_img.size_bytes, 4u);

        ntfs_io_t *mem_io = NULL;
        TEST_REQUIRE_OK(ntfs_io_open_mem(base_img.size_bytes, 512, mut_bytes, true, &mem_io));
        ntfs_io_t *cow_io = NULL;
        TEST_REQUIRE_OK(ntfs_io_open_cow_overlay(mem_io, 4096, &cow_io));

        ntfs_mount_opts_t opts;
        ntfs_mount_opts_default(&opts);
        opts.read_only = true;
        opts.allow_dirty_ro = true;
        opts.recover = false;

        ntfs_volume_t *vol = NULL;
        if (ntfs_volume_open_io(cow_io, false, &opts, &vol) == NTFS_OK) {
            unsigned cnt = 0;
            (void)ntfs_op_readdir(vol, NTFS_MFT_ROOT, 0, true, fuzz_readdir_cb, &cnt);
            ntfs_mft_no_t fno = 0;
            ntfs_stat_t st;
            if (ntfs_op_lookup(vol, NTFS_MFT_ROOT, "alpha.txt", &fno, &st) == NTFS_OK) {
                uint8_t rbuf[64];
                size_t nr = 0;
                (void)ntfs_op_read(vol, fno, rbuf, sizeof(rbuf), 0, &nr);
            }
            ntfs_statfs_t sfs;
            (void)ntfs_volume_statfs(vol, &sfs);
            (void)ntfs_volume_close(vol);
        }
        ntfs_io_close(cow_io);
        ntfs_io_close(mem_io);
    }

    /* 15 mutated disk images fed into ntfs-chkdsk (both RO and /F) */
    if (g_chkdsk_bin && g_chkdsk_bin[0] != '\0') {
        char mut_path[128];
        snprintf(mut_path, sizeof(mut_path), "/tmp/ntfs_fuzz_chkdsk_%d.img", (int)getpid());
        for (int i = 0; i < 15; ++i) {
            memcpy(mut_bytes, base_bytes, (size_t)base_img.size_bytes);
            size_t meta_span = (size_t)base_img.size_bytes < 524288u
                             ? (size_t)base_img.size_bytes : 524288u;
            rng_mutate(&rng, mut_bytes, meta_span, 2u + (unsigned)(rng_next(&rng) % 24u));

            FILE *fp = fopen(mut_path, "wb");
            TEST_REQUIRE(fp != NULL);
            TEST_REQUIRE(fwrite(mut_bytes, 1, (size_t)base_img.size_bytes, fp) ==
                         (size_t)base_img.size_bytes);
            fclose(fp);

            char cmd[512];
            /* RO dry-run */
            snprintf(cmd, sizeof(cmd), "'%s' '%s' >/dev/null 2>&1", g_chkdsk_bin, mut_path);
            int rc = system(cmd);
            TEST_CHECK(rc != -1 && WIFEXITED(rc) && WEXITSTATUS(rc) <= 3);

            /* /F repair */
            snprintf(cmd, sizeof(cmd), "'%s' '%s' /F >/dev/null 2>&1", g_chkdsk_bin, mut_path);
            rc = system(cmd);
            TEST_CHECK(rc != -1 && WIFEXITED(rc) && WEXITSTATUS(rc) <= 3);
        }
        unlink(mut_path);
    }

    free(mut_bytes);
    free(base_bytes);
    test_img_destroy(&base_img);
}

int main(int argc, char **argv) {
    if (argc >= 2 && argv[1][0] != '\0') {
        g_chkdsk_bin = argv[1];
    }
    RUN_TEST(test_fuzz_parsers);
    RUN_TEST(test_fuzz_codecs_and_names);
    RUN_TEST(test_fuzz_volume_and_chkdsk);
    TEST_SUMMARY("test_fuzz");
}
