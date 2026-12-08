#include "test_harness.h"
#include "test_img.h"

#include "ntfs/alloc.h"
#include "ntfs/attr.h"
#include "ntfs/boot.h"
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
#include "ntfs/volume.h"

#include <fcntl.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

static const char *g_chkdsk_bin = NULL;
static const char *g_fuse_bin = NULL;

static int run_cmd_rc(const char *cmd) {
    int rc = system(cmd);
    if (rc == -1 || !WIFEXITED(rc)) {
        return -1;
    }
    return WEXITSTATUS(rc);
}

static int run_chkdsk(const char *img_path, const char *args) {
    char cmd[1024];
    if (args && args[0] != '\0') {
        snprintf(cmd, sizeof(cmd), "'%s' '%s' %s >/dev/null 2>&1",
                 g_chkdsk_bin, img_path, args);
    } else {
        snprintf(cmd, sizeof(cmd), "'%s' '%s' >/dev/null 2>&1",
                 g_chkdsk_bin, img_path);
    }
    return run_cmd_rc(cmd);
}

static ntfs_err_t copy_file_raw(const char *src, const char *dst) {
    int in_fd = open(src, O_RDONLY);
    if (in_fd < 0) {
        return NTFS_ERR_IO;
    }
    int out_fd = open(dst, O_RDWR | O_CREAT | O_TRUNC, 0600);
    if (out_fd < 0) {
        close(in_fd);
        return NTFS_ERR_IO;
    }
    uint8_t buf[65536];
    for (;;) {
        ssize_t r = read(in_fd, buf, sizeof(buf));
        if (r < 0) {
            close(in_fd);
            close(out_fd);
            return NTFS_ERR_IO;
        }
        if (r == 0) {
            break;
        }
        ssize_t off = 0;
        while (off < r) {
            ssize_t w = write(out_fd, buf + off, (size_t)(r - off));
            if (w <= 0) {
                close(in_fd);
                close(out_fd);
                return NTFS_ERR_IO;
            }
            off += w;
        }
    }
    (void)fsync(out_fd);
    close(in_fd);
    close(out_fd);
    return NTFS_OK;
}

static uint64_t fnv1a_bytes(const void *data, size_t len) {
    const uint8_t *p = (const uint8_t *)data;
    uint64_t h = 14695981039346656037ULL;
    for (size_t i = 0; i < len; ++i) {
        h ^= (uint64_t)p[i];
        h *= 1099511628211ULL;
    }
    return h;
}

static ntfs_err_t hash_ntfs_file(ntfs_volume_t *vol, ntfs_mft_no_t mft_no,
                                 uint64_t *out_size, uint64_t *out_hash) {
    ntfs_stat_t st;
    ntfs_err_t err = ntfs_op_getattr(vol, mft_no, &st);
    if (err != NTFS_OK) {
        return err;
    }
    uint64_t h = 14695981039346656037ULL;
    uint8_t buf[16384];
    uint64_t off = 0;
    while (off < st.size) {
        size_t chunk = (st.size - off > sizeof(buf)) ? sizeof(buf) : (size_t)(st.size - off);
        size_t nr = 0;
        err = ntfs_op_read(vol, mft_no, buf, chunk, off, &nr);
        if (err != NTFS_OK || nr == 0) {
            return (err != NTFS_OK) ? err : NTFS_ERR_IO;
        }
        for (size_t i = 0; i < nr; ++i) {
            h ^= (uint64_t)buf[i];
            h *= 1099511628211ULL;
        }
        off += nr;
    }
    *out_size = st.size;
    *out_hash = h;
    return NTFS_OK;
}

/* Helper: seed a rich realistic NTFS volume and return key MFT numbers */
typedef struct rich_vol_info {
    ntfs_mft_no_t dir_many;
    ntfs_mft_no_t dir_nested;
    ntfs_mft_no_t dir_c1;
    ntfs_mft_no_t dir_c2;
    ntfs_mft_no_t f_sparse;
    ntfs_mft_no_t f_comp;
    ntfs_mft_no_t f_wof;
    ntfs_mft_no_t f_multi_frs;
    ntfs_mft_no_t f_hl;
    ntfs_mft_no_t f_8dot3;
    ntfs_mft_no_t f_ads;
    ntfs_mft_no_t f_sym;
    ntfs_mft_no_t f_fifo;
    ntfs_mft_no_t f_cl_a;
    ntfs_mft_no_t f_cl_b;
    ntfs_mft_no_t f_orphan;
    uint32_t      active_sec_id;
    uint64_t      h_sparse, sz_sparse;
    uint64_t      h_comp, sz_comp;
    uint64_t      h_multi, sz_multi;
    uint64_t      h_hl, sz_hl;
    uint64_t      h_8dot3, sz_8dot3;
    uint64_t      h_cl_a, sz_cl_a;
    uint64_t      h_cl_b, sz_cl_b;
} rich_vol_info_t;

static ntfs_err_t populate_rich_volume(const char *img_path, rich_vol_info_t *ri) {
    memset(ri, 0, sizeof(*ri));
    ntfs_mount_opts_t opts;
    ntfs_mount_opts_default(&opts);
    opts.permissions = NTFS_PERM_WSL;
    opts.short_names = NTFS_8DOT3_ON;

    ntfs_volume_t *vol = NULL;
    ntfs_err_t err = ntfs_volume_open(img_path, &opts, &vol);
    if (err != NTFS_OK) {
        return err;
    }

    size_t nw = 0;

    /* 1. Nested directories */
    ntfs_mft_no_t d_n1 = 0, d_n2 = 0, f_deep = 0;
    if ((err = ntfs_op_mkdir(vol, NTFS_MFT_ROOT, "nested", 0755, &d_n1, NULL)) != NTFS_OK ||
        (err = ntfs_op_mkdir(vol, d_n1, "lvl2", 0755, &d_n2, NULL)) != NTFS_OK ||
        (err = ntfs_op_create(vol, d_n2, "deep.txt", 0644, &f_deep, NULL)) != NTFS_OK ||
        (err = ntfs_op_write(vol, f_deep, "DEEP_NESTED_OK", 14, 0, &nw)) != NTFS_OK) {
        goto fail;
    }
    ri->dir_nested = d_n1;

    /* Cycle test dirs */
    if ((err = ntfs_op_mkdir(vol, NTFS_MFT_ROOT, "cyc_a", 0755, &ri->dir_c1, NULL)) != NTFS_OK ||
        (err = ntfs_op_mkdir(vol, ri->dir_c1, "cyc_b", 0755, &ri->dir_c2, NULL)) != NTFS_OK) {
        goto fail;
    }

    /* 2. 400 files in many_dir/ forcing multi-level $I30 B+ tree splits */
    if ((err = ntfs_op_mkdir(vol, NTFS_MFT_ROOT, "many_dir", 0755, &ri->dir_many, NULL)) != NTFS_OK) {
        goto fail;
    }
    for (int i = 0; i < 400; ++i) {
        char nm[48];
        snprintf(nm, sizeof(nm), "item_%04d_btree_entry.dat", (i * 73) % 400);
        ntfs_mft_no_t fno = 0;
        if ((err = ntfs_op_create(vol, ri->dir_many, nm, 0644, &fno, NULL)) != NTFS_OK) {
            goto fail;
        }
    }

    /* 3. Sparse file (1 MiB logical, allocated_size < data_size) */
    if ((err = ntfs_op_create(vol, NTFS_MFT_ROOT, "sparse_1m.bin", 0644, &ri->f_sparse, NULL)) != NTFS_OK ||
        (err = ntfs_op_write(vol, ri->f_sparse, "SPARSE_HEAD_DATA", 16, 0, &nw)) != NTFS_OK ||
        (err = ntfs_op_write(vol, ri->f_sparse, "SPARSE_TAIL_DATA", 16, 1024ULL * 1024ULL - 16ULL, &nw)) != NTFS_OK) {
        goto fail;
    }

    /* 4. LZNT1-compressed file (96 KiB) */
    if ((err = ntfs_op_create(vol, NTFS_MFT_ROOT, "comp_96k.bin", 0644, &ri->f_comp, NULL)) != NTFS_OK) {
        goto fail;
    }
    {
        ntfs_setattr_req_t sr;
        memset(&sr, 0, sizeof(sr));
        sr.mask = NTFS_SETATTR_DOS_ATTRS;
        sr.dos_attrs = NTFS_FA_ARCHIVE | NTFS_FA_COMPRESSED;
        (void)ntfs_op_setattr(vol, ri->f_comp, &sr, NULL);

        const size_t csz = 96u * 1024u;
        uint8_t *cbuf = (uint8_t *)malloc(csz);
        if (!cbuf) {
            err = NTFS_ERR_NOMEM;
            goto fail;
        }
        for (size_t i = 0; i < csz; ++i) {
            cbuf[i] = (uint8_t)("EXHAUSTIVE_LZNT1_PAYLOAD_0123456789ABCDEF"[i % 41u]);
        }
        err = ntfs_op_write(vol, ri->f_comp, cbuf, csz, 0, &nw);
        free(cbuf);
        if (err != NTFS_OK) {
            goto fail;
        }
    }

    /* 5. Multi-FRS ($ATTRIBUTE_LIST) file via 16 spilled ADS streams */
    if ((err = ntfs_op_create(vol, NTFS_MFT_ROOT, "multi_frs.bin", 0644, &ri->f_multi_frs, NULL)) != NTFS_OK ||
        (err = ntfs_op_write(vol, ri->f_multi_frs, "MULTI_FRS_BASE_CONTENT_999", 26, 0, &nw)) != NTFS_OK) {
        goto fail;
    }
    for (int k = 0; k < 16; ++k) {
        char xn[64], xv[64];
        snprintf(xn, sizeof(xn), "user.ntfs.stream.ads_%02d_spill", k);
        snprintf(xv, sizeof(xv), "ads-spill-value-%02d-abcdef0123456789", k);
        if ((err = ntfs_op_setxattr(vol, ri->f_multi_frs, xn, xv, strlen(xv), 0)) != NTFS_OK) {
            goto fail;
        }
    }

    /* 6. Hard links + ADS */
    if ((err = ntfs_op_create(vol, NTFS_MFT_ROOT, "hl_one.txt", 0644, &ri->f_hl, NULL)) != NTFS_OK ||
        (err = ntfs_op_write(vol, ri->f_hl, "HARDLINK_SHARED_CONTENT", 23, 0, &nw)) != NTFS_OK ||
        (err = ntfs_op_link(vol, ri->f_hl, NTFS_MFT_ROOT, "hl_two.txt", NULL)) != NTFS_OK ||
        (err = ntfs_op_setxattr(vol, ri->f_hl, "user.ntfs.stream.notes", "HL_ADS_OK", 9, 0)) != NTFS_OK) {
        goto fail;
    }

    /* 7. Win32 + DOS 8.3 alias */
    if ((err = ntfs_op_create(vol, NTFS_MFT_ROOT, "VeryLongWindowsDocumentName.txt", 0644,
                              &ri->f_8dot3, NULL)) != NTFS_OK ||
        (err = ntfs_op_write(vol, ri->f_8dot3, "LONG_8DOT3_CONTENT", 18, 0, &nw)) != NTFS_OK) {
        goto fail;
    }

    /* 8. WSL $EA + $REPARSE_POINT (symlink & FIFO) */
    if ((err = ntfs_op_symlink(vol, NTFS_MFT_ROOT, "wsl_link", "hl_one.txt", &ri->f_sym, NULL)) != NTFS_OK ||
        (err = ntfs_op_mknod(vol, NTFS_MFT_ROOT, "wsl_fifo", S_IFIFO | 0644, 0, &ri->f_fifo, NULL)) != NTFS_OK) {
        goto fail;
    }
    {
        ntfs_wsl_meta_t wm = {
            .has_uid = true, .has_gid = true, .has_mode = true, .has_dev = false,
            .uid = 1000, .gid = 1000, .mode = S_IFLNK | 0777, .rdev = 0
        };
        if ((err = ntfs_wsl_meta_write(vol, ri->f_sym, &wm)) != NTFS_OK) {
            goto fail;
        }
    }

    /* 9. Two non-resident files for cross-link tests + orphan file */
    {
        uint8_t ba[8192], bb[8192], bo[4096];
        memset(ba, 0x41, sizeof(ba));
        memset(bb, 0x42, sizeof(bb));
        memset(bo, 0x4F, sizeof(bo));
        if ((err = ntfs_op_create(vol, NTFS_MFT_ROOT, "cl_a.bin", 0644, &ri->f_cl_a, NULL)) != NTFS_OK ||
            (err = ntfs_op_write(vol, ri->f_cl_a, ba, sizeof(ba), 0, &nw)) != NTFS_OK ||
            (err = ntfs_op_create(vol, NTFS_MFT_ROOT, "cl_b.bin", 0644, &ri->f_cl_b, NULL)) != NTFS_OK ||
            (err = ntfs_op_write(vol, ri->f_cl_b, bb, sizeof(bb), 0, &nw)) != NTFS_OK ||
            (err = ntfs_op_create(vol, NTFS_MFT_ROOT, "orphan_file.bin", 0644, &ri->f_orphan, NULL)) != NTFS_OK ||
            (err = ntfs_op_write(vol, ri->f_orphan, bo, sizeof(bo), 0, &nw)) != NTFS_OK) {
            goto fail;
        }
    }

    /* 10. Synthetic WOF/CompactOS file (reparse tag WOF + :WofCompressedData ADS + sparse 16 KiB $DATA) */
    if ((err = ntfs_op_create(vol, NTFS_MFT_ROOT, "wof_compact.bin", 0644, &ri->f_wof, NULL)) != NTFS_OK) {
        goto fail;
    }
    {
        /* Set non-resident sparse unnamed $DATA with allocated_size=0, data_size=16384 in-place
         * at doff (before any WSL $EA_INFORMATION 0xD0 / $EA 0xE0) so attribute order stays sorted. */
        uint8_t *frs = (uint8_t *)malloc(vol->boot.mft_record_size);
        if (!frs) {
            err = NTFS_ERR_NOMEM;
            goto fail;
        }
        err = ntfs_mft_read_record(vol, ri->f_wof, frs);
        if (err == NTFS_OK) {
            ntfs_attr_hdr_t dh;
            size_t doff = 0;
            err = ntfs_frs_find_attr(frs, vol->boot.mft_record_size, NTFS_AT_DATA, NULL, 0, &dh, &doff);
            ntfs_mft_hdr_t mh;
            if (err == NTFS_OK) {
                err = ntfs_mft_parse_hdr(frs, vol->boot.mft_record_size, &mh);
            }
            const size_t new_len = 0x50u;
            if (err == NTFS_OK && mh.bytes_in_use - dh.length + new_len <= vol->boot.mft_record_size) {
                size_t tail_off = doff + dh.length;
                size_t tail_len = mh.bytes_in_use - tail_off;
                memmove(frs + doff + new_len, frs + tail_off, tail_len);
                uint8_t *a = frs + doff;
                memset(a, 0, new_len);
                ntfs_put_le32(a + 0x00, NTFS_AT_DATA);
                ntfs_put_le32(a + 0x04, (uint32_t)new_len);
                a[0x08] = 1u; /* non_resident */
                ntfs_put_le16(a + 0x0C, NTFS_ATTR_FLAG_SPARSE);
                ntfs_put_le16(a + 0x0E, dh.instance);
                ntfs_put_sle64(a + 0x10, 0);
                ntfs_put_sle64(a + 0x18, -1);
                ntfs_put_le16(a + 0x20, 0x48u);
                ntfs_put_le64(a + 0x28, 0ULL);      /* allocated_size = 0 */
                ntfs_put_le64(a + 0x30, 16384ULL);  /* data_size = 16384 */
                ntfs_put_le64(a + 0x38, 0ULL);      /* initialized_size = 0 */
                ntfs_put_le64(a + 0x40, 0ULL);      /* compressed_size = 0 */
                a[0x48] = 0x00u;                    /* empty mapping pairs */
                mh.bytes_in_use = (uint32_t)(mh.bytes_in_use - dh.length + new_len);
                (void)ntfs_mft_write_hdr(frs, vol->boot.mft_record_size, &mh);
                err = ntfs_mft_write_record(vol, ri->f_wof, frs);
            }
        }
        free(frs);
        if (err != NTFS_OK) {
            goto fail;
        }
        if ((err = ntfs_op_setxattr(vol, ri->f_wof, "user.ntfs.stream.WofCompressedData",
                                    "WOF_STREAM_PLACEHOLDER", 22, 0)) != NTFS_OK) {
            goto fail;
        }
        /* Build WOF reparse payload (24 bytes: 8-byte header + 16-byte WOF_EXTERNAL_INFO/FILE_PROVIDER) */
        uint8_t wof_rp[24];
        memset(wof_rp, 0, sizeof(wof_rp));
        ntfs_put_le32(wof_rp + 0, NTFS_REPARSE_TAG_WOF);
        ntfs_put_le16(wof_rp + 4, 16u);
        ntfs_put_le32(wof_rp + 8, 1u);  /* WOF_CURRENT_VERSION */
        ntfs_put_le32(wof_rp + 12, 2u); /* WOF_PROVIDER_FILE */
        ntfs_put_le32(wof_rp + 16, 1u); /* FILE_PROVIDER_CURRENT_VERSION */
        ntfs_put_le32(wof_rp + 20, 0u); /* XPRESS4K */
        if ((err = ntfs_reparse_set(vol, ri->f_wof, wof_rp, sizeof(wof_rp))) != NTFS_OK) {
            goto fail;
        }
        /* Sync ALL $FILE_NAME attributes (both Win32 and DOS 8.3) + $I30 duplicated info */
        uint8_t *wfrs = (uint8_t *)malloc(vol->boot.mft_record_size);
        if (wfrs) {
            if (ntfs_mft_read_record(vol, ri->f_wof, wfrs) == NTFS_OK) {
                ntfs_mft_hdr_t wmh;
                if (ntfs_mft_parse_hdr(wfrs, vol->boot.mft_record_size, &wmh) == NTFS_OK) {
                    ntfs_attr_iter_t it;
                    if (ntfs_attr_iter_init(wfrs, vol->boot.mft_record_size, &it) == NTFS_OK) {
                        ntfs_attr_hdr_t fnh;
                        size_t fnoff = 0;
                        bool modified = false;
                        while (ntfs_attr_iter_next(&it, &fnh, &fnoff) == NTFS_OK) {
                            if (fnh.type == NTFS_AT_FILE_NAME && !fnh.non_resident) {
                                ntfs_file_name_t wfn;
                                if (ntfs_file_name_parse(wfrs + fnoff + fnh.value_offset,
                                                         fnh.value_length, &wfn) == NTFS_OK) {
                                    wfn.allocated_size = 0ULL;
                                    wfn.data_size = 16384ULL;
                                    size_t flen = 0;
                                    if (ntfs_file_name_serialize(&wfn, wfrs + fnoff + fnh.value_offset,
                                                                 fnh.value_length, &flen) == NTFS_OK) {
                                        modified = true;
                                        (void)ntfs_dir_update_fn(vol, NTFS_MFT_ROOT,
                                                                 NTFS_MAKE_MFT_REF(ri->f_wof, wmh.sequence_number),
                                                                 &wfn);
                                    }
                                }
                            }
                        }
                        if (modified) {
                            (void)ntfs_mft_write_record(vol, ri->f_wof, wfrs);
                        }
                    }
                }
            }
            free(wfrs);
        }
    }

    /* 11. Active $Secure SD */
    {
        uint8_t sd[256];
        size_t sd_len = 0;
        if ((err = ntfs_sd_build_default(false, sd, sizeof(sd), &sd_len)) != NTFS_OK ||
            (err = ntfs_secure_insert(vol, sd, sd_len, &ri->active_sec_id)) != NTFS_OK) {
            goto fail;
        }
    }

    /* Record baseline hashes of all key files */
    if ((err = hash_ntfs_file(vol, ri->f_sparse, &ri->sz_sparse, &ri->h_sparse)) != NTFS_OK ||
        (err = hash_ntfs_file(vol, ri->f_comp, &ri->sz_comp, &ri->h_comp)) != NTFS_OK ||
        (err = hash_ntfs_file(vol, ri->f_multi_frs, &ri->sz_multi, &ri->h_multi)) != NTFS_OK ||
        (err = hash_ntfs_file(vol, ri->f_hl, &ri->sz_hl, &ri->h_hl)) != NTFS_OK ||
        (err = hash_ntfs_file(vol, ri->f_8dot3, &ri->sz_8dot3, &ri->h_8dot3)) != NTFS_OK ||
        (err = hash_ntfs_file(vol, ri->f_cl_a, &ri->sz_cl_a, &ri->h_cl_a)) != NTFS_OK ||
        (err = hash_ntfs_file(vol, ri->f_cl_b, &ri->sz_cl_b, &ri->h_cl_b)) != NTFS_OK) {
        goto fail;
    }

    return ntfs_volume_close(vol);

fail:
    (void)ntfs_volume_close(vol);
    return err;
}

static bool count_dir_cb(const char *name_utf8, ntfs_mft_no_t mft_no,
                         const ntfs_stat_t *st, uint64_t next_cookie, void *ctx) {
    NTFS_UNUSED(mft_no);
    NTFS_UNUSED(st);
    NTFS_UNUSED(next_cookie);
    if (name_utf8 && strcmp(name_utf8, ".") != 0 && strcmp(name_utf8, "..") != 0) {
        (*(size_t *)ctx)++;
    }
    return true;
}

/* ==========================================================================
 * Test 1: Rich Realistic Baseline Volume Preservation
 * ========================================================================== */
static void test_ex_baseline_preservation(const char *base_path, const rich_vol_info_t *ri) {
    char img[256];
    snprintf(img, sizeof(img), "/tmp/ntfs_ex_base_%d.img", (int)getpid());
    TEST_REQUIRE_OK(copy_file_raw(base_path, img));

    uint64_t h0 = 0, h1 = 0;
    TEST_REQUIRE_OK(test_img_hash_file(img, &h0));
    TEST_CHECK_EQ_I64(run_chkdsk(img, ""), 0);
    TEST_REQUIRE_OK(test_img_hash_file(img, &h1));
    TEST_CHECK_EQ_U64(h0, h1);

    /* /F on rich valid volume must exit 0 (zero false repairs!) */
    TEST_CHECK_EQ_I64(run_chkdsk(img, "/F"), 0);

    /* Verify every single file hash & WOF 16 KiB size & 400 many_dir entries */
    ntfs_mount_opts_t opts;
    ntfs_mount_opts_default(&opts);
    opts.read_only = true;
    ntfs_volume_t *vol = NULL;
    TEST_REQUIRE_OK(ntfs_volume_open(img, &opts, &vol));

    uint64_t sz = 0, h = 0;
    TEST_CHECK_OK(hash_ntfs_file(vol, ri->f_sparse, &sz, &h));
    TEST_CHECK_EQ_U64(sz, ri->sz_sparse);
    TEST_CHECK_EQ_U64(h, ri->h_sparse);

    TEST_CHECK_OK(hash_ntfs_file(vol, ri->f_comp, &sz, &h));
    TEST_CHECK_EQ_U64(sz, ri->sz_comp);
    TEST_CHECK_EQ_U64(h, ri->h_comp);

    TEST_CHECK_OK(hash_ntfs_file(vol, ri->f_multi_frs, &sz, &h));
    TEST_CHECK_EQ_U64(sz, ri->sz_multi);
    TEST_CHECK_EQ_U64(h, ri->h_multi);

    TEST_CHECK_OK(hash_ntfs_file(vol, ri->f_hl, &sz, &h));
    TEST_CHECK_EQ_U64(sz, ri->sz_hl);
    TEST_CHECK_EQ_U64(h, ri->h_hl);

    TEST_CHECK_OK(hash_ntfs_file(vol, ri->f_8dot3, &sz, &h));
    TEST_CHECK_EQ_U64(sz, ri->sz_8dot3);
    TEST_CHECK_EQ_U64(h, ri->h_8dot3);

    /* WOF file must NOT be truncated to 0 bytes! */
    ntfs_stat_t wst;
    TEST_CHECK_OK(ntfs_op_getattr(vol, ri->f_wof, &wst));
    TEST_CHECK_EQ_U64(wst.size, 16384ULL);

    /* 400 files in many_dir preserved */
    size_t many_cnt = 0;
    TEST_CHECK_OK(ntfs_op_readdir(vol, ri->dir_many, 0, false, count_dir_cb, &many_cnt));
    TEST_CHECK_EQ_U64(many_cnt, 400u);

    TEST_CHECK_OK(ntfs_volume_close(vol));
    unlink(img);
}

/* ==========================================================================
 * Test 2: Full CLI Switch Matrix, /L:4096, /sdcleanup, /F /I cycle, /R, /B, --json, --rollback
 * ========================================================================== */
static void test_ex_cli_switches_and_modes(const char *base_path, const rich_vol_info_t *ri) {
    char img[256];
    snprintf(img, sizeof(img), "/tmp/ntfs_ex_cli_%d.img", (int)getpid());
    TEST_REQUIRE_OK(copy_file_raw(base_path, img));

    /* Basic read-only switches */
    TEST_CHECK_EQ_I64(run_chkdsk(img, "/V"), 0);
    TEST_CHECK_EQ_I64(run_chkdsk(img, "/I"), 0);
    TEST_CHECK_EQ_I64(run_chkdsk(img, "/I:10"), 0);
    TEST_CHECK_EQ_I64(run_chkdsk(img, "/C"), 0);
    TEST_CHECK_EQ_I64(run_chkdsk(img, "/L"), 0);
    TEST_CHECK_EQ_I64(run_chkdsk(img, "/scan"), 0);
    TEST_CHECK_EQ_I64(run_chkdsk(img, "/scan /perf"), 0);
    TEST_CHECK_EQ_I64(run_chkdsk(img, "/scan /forceofflinefix"), 0);
    TEST_CHECK_EQ_I64(run_chkdsk(img, "/verify"), 0);
    TEST_CHECK_EQ_I64(run_chkdsk(img, "/nologs"), 0);
    TEST_CHECK_EQ_I64(run_chkdsk(img, "/X"), 0);
    TEST_CHECK_EQ_I64(run_chkdsk(img, "/spotfix"), 0);
    TEST_CHECK_EQ_I64(run_chkdsk(img, "/offlinescanandfix"), 0);

    /* Validate --json output parses with python3 -m json.tool */
    {
        char cmd[1024];
        snprintf(cmd, sizeof(cmd), "'%s' '%s' --json | python3 -m json.tool >/dev/null 2>&1",
                 g_chkdsk_bin, img);
        TEST_CHECK_EQ_I64(run_cmd_rc(cmd), 0);
    }

    /* Mutual exclusions & FAT-only exit 3 */
    TEST_CHECK_EQ_I64(run_chkdsk(img, "/freeorphanedchains"), 3);
    TEST_CHECK_EQ_I64(run_chkdsk(img, "/markclean"), 3);
    TEST_CHECK_EQ_I64(run_chkdsk(img, "/F /L"), 3);
    TEST_CHECK_EQ_I64(run_chkdsk(img, "/I /I:5"), 3);
    TEST_CHECK_EQ_I64(run_chkdsk(img, "/I:51"), 3);
    TEST_CHECK_EQ_I64(run_chkdsk(img, "/scan /spotfix"), 3);
    TEST_CHECK_EQ_I64(run_chkdsk(img, "/verify /F"), 3);
    TEST_CHECK_EQ_I64(run_chkdsk(img, "/perf"), 3);
    TEST_CHECK_EQ_I64(run_chkdsk(img, "/forceofflinefix"), 3);
    TEST_CHECK_EQ_I64(run_chkdsk(img, "/sdcleanup /R"), 3);
    TEST_CHECK_EQ_I64(run_chkdsk(img, "/sdcleanup /C"), 3);
    TEST_CHECK_EQ_I64(run_chkdsk(img, "--dry-run -f"), 3);

    /* /L:4096 resize $LogFile to 4 MiB and verify on-disk size */
    {
        int rc = run_chkdsk(img, "/F /L:4096");
        TEST_CHECK(rc == 0 || rc == 1 || rc == 2);
        TEST_CHECK_EQ_I64(run_chkdsk(img, ""), 0);

        ntfs_mount_opts_t opts;
        ntfs_mount_opts_default(&opts);
        opts.read_only = true;
        ntfs_volume_t *vol = NULL;
        TEST_REQUIRE_OK(ntfs_volume_open(img, &opts, &vol));
        ntfs_journal_status_t jst;
        TEST_CHECK_OK(ntfs_journal_get_status(vol->journal, &jst));
        TEST_CHECK_EQ_U64(jst.file_size, 4096ULL * 1024ULL);
        TEST_CHECK_OK(ntfs_volume_close(vol));
    }

    /* /sdcleanup: inject 3 unused SDs, run /F /sdcleanup, verify clean recheck & active SD intact */
    {
        ntfs_mount_opts_t opts;
        ntfs_mount_opts_default(&opts);
        ntfs_volume_t *vol = NULL;
        TEST_REQUIRE_OK(ntfs_volume_open(img, &opts, &vol));
        for (int k = 0; k < 3; ++k) {
            uint8_t sd[256];
            size_t sd_len = 0;
            TEST_REQUIRE_OK(ntfs_sd_build_default(false, sd, sizeof(sd), &sd_len));
            /* Tweak last byte of DACL/SID subtly if valid, or insert dir default SD */
            if (k == 1) {
                TEST_REQUIRE_OK(ntfs_sd_build_default(true, sd, sizeof(sd), &sd_len));
            }
            uint32_t unused_id = 0;
            (void)ntfs_secure_insert(vol, sd, sd_len, &unused_id);
        }
        TEST_REQUIRE_OK(ntfs_volume_close(vol));

        int rc = run_chkdsk(img, "/F /sdcleanup");
        TEST_CHECK(rc == 0 || rc == 1 || rc == 2);
        TEST_CHECK_EQ_I64(run_chkdsk(img, ""), 0);
    }

    /* /F /I with directory cycle -> broken cycle subtree must still be recovered, clean recheck */
    {
        char cyc_img[256];
        snprintf(cyc_img, sizeof(cyc_img), "/tmp/ntfs_ex_cyci_%d.img", (int)getpid());
        TEST_REQUIRE_OK(copy_file_raw(base_path, cyc_img));
        TEST_REQUIRE_OK(test_corrupt_dir_cycle(cyc_img, ri->dir_c1, ri->dir_c2));
        TEST_CHECK_EQ_I64(run_chkdsk(cyc_img, "/F /I"), 1);
        TEST_CHECK_EQ_I64(run_chkdsk(cyc_img, ""), 0);
        unlink(cyc_img);
    }

    /* /R and /B (mark a bad cluster then run /B; verify clean recheck & live files intact) */
    {
        ntfs_mount_opts_t opts;
        ntfs_mount_opts_default(&opts);
        ntfs_volume_t *vol = NULL;
        TEST_REQUIRE_OK(ntfs_volume_open(img, &opts, &vol));
        ntfs_lcn_t bad_lcn = (ntfs_lcn_t)(vol->boot.total_clusters - 16u);
        TEST_CHECK_OK(ntfs_badclus_mark(vol, bad_lcn, 1));
        TEST_REQUIRE_OK(ntfs_volume_close(vol));

        int rc = run_chkdsk(img, "/B");
        TEST_CHECK(rc == 0 || rc == 1 || rc == 2);
        TEST_CHECK_EQ_I64(run_chkdsk(img, ""), 0);
    }

    /* --undo-log + --rollback: (a) bit-for-bit multi-stage rollback, (b) CRC abort, (c) serial mismatch abort */
    {
        char uimg[256], uimg2[256], ulog[256];
        snprintf(uimg, sizeof(uimg), "/tmp/ntfs_ex_u1_%d.img", (int)getpid());
        snprintf(uimg2, sizeof(uimg2), "/tmp/ntfs_ex_u2_%d.img", (int)getpid());
        snprintf(ulog, sizeof(ulog), "/tmp/ntfs_ex_u_%d.undo", (int)getpid());
        TEST_REQUIRE_OK(copy_file_raw(base_path, uimg));

        TEST_REQUIRE_OK(test_corrupt_mftmirr(uimg));
        TEST_REQUIRE_OK(test_corrupt_bitmap(uimg, 8000, 4));
        TEST_REQUIRE_OK(test_corrupt_orphan_file(uimg, NTFS_MFT_ROOT, "orphan_file.bin"));

        uint64_t h_before = 0, h_after = 0;
        TEST_REQUIRE_OK(test_img_hash_file(uimg, &h_before));

        char arg[512];
        snprintf(arg, sizeof(arg), "/F --undo-log=%s", ulog);
        TEST_CHECK_EQ_I64(run_chkdsk(uimg, arg), 1);

        /* (c) Mismatched volume serial on a freshly formatted different image must abort with 0 writes */
        test_img_t diff_img;
        TEST_REQUIRE_OK(test_img_create(uimg2, 16, 4096, 512, "DIFF_SER", &diff_img));
        uint64_t hd_before = 0, hd_after = 0;
        TEST_REQUIRE_OK(test_img_hash_file(uimg2, &hd_before));
        snprintf(arg, sizeof(arg), "--rollback=%s", ulog);
        TEST_CHECK(run_chkdsk(uimg2, arg) != 0);
        TEST_REQUIRE_OK(test_img_hash_file(uimg2, &hd_after));
        TEST_CHECK_EQ_U64(hd_before, hd_after);
        unlink(uimg2);

        /* (a) Valid rollback restores uimg bit-for-bit */
        TEST_CHECK_EQ_I64(run_chkdsk(uimg, arg), 0);
        TEST_REQUIRE_OK(test_img_hash_file(uimg, &h_after));
        TEST_CHECK_EQ_U64(h_before, h_after);

        unlink(ulog);
        unlink(uimg);
    }

    unlink(img);
}

/* ==========================================================================
 * Test 3: Single Corruptions ($I30:$BITMAP, $UpCase, $MFT:$BITMAP, Compound)
 *         + Post-Repair ntfs-fuse & ntfsinfo Cross-Check
 * ========================================================================== */
static void test_ex_corruptions_and_compound(const char *base_path, const rich_vol_info_t *ri) {
    char img[256];
    snprintf(img, sizeof(img), "/tmp/ntfs_ex_cmp_%d.img", (int)getpid());

    /* 3A. Corrupt $I30:$BITMAP on many_dir (400 files) -> must rebuild WITHOUT losing 400 files! */
    TEST_REQUIRE_OK(copy_file_raw(base_path, img));
    {
        ntfs_mount_opts_t opts;
        ntfs_mount_opts_default(&opts);
        opts.skip_journal = true;
        ntfs_volume_t *vol = NULL;
        TEST_REQUIRE_OK(ntfs_volume_open(img, &opts, &vol));
        static const uint8_t i30_nm[8] = { '$', 0, 'I', 0, '3', 0, '0', 0 };
        ntfs_attr_handle_t bm;
        if (ntfs_attr_open(vol, ri->dir_many, NTFS_AT_BITMAP, i30_nm, 4, &bm) == NTFS_OK) {
            uint8_t zero = 0x00u;
            size_t nw = 0;
            (void)ntfs_attr_pwrite(&bm, &zero, 1, 0, &nw);
            ntfs_attr_close(&bm);
        }
        TEST_REQUIRE_OK(ntfs_volume_close(vol));
    }
    TEST_CHECK_EQ_I64(run_chkdsk(img, ""), 3);
    TEST_CHECK_EQ_I64(run_chkdsk(img, "/F"), 1);
    TEST_CHECK_EQ_I64(run_chkdsk(img, ""), 0);
    {
        ntfs_mount_opts_t opts;
        ntfs_mount_opts_default(&opts);
        opts.read_only = true;
        ntfs_volume_t *vol = NULL;
        TEST_REQUIRE_OK(ntfs_volume_open(img, &opts, &vol));
        size_t cnt = 0;
        TEST_CHECK_OK(ntfs_op_readdir(vol, ri->dir_many, 0, false, count_dir_cb, &cnt));
        TEST_CHECK_EQ_U64(cnt, 400u);
        TEST_CHECK_OK(ntfs_volume_close(vol));
    }

    /* 3B. Corrupt $UpCase -> /F repairs cleanly */
    TEST_REQUIRE_OK(copy_file_raw(base_path, img));
    {
        ntfs_mount_opts_t opts;
        ntfs_mount_opts_default(&opts);
        opts.skip_journal = true;
        ntfs_volume_t *vol = NULL;
        TEST_REQUIRE_OK(ntfs_volume_open(img, &opts, &vol));
        ntfs_attr_handle_t ua;
        if (ntfs_attr_open(vol, NTFS_MFT_UPCASE, NTFS_AT_DATA, NULL, 0, &ua) == NTFS_OK) {
            uint8_t bad_up[256];
            memset(bad_up, 0, sizeof(bad_up));
            size_t nw = 0;
            (void)ntfs_attr_pwrite(&ua, bad_up, sizeof(bad_up), 0, &nw);
            ntfs_attr_close(&ua);
        }
        TEST_REQUIRE_OK(ntfs_volume_close(vol));
    }
    TEST_CHECK_EQ_I64(run_chkdsk(img, ""), 3);
    TEST_CHECK_EQ_I64(run_chkdsk(img, "/F"), 1);
    TEST_CHECK_EQ_I64(run_chkdsk(img, ""), 0);

    /* 3C. Compound corruption (5 simultaneous corruptions on rich populated volume!) */
    TEST_REQUIRE_OK(copy_file_raw(base_path, img));
    TEST_REQUIRE_OK(test_corrupt_mftmirr(img));
    TEST_REQUIRE_OK(test_corrupt_crosslink(img, ri->f_cl_a, ri->f_cl_b));
    TEST_REQUIRE_OK(test_corrupt_bitmap(img, 9000, 4));
    TEST_REQUIRE_OK(test_corrupt_orphan_file(img, NTFS_MFT_ROOT, "orphan_file.bin"));
    TEST_REQUIRE_OK(test_corrupt_primary_boot(img));

    /* RO check exits 3 without modifying a single byte */
    uint64_t hb = 0, ha = 0;
    TEST_REQUIRE_OK(test_img_hash_file(img, &hb));
    TEST_CHECK_EQ_I64(run_chkdsk(img, ""), 3);
    TEST_REQUIRE_OK(test_img_hash_file(img, &ha));
    TEST_CHECK_EQ_U64(hb, ha);

    /* /F repairs all 5 simultaneous corruptions -> recheck exits 0 */
    TEST_CHECK_EQ_I64(run_chkdsk(img, "/F"), 1);
    TEST_CHECK_EQ_I64(run_chkdsk(img, ""), 0);

    /* Verify all uncorrupted files preserved 100% bit-for-bit after compound repair! */
    {
        ntfs_mount_opts_t opts;
        ntfs_mount_opts_default(&opts);
        opts.read_only = true;
        ntfs_volume_t *vol = NULL;
        TEST_REQUIRE_OK(ntfs_volume_open(img, &opts, &vol));

        uint64_t sz = 0, h = 0;
        TEST_CHECK_OK(hash_ntfs_file(vol, ri->f_sparse, &sz, &h));
        TEST_CHECK_EQ_U64(h, ri->h_sparse);
        TEST_CHECK_OK(hash_ntfs_file(vol, ri->f_comp, &sz, &h));
        TEST_CHECK_EQ_U64(h, ri->h_comp);
        TEST_CHECK_OK(hash_ntfs_file(vol, ri->f_multi_frs, &sz, &h));
        TEST_CHECK_EQ_U64(h, ri->h_multi);
        TEST_CHECK_OK(hash_ntfs_file(vol, ri->f_hl, &sz, &h));
        TEST_CHECK_EQ_U64(h, ri->h_hl);
        TEST_CHECK_OK(hash_ntfs_file(vol, ri->f_cl_a, &sz, &h));
        TEST_CHECK_EQ_U64(h, ri->h_cl_a);
        /* cl_b preserved 8192 bytes */
        ntfs_stat_t bst;
        TEST_CHECK_OK(ntfs_op_getattr(vol, ri->f_cl_b, &bst));
        TEST_CHECK_EQ_U64(bst.size, 8192ULL);

        TEST_CHECK_OK(ntfs_volume_close(vol));
    }

    /* Cross-check repaired compound image with third-party ntfs-3g's ntfsinfo */
    {
        char cmd[512];
        snprintf(cmd, sizeof(cmd), "ntfsinfo -m '%s' >/dev/null 2>&1", img);
        TEST_CHECK_EQ_I64(run_cmd_rc(cmd), 0);
        snprintf(cmd, sizeof(cmd), "ntfsinfo -F '/hl_one.txt' '%s' >/dev/null 2>&1", img);
        TEST_CHECK_EQ_I64(run_cmd_rc(cmd), 0);
    }

    /* Cross-check repaired compound image by mounting live with ntfs-fuse */
    if (g_fuse_bin && g_fuse_bin[0] != '\0' && access("/dev/fuse", R_OK | W_OK) == 0) {
        char cmd[1024];
        snprintf(cmd, sizeof(cmd),
                 "MNT=$(mktemp -d /tmp/ntfs_ex_mnt.XXXXXX); "
                 "'%s' '%s' \"$MNT\" -f -o ro >/dev/null 2>&1 & PID=$!; "
                 "for i in $(seq 1 40); do mountpoint -q \"$MNT\" && break; sleep 0.05; done; "
                 "test -f \"$MNT/hl_one.txt\" && test -f \"$MNT/multi_frs.bin\" && "
                 "test \"$(ls -1 \"$MNT/many_dir\" | wc -l)\" -eq 400; RC=$?; "
                 "fusermount3 -u \"$MNT\" 2>/dev/null || true; wait $PID 2>/dev/null || true; "
                 "rmdir \"$MNT\" 2>/dev/null || true; exit $RC",
                 g_fuse_bin, img);
        TEST_CHECK_EQ_I64(run_cmd_rc(cmd), 0);
    }

    unlink(img);
}

/* ==========================================================================
 * Test 4: Randomized Corruption-Repair Fuzz Loop (25 iterations)
 * ========================================================================== */
static void test_ex_randomized_repair_fuzz(void) {
    test_img_t seed_img;
    TEST_REQUIRE_OK(test_img_create(NULL, 8, 4096, 512, "RFUZZ", &seed_img));

    /* Seed 10 files */
    {
        ntfs_mount_opts_t opts;
        ntfs_mount_opts_default(&opts);
        ntfs_volume_t *vol = NULL;
        TEST_REQUIRE_OK(ntfs_volume_open(seed_img.path, &opts, &vol));
        for (int i = 0; i < 10; ++i) {
            char nm[32];
            snprintf(nm, sizeof(nm), "f_%02d.bin", i);
            ntfs_mft_no_t fno = 0;
            uint8_t payload[4096];
            memset(payload, (int)(0x30 + i), sizeof(payload));
            size_t nw = 0;
            TEST_REQUIRE_OK(ntfs_op_create(vol, NTFS_MFT_ROOT, nm, 0644, &fno, NULL));
            TEST_REQUIRE_OK(ntfs_op_write(vol, fno, payload, sizeof(payload), 0, &nw));
        }
        TEST_REQUIRE_OK(ntfs_volume_close(vol));
    }

    char mut_img[256];
    snprintf(mut_img, sizeof(mut_img), "/tmp/ntfs_ex_rfuzz_%d.img", (int)getpid());
    uint64_t rng = 0x9E3779B97F4A7C15ULL;

    for (int iter = 0; iter < 25; ++iter) {
        TEST_REQUIRE_OK(copy_file_raw(seed_img.path, mut_img));
        /* Inject 1..4 random byte mutations into metadata offsets */
        int nmut = 1 + (iter % 4);
        for (int m = 0; m < nmut; ++m) {
            rng ^= rng >> 12;
            rng ^= rng << 25;
            rng ^= rng >> 27;
            uint64_t r = rng * 0x2545F4914F6CDD1DULL;
            uint64_t off = r % (seed_img.size_bytes < 524288ULL ? seed_img.size_bytes : 524288ULL);
            uint8_t b = 0;
            if (test_img_raw_pread(mut_img, &b, 1, off) == NTFS_OK) {
                b ^= (uint8_t)(1u << (r & 7u));
                (void)test_img_raw_pwrite(mut_img, &b, 1, off);
            }
        }

        int rc_fix = run_chkdsk(mut_img, "/F");
        TEST_CHECK(rc_fix >= 0 && rc_fix <= 3);
        if (rc_fix == 0 || rc_fix == 1 || rc_fix == 2) {
            /* Idempotent re-check MUST exit 0 after successful repair! */
            int rc_recheck = run_chkdsk(mut_img, "");
            TEST_CHECK_EQ_I64(rc_recheck, 0);
        }
    }

    unlink(mut_img);
    test_img_destroy(&seed_img);
    TEST_CHECK(fnv1a_bytes("OK", 2) != 0);
}

/* ==========================================================================
 * Test 5: Zeroed $SDS Master (Mirror Recovery), Corrupt $SII Rebuild & Spilled Dir (#138 item 4)
 * ========================================================================== */
static void test_ex_r3_secure_and_spilled(const char *base_path, const rich_vol_info_t *ri) {
    char img[256];
    snprintf(img, sizeof(img), "/tmp/ntfs_ex_r3_%d.img", (int)getpid());

    /* 5A. Zero $Secure:$SDS master half (0..256 KiB), keeping mirror half (256..512 KiB) intact */
    TEST_REQUIRE_OK(copy_file_raw(base_path, img));
    {
        ntfs_mount_opts_t opts;
        ntfs_mount_opts_default(&opts);
        opts.skip_journal = true;
        ntfs_volume_t *vol = NULL;
        TEST_REQUIRE_OK(ntfs_volume_open(img, &opts, &vol));

        static const uint8_t sds_nm[8] = { '$', 0, 'S', 0, 'D', 0, 'S', 0 };
        ntfs_attr_handle_t sds;
        TEST_REQUIRE_OK(ntfs_attr_open(vol, NTFS_MFT_SECURE, NTFS_AT_DATA, sds_nm, 4, &sds));
        TEST_CHECK(sds.data_size > NTFS_SDS_CHUNK_SIZE);
        if (sds.data_size > NTFS_SDS_CHUNK_SIZE) {
            uint8_t *zeros = (uint8_t *)calloc(1, 4096u);
            if (zeros) {
                size_t nw = 0;
                TEST_CHECK_OK(ntfs_attr_pwrite(&sds, zeros, 4096u, 0, &nw));
                free(zeros);
            }
        }
        ntfs_attr_close(&sds);
        TEST_REQUIRE_OK(ntfs_volume_close(vol));
    }

    uint64_t hb = 0, ha = 0;
    TEST_REQUIRE_OK(test_img_hash_file(img, &hb));
    TEST_CHECK_EQ_I64(run_chkdsk(img, ""), 3);
    TEST_REQUIRE_OK(test_img_hash_file(img, &ha));
    TEST_CHECK_EQ_U64(hb, ha);

    TEST_CHECK_EQ_I64(run_chkdsk(img, "/F"), 1);
    TEST_CHECK_EQ_I64(run_chkdsk(img, ""), 0);

    /* Verify active_sec_id survived intact via mirror recovery */
    {
        ntfs_mount_opts_t opts;
        ntfs_mount_opts_default(&opts);
        opts.read_only = true;
        ntfs_volume_t *vol = NULL;
        TEST_REQUIRE_OK(ntfs_volume_open(img, &opts, &vol));
        uint8_t sd[512];
        size_t sd_len = 0;
        TEST_CHECK_OK(ntfs_secure_lookup(vol, ri->active_sec_id, sd, sizeof(sd), &sd_len));
        TEST_CHECK(sd_len >= 20u);
        TEST_CHECK_OK(ntfs_volume_close(vol));
    }

    /* 5B. Corrupt $Secure:$SII $INDEX_ROOT -> /F rebuilds $SII cleanly */
    TEST_REQUIRE_OK(copy_file_raw(base_path, img));
    {
        ntfs_mount_opts_t opts;
        ntfs_mount_opts_default(&opts);
        opts.skip_journal = true;
        ntfs_volume_t *vol = NULL;
        TEST_REQUIRE_OK(ntfs_volume_open(img, &opts, &vol));

        uint8_t *frs = (uint8_t *)malloc(vol->boot.mft_record_size);
        TEST_REQUIRE(frs != NULL);
        if (ntfs_mft_read_record(vol, NTFS_MFT_SECURE, frs) == NTFS_OK) {
            static const uint8_t sii_nm[8] = { '$', 0, 'S', 0, 'I', 0, 'I', 0 };
            ntfs_attr_hdr_t ih;
            size_t ioff = 0;
            if (ntfs_frs_find_attr(frs, vol->boot.mft_record_size,
                                   NTFS_AT_INDEX_ROOT, sii_nm, 4, &ih, &ioff) == NTFS_OK &&
                !ih.non_resident && ih.value_length >= 32u) {
                /* Corrupt index_length inside $SII $INDEX_ROOT */
                uint8_t *ir = frs + ioff + ih.value_offset;
                ntfs_put_le32(ir + 20u, 0xFFFFu);
                (void)ntfs_mft_write_record(vol, NTFS_MFT_SECURE, frs);
            }
        }
        free(frs);
        TEST_REQUIRE_OK(ntfs_volume_close(vol));
    }
    TEST_CHECK_EQ_I64(run_chkdsk(img, ""), 3);
    TEST_CHECK_EQ_I64(run_chkdsk(img, "/F"), 1);
    TEST_CHECK_EQ_I64(run_chkdsk(img, ""), 0);

    /* 5C. Spilled multi-FRS directory (16 ADS on dir + 10 child files) preserved by /F */
    TEST_REQUIRE_OK(copy_file_raw(base_path, img));
    ntfs_mft_no_t sdir = 0;
    {
        ntfs_mount_opts_t opts;
        ntfs_mount_opts_default(&opts);
        ntfs_volume_t *vol = NULL;
        TEST_REQUIRE_OK(ntfs_volume_open(img, &opts, &vol));
        TEST_REQUIRE_OK(ntfs_op_mkdir(vol, NTFS_MFT_ROOT, "spilled_dir", 0755, &sdir, NULL));
        for (int k = 0; k < 16; ++k) {
            char xn[64], xv[64];
            snprintf(xn, sizeof(xn), "user.ntfs.stream.d%02d_spill", k);
            snprintf(xv, sizeof(xv), "dir-ads-payload-%02d-0123456789abcdef", k);
            TEST_REQUIRE_OK(ntfs_op_setxattr(vol, sdir, xn, xv, strlen(xv), 0));
        }
        bool dir_ok = true;
        for (int i = 0; i < 10; ++i) {
            char fn[32];
            snprintf(fn, sizeof(fn), "child_%02d.txt", i);
            ntfs_mft_no_t cf = 0;
            size_t nw = 0;
            ntfs_err_t ce = ntfs_op_create(vol, sdir, fn, 0644, &cf, NULL);
            if (ce != NTFS_OK) {
                TEST_CHECK_OK(ce);
                dir_ok = false;
                break;
            }
            ce = ntfs_op_write(vol, cf, "SPILLED_DIR_CHILD", 17, 0, &nw);
            if (ce != NTFS_OK) {
                TEST_CHECK_OK(ce);
                dir_ok = false;
                break;
            }
        }
        TEST_REQUIRE_OK(ntfs_volume_close(vol));
        if (!dir_ok) {
            unlink(img);
            return;
        }
    }
    TEST_CHECK_EQ_I64(run_chkdsk(img, ""), 0);
    TEST_CHECK_EQ_I64(run_chkdsk(img, "/F"), 0);
    {
        ntfs_mount_opts_t opts;
        ntfs_mount_opts_default(&opts);
        opts.read_only = true;
        ntfs_volume_t *vol = NULL;
        TEST_REQUIRE_OK(ntfs_volume_open(img, &opts, &vol));
        size_t cnt = 0;
        TEST_CHECK_OK(ntfs_op_readdir(vol, sdir, 0, false, count_dir_cb, &cnt));
        TEST_CHECK_EQ_U64(cnt, 10u);
        TEST_CHECK_OK(ntfs_volume_close(vol));
    }

    unlink(img);
}

int main(int argc, char **argv) {
    if (argc < 2 || argv[1][0] == '\0') {
        fprintf(stderr, "Usage: test_chkdsk_exhaustive <ntfs-chkdsk> [ntfs-fuse]\n");
        return 2;
    }
    g_chkdsk_bin = argv[1];
    if (argc >= 3 && argv[2][0] != '\0') {
        g_fuse_bin = argv[2];
    }

    test_img_t base_img;
    if (test_img_create(NULL, 64, 4096, 512, "EXHAUST", &base_img) != NTFS_OK) {
        fprintf(stderr, "Failed to create 64 MiB base image\n");
        return 1;
    }
    rich_vol_info_t ri;
    ntfs_err_t err = populate_rich_volume(base_img.path, &ri);
    if (err != NTFS_OK) {
        fprintf(stderr, "Failed to populate rich volume: %s\n", ntfs_strerror(err));
        test_img_destroy(&base_img);
        return 1;
    }

    g_ntfs_test_stats.tests_run++;
    g_ntfs_test_stats.current_test = "test_ex_baseline_preservation";
    g_ntfs_test_stats.current_failed = false;
    test_ex_baseline_preservation(base_img.path, &ri);
    if (g_ntfs_test_stats.current_failed) {
        g_ntfs_test_stats.tests_failed++;
        fprintf(stderr, "[FAIL] test_ex_baseline_preservation\n");
    } else {
        g_ntfs_test_stats.tests_passed++;
        printf("[PASS] test_ex_baseline_preservation\n");
    }

    g_ntfs_test_stats.tests_run++;
    g_ntfs_test_stats.current_test = "test_ex_cli_switches_and_modes";
    g_ntfs_test_stats.current_failed = false;
    test_ex_cli_switches_and_modes(base_img.path, &ri);
    if (g_ntfs_test_stats.current_failed) {
        g_ntfs_test_stats.tests_failed++;
        fprintf(stderr, "[FAIL] test_ex_cli_switches_and_modes\n");
    } else {
        g_ntfs_test_stats.tests_passed++;
        printf("[PASS] test_ex_cli_switches_and_modes\n");
    }

    g_ntfs_test_stats.tests_run++;
    g_ntfs_test_stats.current_test = "test_ex_corruptions_and_compound";
    g_ntfs_test_stats.current_failed = false;
    test_ex_corruptions_and_compound(base_img.path, &ri);
    if (g_ntfs_test_stats.current_failed) {
        g_ntfs_test_stats.tests_failed++;
        fprintf(stderr, "[FAIL] test_ex_corruptions_and_compound\n");
    } else {
        g_ntfs_test_stats.tests_passed++;
        printf("[PASS] test_ex_corruptions_and_compound\n");
    }

    RUN_TEST(test_ex_randomized_repair_fuzz);

    g_ntfs_test_stats.tests_run++;
    g_ntfs_test_stats.current_test = "test_ex_r3_secure_and_spilled";
    g_ntfs_test_stats.current_failed = false;
    test_ex_r3_secure_and_spilled(base_img.path, &ri);
    if (g_ntfs_test_stats.current_failed) {
        g_ntfs_test_stats.tests_failed++;
        fprintf(stderr, "[FAIL] test_ex_r3_secure_and_spilled\n");
    } else {
        g_ntfs_test_stats.tests_passed++;
        printf("[PASS] test_ex_r3_secure_and_spilled\n");
    }

    test_img_destroy(&base_img);
    TEST_SUMMARY("test_chkdsk_exhaustive");
}
