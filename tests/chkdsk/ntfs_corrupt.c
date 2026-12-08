#include "test_img.h"

#include "ntfs/index.h"
#include "ntfs/name.h"
#include "ntfs/ops.h"
#include "ntfs/types.h"
#include "ntfs/volume.h"

#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int cmd_seed(const char *img_path) {
    ntfs_mount_opts_t opts;
    ntfs_mount_opts_default(&opts);
    ntfs_volume_t *vol = NULL;
    ntfs_err_t err = ntfs_volume_open(img_path, &opts, &vol);
    if (err != NTFS_OK) {
        fprintf(stderr, "seed: volume_open failed: %s\n", ntfs_strerror(err));
        return 1;
    }

    ntfs_mft_no_t mft_a = 0, mft_b = 0, mft_orphan = 0, mft_sec = 0;
    ntfs_mft_no_t dir_a = 0, dir_b = 0, dir_idx = 0;
    uint8_t buf_a[8192], buf_b[8192], buf_o[4096];
    memset(buf_a, 'A', sizeof(buf_a));
    memset(buf_b, 'B', sizeof(buf_b));
    memset(buf_o, 'O', sizeof(buf_o));
    size_t nw = 0;

    if ((err = ntfs_op_create(vol, NTFS_MFT_ROOT, "file_a.bin", 0644, &mft_a, NULL)) != NTFS_OK ||
        (err = ntfs_op_write(vol, mft_a, buf_a, sizeof(buf_a), 0, &nw)) != NTFS_OK ||
        (err = ntfs_op_create(vol, NTFS_MFT_ROOT, "file_b.bin", 0644, &mft_b, NULL)) != NTFS_OK ||
        (err = ntfs_op_write(vol, mft_b, buf_b, sizeof(buf_b), 0, &nw)) != NTFS_OK ||
        (err = ntfs_op_create(vol, NTFS_MFT_ROOT, "orphan_me.txt", 0644, &mft_orphan, NULL)) != NTFS_OK ||
        (err = ntfs_op_write(vol, mft_orphan, buf_o, sizeof(buf_o), 0, &nw)) != NTFS_OK ||
        (err = ntfs_op_create(vol, NTFS_MFT_ROOT, "sec_target.txt", 0644, &mft_sec, NULL)) != NTFS_OK ||
        (err = ntfs_op_write(vol, mft_sec, "SEC", 3, 0, &nw)) != NTFS_OK ||
        (err = ntfs_op_mkdir(vol, NTFS_MFT_ROOT, "dir_a", 0755, &dir_a, NULL)) != NTFS_OK ||
        (err = ntfs_op_mkdir(vol, dir_a, "dir_b", 0755, &dir_b, NULL)) != NTFS_OK ||
        (err = ntfs_op_mkdir(vol, NTFS_MFT_ROOT, "dir_idx", 0755, &dir_idx, NULL)) != NTFS_OK) {
        fprintf(stderr, "seed: op failed: %s\n", ntfs_strerror(err));
        (void)ntfs_volume_close(vol);
        return 1;
    }

    for (int i = 0; i < 6; ++i) {
        char nm[32];
        snprintf(nm, sizeof(nm), "item_%02d.txt", i);
        ntfs_mft_no_t tmp = 0;
        if ((err = ntfs_op_create(vol, dir_idx, nm, 0644, &tmp, NULL)) != NTFS_OK) {
            fprintf(stderr, "seed: create %s failed: %s\n", nm, ntfs_strerror(err));
            (void)ntfs_volume_close(vol);
            return 1;
        }
    }

    ntfs_lcn_t used_lcn = (ntfs_lcn_t)vol->boot.mft_lcn;
    ntfs_lcn_t free_lcn = (ntfs_lcn_t)(vol->boot.total_clusters - 20u);

    err = ntfs_volume_close(vol);
    if (err != NTFS_OK) {
        fprintf(stderr, "seed: volume_close failed: %s\n", ntfs_strerror(err));
        return 1;
    }

    printf("MFT_A=%" PRIu64 "\n", mft_a);
    printf("MFT_B=%" PRIu64 "\n", mft_b);
    printf("MFT_ORPHAN=%" PRIu64 "\n", mft_orphan);
    printf("MFT_SEC=%" PRIu64 "\n", mft_sec);
    printf("DIR_A=%" PRIu64 "\n", dir_a);
    printf("DIR_B=%" PRIu64 "\n", dir_b);
    printf("DIR_IDX=%" PRIu64 "\n", dir_idx);
    printf("USED_LCN=%" PRId64 "\n", used_lcn);
    printf("FREE_LCN=%" PRId64 "\n", free_lcn);
    return 0;
}

static int cmd_verify_file(const char *img_path, const char *filename,
                           uint8_t expected_byte, uint64_t expected_size) {
    ntfs_mount_opts_t opts;
    ntfs_mount_opts_default(&opts);
    opts.read_only = true;
    opts.allow_dirty_ro = true;
    ntfs_volume_t *vol = NULL;
    ntfs_err_t err = ntfs_volume_open(img_path, &opts, &vol);
    if (err != NTFS_OK) {
        fprintf(stderr, "verify-file: open failed: %s\n", ntfs_strerror(err));
        return 1;
    }

    ntfs_mft_no_t fno = 0;
    ntfs_stat_t st;
    err = ntfs_op_lookup(vol, NTFS_MFT_ROOT, filename, &fno, &st);
    if (err != NTFS_OK) {
        fprintf(stderr, "verify-file: lookup %s failed: %s\n", filename, ntfs_strerror(err));
        (void)ntfs_volume_close(vol);
        return 1;
    }
    if (st.size != expected_size) {
        fprintf(stderr, "verify-file: %s size %" PRIu64 " != %" PRIu64 "\n",
                filename, st.size, expected_size);
        (void)ntfs_volume_close(vol);
        return 1;
    }

    uint8_t *buf = (uint8_t *)malloc((size_t)expected_size);
    if (!buf) {
        (void)ntfs_volume_close(vol);
        return 1;
    }
    size_t nr = 0;
    err = ntfs_op_read(vol, fno, buf, (size_t)expected_size, 0, &nr);
    if (err != NTFS_OK || nr != (size_t)expected_size) {
        fprintf(stderr, "verify-file: read %s failed: %s (nr=%zu)\n",
                filename, ntfs_strerror(err), nr);
        free(buf);
        (void)ntfs_volume_close(vol);
        return 1;
    }

    /* For cross-linked files, verify non-zero / expected byte preservation on intact portion */
    size_t match = 0;
    for (size_t i = 0; i < nr; ++i) {
        if (buf[i] == expected_byte) {
            match++;
        }
    }
    free(buf);
    (void)ntfs_volume_close(vol);

    if (match == 0) {
        fprintf(stderr, "verify-file: %s contained 0 bytes matching 0x%02X\n",
                filename, expected_byte);
        return 1;
    }
    return 0;
}

typedef struct found_ctx {
    size_t count;
} found_ctx_t;

static bool found_enum_cb(const char *name_utf8, ntfs_mft_no_t mft_no,
                          const ntfs_stat_t *st, uint64_t next_cookie, void *ctx) {
    NTFS_UNUSED(mft_no);
    NTFS_UNUSED(st);
    NTFS_UNUSED(next_cookie);
    found_ctx_t *fc = (found_ctx_t *)ctx;
    if (name_utf8 && strcmp(name_utf8, ".") != 0 && strcmp(name_utf8, "..") != 0) {
        fc->count++;
    }
    return true;
}

static int cmd_verify_found(const char *img_path) {
    ntfs_mount_opts_t opts;
    ntfs_mount_opts_default(&opts);
    opts.read_only = true;
    opts.allow_dirty_ro = true;
    ntfs_volume_t *vol = NULL;
    ntfs_err_t err = ntfs_volume_open(img_path, &opts, &vol);
    if (err != NTFS_OK) {
        fprintf(stderr, "verify-found: open failed: %s\n", ntfs_strerror(err));
        return 1;
    }

    ntfs_mft_no_t found_dir = 0;
    err = ntfs_op_lookup(vol, NTFS_MFT_ROOT, "found.000", &found_dir, NULL);
    if (err != NTFS_OK) {
        /* Try uppercase variant if case-sensitive */
        err = ntfs_op_lookup(vol, NTFS_MFT_ROOT, "FOUND.000", &found_dir, NULL);
    }
    if (err != NTFS_OK) {
        /* Or maybe chkdsk reconnected orphan directly to original parent */
        ntfs_mft_no_t orig = 0;
        if (ntfs_op_lookup(vol, NTFS_MFT_ROOT, "orphan_me.txt", &orig, NULL) == NTFS_OK) {
            (void)ntfs_volume_close(vol);
            return 0;
        }
        fprintf(stderr, "verify-found: neither found.000 nor reconnected orphan_me.txt present\n");
        (void)ntfs_volume_close(vol);
        return 1;
    }

    found_ctx_t fc = { 0 };
    err = ntfs_op_readdir(vol, found_dir, 0, false, found_enum_cb, &fc);
    (void)ntfs_volume_close(vol);
    if (err != NTFS_OK || fc.count == 0) {
        fprintf(stderr, "verify-found: found.000 has %zu entries (err=%s)\n",
                fc.count, ntfs_strerror(err));
        return 1;
    }
    return 0;
}

int main(int argc, char **argv) {
    if (argc < 3) {
        fprintf(stderr, "Usage: ntfs_corrupt <cmd> <img_path> [args...]\n");
        return 2;
    }
    const char *cmd = argv[1];
    const char *img = argv[2];
    ntfs_err_t err = NTFS_OK;

    if (strcmp(cmd, "seed") == 0) {
        return cmd_seed(img);
    } else if (strcmp(cmd, "corrupt-boot") == 0) {
        err = test_corrupt_primary_boot(img);
    } else if (strcmp(cmd, "corrupt-mftmirr") == 0) {
        err = test_corrupt_mftmirr(img);
    } else if (strcmp(cmd, "corrupt-usa") == 0 && argc >= 4) {
        err = test_corrupt_mft_usa(img, strtoull(argv[3], NULL, 10));
    } else if (strcmp(cmd, "corrupt-crosslink") == 0 && argc >= 5) {
        err = test_corrupt_crosslink(img, strtoull(argv[3], NULL, 10),
                                     strtoull(argv[4], NULL, 10));
    } else if (strcmp(cmd, "corrupt-i30") == 0 && argc >= 4) {
        err = test_corrupt_dir_i30(img, strtoull(argv[3], NULL, 10));
    } else if (strcmp(cmd, "corrupt-cycle") == 0 && argc >= 5) {
        err = test_corrupt_dir_cycle(img, strtoull(argv[3], NULL, 10),
                                     strtoull(argv[4], NULL, 10));
    } else if (strcmp(cmd, "corrupt-orphan") == 0 && argc >= 5) {
        err = test_corrupt_orphan_file(img, strtoull(argv[3], NULL, 10), argv[4]);
    } else if (strcmp(cmd, "corrupt-secure") == 0 && argc >= 4) {
        err = test_corrupt_secure(img, strtoull(argv[3], NULL, 10));
    } else if (strcmp(cmd, "corrupt-bitmap") == 0 && argc >= 5) {
        err = test_corrupt_bitmap(img, strtoll(argv[3], NULL, 10),
                                  strtoll(argv[4], NULL, 10));
    } else if (strcmp(cmd, "mark-dirty") == 0) {
        err = test_corrupt_mark_dirty(img);
    } else if (strcmp(cmd, "verify-file") == 0 && argc >= 6) {
        uint8_t byte_val = (uint8_t)strtoul(argv[4], NULL, 16);
        uint64_t exp_sz = strtoull(argv[5], NULL, 10);
        return cmd_verify_file(img, argv[3], byte_val, exp_sz);
    } else if (strcmp(cmd, "verify-found") == 0) {
        return cmd_verify_found(img);
    } else {
        fprintf(stderr, "Unknown command or missing args: %s\n", cmd);
        return 2;
    }

    if (err != NTFS_OK) {
        fprintf(stderr, "ntfs_corrupt %s failed: %s\n", cmd, ntfs_strerror(err));
        return 1;
    }
    return 0;
}
