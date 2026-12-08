#include "ntfs/compress.h"
#include "ntfs/types.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static double now_sec(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec * 1e-9;
}

int main(void) {
    const size_t cu_size = 65536u; /* 64 KiB compression unit */
    const unsigned iters = 512u;   /* 32 MiB total */

    uint8_t *src = (uint8_t *)malloc(cu_size);
    uint8_t *comp = (uint8_t *)malloc(cu_size + 4096u);
    uint8_t *decomp = (uint8_t *)malloc(cu_size);
    if (!src || !comp || !decomp) {
        fprintf(stderr, "bench_lznt1: OOM\n");
        free(src);
        free(comp);
        free(decomp);
        return 1;
    }

    /* Realistic structured text + binary payload (~50% compressible) */
    for (size_t i = 0; i < cu_size; ++i) {
        src[i] = (uint8_t)("NTFS-FUSE2 LZNT1 benchmark payload line 0123456789.\n"[i % 52u]);
    }

    size_t comp_len = 0;
    double t0 = now_sec();
    for (unsigned i = 0; i < iters; ++i) {
        ntfs_err_t err = ntfs_lznt1_compress_cu(src, cu_size, comp, cu_size + 4096u, &comp_len);
        if (err != NTFS_OK) {
            fprintf(stderr, "bench_lznt1: compress failed: %s\n", ntfs_strerror(err));
            free(src);
            free(comp);
            free(decomp);
            return 1;
        }
    }
    double t1 = now_sec();

    double t2 = now_sec();
    for (unsigned i = 0; i < iters; ++i) {
        ntfs_err_t err = ntfs_lznt1_decompress_cu(comp, comp_len, decomp, cu_size);
        if (err != NTFS_OK) {
            fprintf(stderr, "bench_lznt1: decompress failed: %s\n", ntfs_strerror(err));
            free(src);
            free(comp);
            free(decomp);
            return 1;
        }
    }
    double t3 = now_sec();

    if (memcmp(src, decomp, cu_size) != 0) {
        fprintf(stderr, "bench_lznt1: verification mismatch!\n");
        free(src);
        free(comp);
        free(decomp);
        return 1;
    }

    double total_mb = ((double)cu_size * (double)iters) / (1024.0 * 1024.0);
    double comp_mbps = total_mb / (t1 - t0);
    double decomp_mbps = total_mb / (t3 - t2);
    double ratio = 100.0 * (double)comp_len / (double)cu_size;

    printf("LZNT1 compress   : %8.2f MB/s (ratio: %.1f%%, %zu -> %zu bytes)\n",
           comp_mbps, ratio, cu_size, comp_len);
    printf("LZNT1 decompress : %8.2f MB/s\n", decomp_mbps);

    free(src);
    free(comp);
    free(decomp);
    return 0;
}
