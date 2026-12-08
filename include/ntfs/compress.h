#ifndef NTFS_COMPRESS_H
#define NTFS_COMPRESS_H

#include "ntfs/attr.h"
#include "ntfs/types.h"

#ifdef __cplusplus
extern "C" {
#endif

/* ==========================================================================
 * Native NTFS LZNT1 Compression & Windows Overlay Filter (WOF / CompactOS)
 * Per docs/spec/ntfs-runtime.md §3
 * ========================================================================== */

#define NTFS_LZNT1_CHUNK_SIZE       4096u
#define NTFS_LZNT1_DEFAULT_CU_SHIFT 4u    /* 16 clusters = 64 KiB on 4 KiB clusters */

/* WOF File Provider compression algorithms */
typedef enum ntfs_wof_alg {
    NTFS_WOF_ALG_XPRESS4K   = 0, /* 4 KiB chunks */
    NTFS_WOF_ALG_LZX        = 1, /* 32 KiB chunks */
    NTFS_WOF_ALG_XPRESS8K   = 2, /* 8 KiB chunks */
    NTFS_WOF_ALG_XPRESS16K  = 3  /* 16 KiB chunks */
} ntfs_wof_alg_t;

typedef struct ntfs_wof_info {
    uint32_t       wof_version;           /* 1 */
    uint32_t       wof_provider;          /* 2 = WOF_PROVIDER_FILE */
    uint32_t       file_provider_version; /* 1 */
    ntfs_wof_alg_t algorithm;
    uint32_t       chunk_size;            /* 4096, 8192, 16384, or 32768 */
    uint32_t       flags;
} ntfs_wof_info_t;

/* Low-level LZNT1 chunk & compression-unit (CU) codecs */
ntfs_err_t ntfs_lznt1_decompress_cu(const uint8_t *src, size_t src_len,
                                    uint8_t *dst, size_t cu_bytes);

ntfs_err_t ntfs_lznt1_compress_cu(const uint8_t *src, size_t cu_bytes,
                                  uint8_t *dst, size_t dst_cap,
                                  size_t *out_comp_len);

/* Stream-level LZNT1 read & write (supports partial overwrite RMW & delayed allocation) */
ntfs_err_t ntfs_lznt1_pread(ntfs_attr_handle_t *attr, void *buf, size_t len,
                            uint64_t offset, size_t *out_read);

ntfs_err_t ntfs_lznt1_pwrite(ntfs_attr_handle_t *attr, const void *buf, size_t len,
                             uint64_t offset, size_t *out_written);

ntfs_err_t ntfs_lznt1_truncate(ntfs_attr_handle_t *attr, uint64_t new_size);

/* Low-level MS-XCA XPRESS Huffman & LZX chunk decompressors (for WOF) */
ntfs_err_t ntfs_xpress_huff_decompress(const uint8_t *src, size_t src_len,
                                       uint8_t *dst, size_t expected_out_len);

ntfs_err_t ntfs_lzx_decompress(const uint8_t *src, size_t src_len,
                               uint8_t *dst, size_t expected_out_len);

/* WOF high-level file detection, transparent read, and crash-safe decompression-on-write */
ntfs_err_t ntfs_wof_detect(ntfs_volume_t *vol, ntfs_mft_no_t mft_no,
                           bool *out_is_wof, ntfs_wof_info_t *out_info);

ntfs_err_t ntfs_wof_pread(ntfs_volume_t *vol, ntfs_mft_no_t mft_no,
                          const ntfs_wof_info_t *info,
                          void *buf, size_t len, uint64_t offset,
                          size_t *out_read);

ntfs_err_t ntfs_wof_decompress_on_write(ntfs_volume_t *vol, ntfs_mft_no_t mft_no);

#ifdef __cplusplus
}
#endif

#endif /* NTFS_COMPRESS_H */
