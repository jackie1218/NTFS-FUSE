#ifndef NTFS_TEST_IMG_H
#define NTFS_TEST_IMG_H

#include "ntfs/boot.h"
#include "ntfs/io.h"
#include "ntfs/types.h"
#include "ntfs/volume.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ==========================================================================
 * Programmatic NTFS Test Image Builder & Corruption Injector
 * Wraps mkntfs for clean NTFS 3.1 image creation plus raw sector/MFT/attr
 * mutation helpers for deterministic unit & chkdsk testing.
 * ========================================================================== */

typedef struct test_img {
    char     path[512];
    uint64_t size_bytes;
    uint32_t cluster_size;
    uint32_t sector_size;
    bool     auto_unlink;
} test_img_t;

/*
 * Create a formatted NTFS 3.1 image at a unique temporary path (or explicit path
 * if path_or_null != NULL) using `mkntfs -F -f`.
 * Default size_mb=16, cluster_size=4096, sector_size=512 if 0 is passed.
 */
ntfs_err_t test_img_create(const char *path_or_null, uint64_t size_mb,
                           uint32_t cluster_size, uint32_t sector_size,
                           const char *label, test_img_t *out);

/* Remove temporary image file if auto_unlink is true. */
void       test_img_destroy(test_img_t *img);

/* Raw byte-level read/write on an image file (bypasses NTFS structures). */
ntfs_err_t test_img_raw_pread(const char *path, void *buf, size_t len, uint64_t offset);
ntfs_err_t test_img_raw_pwrite(const char *path, const void *buf, size_t len, uint64_t offset);

/* Compute a fast FNV-1a 64-bit hash of the entire image file (for zero-modification checks). */
ntfs_err_t test_img_hash_file(const char *path, uint64_t *out_hash);

/* Build a valid synthetic 512-byte NTFS $Boot sector in memory. */
void       test_img_make_synthetic_boot(uint8_t buf[512], uint32_t sector_size,
                                        uint32_t cluster_size, uint64_t total_sectors,
                                        uint64_t mft_lcn, uint64_t mftmirr_lcn,
                                        uint32_t frs_size, uint32_t indx_size);

/* ==========================================================================
 * Deterministic Corruption Injectors (for chkdsk & recovery testing)
 * ========================================================================== */

/* Zero/corrupt primary Sector 0 while leaving backup boot sector intact. */
ntfs_err_t test_corrupt_primary_boot(const char *path);

/* Corrupt $MFTMirr records so they disagree with $MFT records 0..3. */
ntfs_err_t test_corrupt_mftmirr(const char *path);

/* Flip a sector tail in an MFT record so USA unfixup fails (torn write). */
ntfs_err_t test_corrupt_mft_usa(const char *path, ntfs_mft_no_t mft_no);

/*
 * Corrupt two existing non-resident files so file_b shares file_a's first data
 * cluster (cross-linked cluster). Both files must already exist and be non-resident.
 */
ntfs_err_t test_corrupt_crosslink(const char *path, ntfs_mft_no_t mft_a,
                                  ntfs_mft_no_t mft_b);

/* Corrupt a directory's $I30 index (breaks sort order / invalidates entry). */
ntfs_err_t test_corrupt_dir_i30(const char *path, ntfs_mft_no_t dir_mft_no);

/*
 * Inject a directory cycle: make dir_b's $FILE_NAME point to dir_a AND
 * make dir_a's $FILE_NAME parent point to dir_b (with matching $I30 entry).
 */
ntfs_err_t test_corrupt_dir_cycle(const char *path, ntfs_mft_no_t dir_a,
                                  ntfs_mft_no_t dir_b);

/*
 * Create an orphan file: remove file_mft_no's $I30 entry from parent_dir
 * while leaving file_mft_no IN_USE with its $DATA intact.
 */
ntfs_err_t test_corrupt_orphan_file(const char *path, ntfs_mft_no_t parent_dir,
                                    const char *filename);

/* Corrupt $Secure ($SDS mirror / $SII or $SDH) or set an invalid security_id on a file. */
ntfs_err_t test_corrupt_secure(const char *path, ntfs_mft_no_t target_mft_no);

/* Flip bits in $Bitmap (mark free clusters used and/or used clusters free). */
ntfs_err_t test_corrupt_bitmap(const char *path, ntfs_lcn_t free_lcn_to_mark_used,
                               ntfs_lcn_t used_lcn_to_mark_free);

/* Mark $Volume (MFT #3) with NTFS_VOL_IS_DIRTY. */
ntfs_err_t test_corrupt_mark_dirty(const char *path);

#ifdef __cplusplus
}
#endif

#endif /* NTFS_TEST_IMG_H */
