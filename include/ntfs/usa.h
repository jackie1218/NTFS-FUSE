#ifndef NTFS_USA_H
#define NTFS_USA_H

#include "ntfs/types.h"

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Multi-sector Update Sequence Array (USA) fixup mechanism.
 * Per ntfs-core.md §1.4: USA stride is ALWAYS 512 bytes, even on 4Kn disks.
 */
#define NTFS_USA_STRIDE 512u

/*
 * Validate USA header fields (offset >= min_header_size, 2-byte aligned,
 * count == 1 + record_size / 512, fits inside record_size).
 */
ntfs_err_t ntfs_usa_validate_header(const uint8_t *buf, size_t record_size,
                                    size_t min_header_size,
                                    uint16_t *out_usa_offset,
                                    uint16_t *out_usa_count);

/*
 * Verify all 512-byte sector tails match usa[0] (USN) and restore the original
 * 2-byte sector tails from usa[1..usa_count-1] in place.
 * Returns NTFS_ERR_BAD_USA on torn write / USN mismatch.
 */
ntfs_err_t ntfs_usa_unfixup(uint8_t *buf, size_t record_size,
                            size_t min_header_size, uint16_t *out_usn);

/*
 * Increment USN (skipping 0x0000 and 0xFFFF), save the last 2 bytes of each
 * 512-byte sector into usa[1..usa_count-1], and stamp the new USN at each
 * sector tail. Always apply to a write copy or re-unfixup cached buffers.
 */
ntfs_err_t ntfs_usa_fixup(uint8_t *buf, size_t record_size,
                          size_t min_header_size);

#ifdef __cplusplus
}
#endif

#endif /* NTFS_USA_H */
