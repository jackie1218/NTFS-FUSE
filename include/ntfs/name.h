#ifndef NTFS_NAME_H
#define NTFS_NAME_H

#include "ntfs/types.h"

#ifdef __cplusplus
extern "C" {
#endif

#define NTFS_MAX_NAME_CHARS     255u
#define NTFS_UPCASE_LEN         65536u
#define NTFS_UPCASE_BYTES       (NTFS_UPCASE_LEN * sizeof(uint16_t)) /* 131072 */

/* Loaded $UpCase table (65,536 UTF-16 code units in host byte order) */
typedef struct ntfs_upcase {
    uint16_t map[NTFS_UPCASE_LEN];
} ntfs_upcase_t;

/* Initialize with canonical Windows NTFS 3.1 default uppercase table. */
void ntfs_upcase_init_default(ntfs_upcase_t *upcase);

/* Load $UpCase from raw 131,072-byte on-disk UTF-16LE buffer. */
ntfs_err_t ntfs_upcase_load(const uint8_t *raw, size_t len, ntfs_upcase_t *out);

/* Serialize $UpCase back to 131,072-byte UTF-16LE buffer. */
void ntfs_upcase_serialize(const ntfs_upcase_t *upcase, uint8_t *out_raw);

/* Basic sanity check (ASCII 'a'..'z' -> 'A'..'Z'). */
bool ntfs_upcase_is_sane(const ntfs_upcase_t *upcase);

/*
 * UTF-16LE <-> UTF-8 conversion (WTF-8 / unpaired surrogate safe).
 * out_len receives output units (bytes for UTF-8 excluding NUL; code units for UTF-16).
 */
ntfs_err_t ntfs_utf16le_to_utf8(const uint8_t *src, size_t src_chars,
                                char *dst, size_t dst_cap, size_t *out_len);

ntfs_err_t ntfs_utf8_to_utf16le(const char *src, size_t src_bytes,
                                uint8_t *dst, size_t dst_cap_chars, size_t *out_chars);

/*
 * Case-insensitive comparison using volume $UpCase table.
 * Returns <0, 0, >0.
 */
int ntfs_upcase_cmp_utf16le(const ntfs_upcase_t *upcase,
                            const uint8_t *a, size_t a_chars,
                            const uint8_t *b, size_t b_chars);

/*
 * Exact $I30 B+ tree collation (ntfs-core.md §4.2):
 * Primary: $UpCase case-insensitive; Secondary tie-break: raw UTF-16LE code unit order.
 */
int ntfs_collate_filename(const ntfs_upcase_t *upcase,
                          const uint8_t *a, size_t a_chars,
                          const uint8_t *b, size_t b_chars);

/* Exact case-sensitive raw UTF-16LE comparison. */
int ntfs_cmp_utf16le_exact(const uint8_t *a, size_t a_chars,
                           const uint8_t *b, size_t b_chars);

/* Validate Win32 filename restrictions (forbidden chars, trailing space/dot, reserved DOS names). */
bool ntfs_name_is_valid_win32(const uint8_t *utf16le, size_t chars);

/* Check if a filename already satisfies 8.3 DOS rules. */
bool ntfs_name_is_8dot3(const uint8_t *utf16le, size_t chars);

/*
 * Generate an 8.3 short name (UTF-16LE, <= 12 chars) for a long name.
 * attempt=1..4 produces BASE~N.EXT; attempt>=5 uses 16-bit hash BAHHHH~K.EXT.
 */
ntfs_err_t ntfs_generate_8dot3(const ntfs_upcase_t *upcase,
                               const uint8_t *long_utf16le, size_t long_chars,
                               uint32_t attempt,
                               uint8_t *out_short_utf16le, size_t *out_short_chars);

#ifdef __cplusplus
}
#endif

#endif /* NTFS_NAME_H */
