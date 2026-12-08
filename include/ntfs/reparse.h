#ifndef NTFS_REPARSE_H
#define NTFS_REPARSE_H

#include "ntfs/types.h"

#ifdef __cplusplus
extern "C" {
#endif

/* ==========================================================================
 * Reparse Points ($REPARSE_POINT 0xC0 & $Extend\$Reparse $R Index)
 * Per docs/spec/ntfs-core.md §5.4
 * ========================================================================== */

#define NTFS_REPARSE_TAG_MICROSOFT      0x80000000u
#define NTFS_REPARSE_TAG_NAME_SURROGATE 0x20000000u
#define NTFS_REPARSE_TAG_DIRECTORY      0x10000000u

#define NTFS_REPARSE_TAG_MOUNT_POINT    0xA0000003u
#define NTFS_REPARSE_TAG_SYMLINK        0xA000000Cu
#define NTFS_REPARSE_TAG_DEDUP          0x80000013u
#define NTFS_REPARSE_TAG_WOF            0x80000017u
#define NTFS_REPARSE_TAG_CLOUD          0x9000001Au
#define NTFS_REPARSE_TAG_APPEXECLINK    0x8000001Bu
#define NTFS_REPARSE_TAG_LX_SYMLINK     0xA000001Du
#define NTFS_REPARSE_TAG_AF_UNIX        0x80000023u
#define NTFS_REPARSE_TAG_LX_FIFO        0x80000024u
#define NTFS_REPARSE_TAG_LX_CHR         0x80000025u
#define NTFS_REPARSE_TAG_LX_BLK         0x80000026u

#define NTFS_SYMLINK_FLAG_RELATIVE      0x00000001u

/* Parsed reparse point summary */
typedef struct ntfs_reparse_info {
    uint32_t tag;
    uint16_t data_length;
    uint32_t symlink_flags;       /* For IO_REPARSE_TAG_SYMLINK */
    char     target_utf8[4096];   /* Translated POSIX path for symlinks/junctions */
    size_t   target_len;
} ntfs_reparse_info_t;

/* Parse raw $REPARSE_POINT attribute payload into structured info + POSIX symlink target. */
ntfs_err_t ntfs_reparse_parse(const uint8_t *raw, size_t raw_len,
                              ntfs_reparse_info_t *out);

/* Build a WSL symlink ($REPARSE_POINT, IO_REPARSE_TAG_LX_SYMLINK) payload. */
ntfs_err_t ntfs_reparse_build_lx_symlink(const char *target_utf8, size_t target_len,
                                         uint8_t *out_buf, size_t cap, size_t *out_len);

/* Build a Windows symlink (IO_REPARSE_TAG_SYMLINK) payload. */
ntfs_err_t ntfs_reparse_build_win_symlink(const char *target_utf8, size_t target_len,
                                          bool is_relative,
                                          uint8_t *out_buf, size_t cap, size_t *out_len);

/* Build an empty WSL special file reparse payload (AF_UNIX, LX_FIFO, LX_CHR, LX_BLK). */
ntfs_err_t ntfs_reparse_build_lx_special(uint32_t tag, uint8_t *out_buf, size_t cap,
                                         size_t *out_len);

/* Read/write/delete $REPARSE_POINT on an MFT record (and sync $Extend\$Reparse $R index). */
ntfs_err_t ntfs_reparse_read(ntfs_volume_t *vol, ntfs_mft_no_t mft_no,
                             ntfs_reparse_info_t *out);
ntfs_err_t ntfs_reparse_set(ntfs_volume_t *vol, ntfs_mft_no_t mft_no,
                            const uint8_t *raw, size_t raw_len);
ntfs_err_t ntfs_reparse_delete(ntfs_volume_t *vol, ntfs_mft_no_t mft_no);

/* Check whether a reparse tag is a cloud placeholder (0x9000*01A). */
static inline bool ntfs_reparse_is_cloud(uint32_t tag) {
    return (tag & 0xFFFF0FFFu) == 0x9000001Au;
}

#ifdef __cplusplus
}
#endif

#endif /* NTFS_REPARSE_H */
