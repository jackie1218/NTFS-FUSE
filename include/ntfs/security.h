#ifndef NTFS_SECURITY_H
#define NTFS_SECURITY_H

#include "ntfs/types.h"
#include <sys/types.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ==========================================================================
 * $Secure (MFT #9: $SDS, $SDH, $SII) & WSL POSIX Metadata EAs
 * Per docs/spec/ntfs-core.md §5.5 & chkdsk-spec.md §3.3
 * ========================================================================== */

#define NTFS_SDS_CHUNK_SIZE         0x40000u /* 256 KiB per half (512 KiB mirror pair) */
#define NTFS_SDS_MIRROR_STRIDE      0x80000u /* 512 KiB */
#define NTFS_SDS_HDR_SIZE           20u
#define NTFS_SEC_ID_FIRST_VALID     0x100u   /* 256; IDs 0..255 are reserved */

/* 20-byte SECURITY_DESCRIPTOR_HEADER in $SDS / $SDH / $SII */
typedef struct ntfs_sd_hdr {
    uint32_t hash;
    uint32_t security_id;
    uint64_t offset;
    uint32_t length; /* 20 + sd_byte_length */
} ntfs_sd_hdr_t;

/* WSL POSIX metadata stored in $EA ($LXUID, $LXGID, $LXMOD, $LXDEV) */
typedef struct ntfs_wsl_meta {
    bool     has_uid;
    bool     has_gid;
    bool     has_mode;
    bool     has_dev;
    uid_t    uid;
    gid_t    gid;
    mode_t   mode;
    uint64_t rdev;
} ntfs_wsl_meta_t;

/* Canonical NTFS rotational SD hash (ntfs-core.md §5.5). */
uint32_t   ntfs_sd_hash(const uint8_t *sd, uint32_t sd_len);

/* Validate self-relative Windows SECURITY_DESCRIPTOR structure & ACL framing. */
ntfs_err_t ntfs_sd_validate(const uint8_t *sd, size_t sd_len);

/* Build a canonical default Windows self-relative SD (Administrators + SYSTEM + Users). */
ntfs_err_t ntfs_sd_build_default(bool is_dir, uint8_t *out_buf, size_t cap,
                                 size_t *out_len);

/* Lookup a security descriptor in $Secure ($SII -> $SDS) by security_id. */
ntfs_err_t ntfs_secure_lookup(ntfs_volume_t *vol, uint32_t security_id,
                              uint8_t *out_sd, size_t cap, size_t *out_len);

/*
 * Deduplicate via $SDH or append to $SDS (both master & mirror 256 KiB halves)
 * and insert into $SDH + $SII. Returns assigned security_id.
 */
ntfs_err_t ntfs_secure_insert(ntfs_volume_t *vol, const uint8_t *sd, size_t sd_len,
                              uint32_t *out_security_id);

/* Read/write WSL POSIX EAs ($LXUID, $LXGID, $LXMOD, $LXDEV) on an MFT record. */
ntfs_err_t ntfs_wsl_meta_read(ntfs_volume_t *vol, ntfs_mft_no_t mft_no,
                              ntfs_wsl_meta_t *out);
ntfs_err_t ntfs_wsl_meta_write(ntfs_volume_t *vol, ntfs_mft_no_t mft_no,
                               const ntfs_wsl_meta_t *meta);

#ifdef __cplusplus
}
#endif

#endif /* NTFS_SECURITY_H */
