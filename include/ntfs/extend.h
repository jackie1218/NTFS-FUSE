#ifndef NTFS_EXTEND_H
#define NTFS_EXTEND_H

#include "ntfs/types.h"

#ifdef __cplusplus
extern "C" {
#endif

/* ==========================================================================
 * $Extend System Metadata Files ($UsnJrnl, $ObjId, $Quota, $Reparse)
 * Per docs/spec/ntfs-core.md §5.6 & chkdsk-spec.md §3.4
 * ========================================================================== */

/* $Quota flags (aligned with ntfs-core.md §5.6 & chkdsk-spec.md §3.4) */
enum {
    NTFS_QUOTA_FLAG_TRACKING_ENABLED    = 0x00000010u,
    NTFS_QUOTA_FLAG_ENFORCEMENT_ENABLED = 0x00000020u,
    NTFS_QUOTA_FLAG_TRACKING_REQUESTED  = 0x00000040u,
    NTFS_QUOTA_FLAG_OUT_OF_DATE         = 0x00000200u,
    NTFS_QUOTA_FLAG_CORRUPT             = 0x00000400u
};

/* $UsnJrnl:$Max (32 bytes) */
typedef struct ntfs_usn_max {
    uint64_t maximum_size;
    uint64_t allocation_delta;
    uint64_t usn_id;
    uint64_t lowest_valid_usn;
} ntfs_usn_max_t;

/* USN reason flags (subset for common mutations) */
enum {
    NTFS_USN_REASON_DATA_OVERWRITE      = 0x00000001u,
    NTFS_USN_REASON_DATA_EXTEND         = 0x00000002u,
    NTFS_USN_REASON_DATA_TRUNCATION     = 0x00000004u,
    NTFS_USN_REASON_FILE_CREATE         = 0x00000100u,
    NTFS_USN_REASON_FILE_DELETE         = 0x00000200u,
    NTFS_USN_REASON_RENAME_OLD_NAME     = 0x00001000u,
    NTFS_USN_REASON_RENAME_NEW_NAME     = 0x00002000u,
    NTFS_USN_REASON_BASIC_INFO_CHANGE   = 0x00008000u,
    NTFS_USN_REASON_HARD_LINK_CHANGE    = 0x00010000u,
    NTFS_USN_REASON_REPARSE_POINT_CHANGE= 0x00100000u
};
#define NTFS_USN_REASON_CLOSE           0x80000000u

/* Lookup MFT numbers of $Extend children ($ObjId, $Quota, $Reparse, $UsnJrnl) during mount. */
ntfs_err_t ntfs_extend_init(ntfs_volume_t *vol);

/* $Reparse ($R index, COLLATION_NTOFS_ULONGS = 0x13) */
ntfs_err_t ntfs_extend_reparse_insert(ntfs_volume_t *vol, uint32_t tag,
                                      ntfs_mft_ref_t mft_ref);
ntfs_err_t ntfs_extend_reparse_delete(ntfs_volume_t *vol, uint32_t tag,
                                      ntfs_mft_ref_t mft_ref);

/* $ObjId ($O index, COLLATION_NTOFS_ULONGS = 0x13) */
ntfs_err_t ntfs_extend_objid_delete(ntfs_volume_t *vol, const uint8_t object_id[16]);

/* $Quota ($Q index) — mark out-of-date if tracking is enabled and modified */
ntfs_err_t ntfs_extend_quota_mark_out_of_date(ntfs_volume_t *vol);

/* $UsnJrnl ($Max / $J) — read $Max and append a USN_RECORD_V2 if active */
ntfs_err_t ntfs_usn_read_max(ntfs_volume_t *vol, ntfs_usn_max_t *out);
ntfs_err_t ntfs_usn_append_v2(ntfs_volume_t *vol, ntfs_mft_ref_t file_ref,
                              ntfs_mft_ref_t parent_ref, uint32_t reason,
                              uint32_t file_attrs,
                              const uint8_t *name_utf16le, uint8_t name_len,
                              uint64_t *out_usn);

#ifdef __cplusplus
}
#endif

#endif /* NTFS_EXTEND_H */
