#ifndef NTFS_MFT_H
#define NTFS_MFT_H

#include "ntfs/types.h"

#ifdef __cplusplus
extern "C" {
#endif

#define NTFS_MFT_MAGIC_FILE     0x454C4946u /* "FILE" */
#define NTFS_MFT_MAGIC_BAAD     0x44414142u /* "BAAD" */
#define NTFS_MFT_HDR_MIN_SIZE   0x2Au       /* NTFS 1.2 */
#define NTFS_MFT_HDR_V31_SIZE   0x30u       /* NTFS 3.1 */

/* MFT Record Flags (offset 0x16) */
enum {
    NTFS_MFT_REC_IN_USE         = 0x0001u,
    NTFS_MFT_REC_IS_DIRECTORY   = 0x0002u,
    NTFS_MFT_REC_IS_SYSTEM      = 0x0004u,
    NTFS_MFT_REC_IS_VIEW_INDEX  = 0x0008u
};

/* Decoded MFT FILE Record Segment header */
typedef struct ntfs_mft_hdr {
    uint32_t       magic;
    uint16_t       usa_offset;
    uint16_t       usa_count;
    ntfs_lsn_t     lsn;
    uint16_t       sequence_number;
    uint16_t       link_count;
    uint16_t       attrs_offset;
    uint16_t       flags;
    uint32_t       bytes_in_use;
    uint32_t       bytes_allocated;
    ntfs_mft_ref_t base_mft_record;
    uint16_t       next_attr_instance;
    uint32_t       mft_record_number;
} ntfs_mft_hdr_t;

/* Parse/serialize MFT record header (on an already-unfixed-up buffer). */
ntfs_err_t ntfs_mft_parse_hdr(const uint8_t *buf, size_t len, ntfs_mft_hdr_t *out);
ntfs_err_t ntfs_mft_write_hdr(uint8_t *buf, size_t len, const ntfs_mft_hdr_t *hdr);

/* Validate full MFT record header & attribute framing invariants. */
ntfs_err_t ntfs_mft_validate_record(const uint8_t *buf, size_t frs_size,
                                    ntfs_mft_no_t expected_no, bool strict);

/* Initialize a fresh empty in-use MFT record buffer (unfixed-up in memory). */
ntfs_err_t ntfs_mft_init_record(uint8_t *buf, size_t frs_size,
                                ntfs_mft_no_t mft_no, uint16_t seq_no,
                                uint16_t flags, ntfs_mft_ref_t base_ref);

/*
 * Read an MFT record by index from the volume (applies USA unfixup).
 * Uses the MFT cache when available; caller supplies a buffer of size frs_size.
 */
ntfs_err_t ntfs_mft_read_record(ntfs_volume_t *vol, ntfs_mft_no_t mft_no,
                                uint8_t *out_buf);

/*
 * Write an unfixed-up MFT record buffer to the volume (applies USA fixup on
 * a write copy and synchronously mirrors records 0..mftmirr_records-1 to $MFTMirr).
 */
ntfs_err_t ntfs_mft_write_record(ntfs_volume_t *vol, ntfs_mft_no_t mft_no,
                                 const uint8_t *buf);

/* Allocate a free MFT record (>= NTFS_FIRST_USER_MFT), expanding $MFT if needed. */
ntfs_err_t ntfs_mft_alloc_record(ntfs_volume_t *vol, uint16_t flags,
                                 ntfs_mft_ref_t base_ref,
                                 ntfs_mft_no_t *out_no, uint16_t *out_seq,
                                 uint8_t *out_buf);

/* Free an MFT record (clears IN_USE, increments sequence_number, clears $MFT:$BITMAP bit). */
ntfs_err_t ntfs_mft_free_record(ntfs_volume_t *vol, ntfs_mft_no_t mft_no);

/* Synchronize records 0..mftmirr_records-1 from $MFT to $MFTMirr. */
ntfs_err_t ntfs_mft_sync_mirror(ntfs_volume_t *vol);

#ifdef __cplusplus
}
#endif

#endif /* NTFS_MFT_H */
