#ifndef NTFS_BOOT_H
#define NTFS_BOOT_H

#include "ntfs/io.h"
#include "ntfs/types.h"

#ifdef __cplusplus
extern "C" {
#endif

#define NTFS_BOOT_SECTOR_MIN_SIZE 512u
#define NTFS_BOOT_OEM_ID          "NTFS    "
#define NTFS_BOOT_SIGNATURE       0xAA55u

/* Parsed & validated NTFS $Boot BPB and derived volume geometry */
typedef struct ntfs_boot {
    uint16_t bytes_per_sector;        /* 512, 1024, 2048, or 4096 */
    uint8_t  raw_sectors_per_cluster; /* Raw BPB byte (handles 0xF4..0xFF large clusters) */
    uint32_t sectors_per_cluster;     /* Decoded cluster size in sectors */
    uint32_t bytes_per_cluster;       /* 512 .. 2,097,152 */
    uint32_t cluster_shift;           /* log2(bytes_per_cluster) */
    uint8_t  media_descriptor;        /* 0xF8 fixed disk */
    uint64_t total_sectors;           /* Addressable sectors (excludes backup boot sector) */
    uint64_t total_clusters;          /* total_sectors / sectors_per_cluster */
    uint64_t mft_lcn;                 /* Starting LCN of $MFT */
    uint64_t mftmirr_lcn;             /* Starting LCN of $MFTMirr */
    int8_t   clusters_per_mft_record; /* Signed BPB encoding */
    uint32_t mft_record_size;         /* Decoded bytes (typically 1024 or 4096) */
    int8_t   clusters_per_index_block;/* Signed BPB encoding */
    uint32_t index_block_size;        /* Decoded bytes (typically 4096) */
    uint64_t volume_serial_number;
    uint32_t mftmirr_records;         /* max(4, bytes_per_cluster / mft_record_size) */
    uint64_t backup_boot_offset;      /* Byte offset of backup boot sector */
} ntfs_boot_t;

/* Parse and validate a raw 512+ byte boot sector buffer against device_size_bytes. */
ntfs_err_t ntfs_boot_parse(const uint8_t *buf, size_t len,
                           uint64_t device_size_bytes, ntfs_boot_t *out);

/*
 * Read and validate Sector 0 from io; if invalid and allow_backup_fallback is true,
 * attempt to read the backup boot sector at the end of the device.
 */
ntfs_err_t ntfs_boot_read(ntfs_io_t *io, bool allow_backup_fallback,
                          ntfs_boot_t *out, bool *out_used_backup);

/* Serialize a validated ntfs_boot_t into a 512+ byte boot sector buffer (preserving bootstrap code if non-zero). */
ntfs_err_t ntfs_boot_serialize(const ntfs_boot_t *boot, uint8_t *buf, size_t len);

/* Read backup boot sector and write it over primary Sector 0 (for chkdsk /F). */
ntfs_err_t ntfs_boot_repair_primary(ntfs_io_t *io, ntfs_boot_t *out);

/* Copy primary Sector 0 to the backup boot sector at end of volume (for chkdsk /F). */
ntfs_err_t ntfs_boot_sync_backup(ntfs_io_t *io, const ntfs_boot_t *boot);

#ifdef __cplusplus
}
#endif

#endif /* NTFS_BOOT_H */
