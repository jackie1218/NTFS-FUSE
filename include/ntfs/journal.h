#ifndef NTFS_JOURNAL_H
#define NTFS_JOURNAL_H

#include "ntfs/types.h"

#ifdef __cplusplus
extern "C" {
#endif

/* ==========================================================================
 * $LogFile (LFS v1.1 & v2.0) Journaling & ARIES Recovery
 * Per docs/spec/ntfs-runtime.md §1 & chkdsk-spec.md §2.4
 * ========================================================================== */

#define NTFS_LFS_MAGIC_RSTR         0x52545352u /* "RSTR" */
#define NTFS_LFS_MAGIC_CHKD         0x444B4843u /* "CHKD" */
#define NTFS_LFS_MAGIC_RCRD         0x44524352u /* "RCRD" */

/* LFS_RESTART_AREA.flags */
enum {
    NTFS_LFS_RESTART_SINGLE_PAGE_IO = 0x0001u,
    NTFS_LFS_RESTART_VOLUME_CLEAN   = 0x0002u  /* 1 = clean unmount, 0 = dirty/mounted */
};

/* LFS_RECORD_PAGE_HEADER.flags */
enum {
    NTFS_LFS_PAGE_LOG_RECORD_END    = 0x00000001u
};

/* LFS_RECORD_HEADER.record_type */
enum {
    NTFS_LFS_CLIENT_RECORD          = 1u,
    NTFS_LFS_CLIENT_RESTART         = 2u
};

/* LFS_RECORD_HEADER.flags */
enum {
    NTFS_LFS_REC_MULTI_PAGE         = 0x0001u
};

/* NTFS Redo / Undo Operation Codes (0x00..0x25) */
typedef enum ntfs_log_op {
    NTFS_LOG_NOOP                           = 0x00,
    NTFS_LOG_COMPENSATION_RECORD            = 0x01,
    NTFS_LOG_INIT_FRS                       = 0x02,
    NTFS_LOG_DEALLOC_FRS                    = 0x03,
    NTFS_LOG_WRITE_END_OF_FRS               = 0x04,
    NTFS_LOG_CREATE_ATTR                    = 0x05,
    NTFS_LOG_DELETE_ATTR                    = 0x06,
    NTFS_LOG_UPDATE_RESIDENT_VALUE          = 0x07,
    NTFS_LOG_UPDATE_NONRESIDENT_VALUE       = 0x08,
    NTFS_LOG_UPDATE_MAPPING_PAIRS           = 0x09,
    NTFS_LOG_DELETE_DIRTY_CLUSTERS          = 0x0A,
    NTFS_LOG_SET_NEW_ATTR_SIZES             = 0x0B,
    NTFS_LOG_ADD_INDEX_ENTRY_ROOT           = 0x0C,
    NTFS_LOG_DELETE_INDEX_ENTRY_ROOT        = 0x0D,
    NTFS_LOG_ADD_INDEX_ENTRY_ALLOC          = 0x0E,
    NTFS_LOG_DELETE_INDEX_ENTRY_ALLOC       = 0x0F,
    NTFS_LOG_WRITE_END_OF_INDEX_BUF         = 0x10,
    NTFS_LOG_SET_INDEX_ENTRY_VCN_ROOT       = 0x11,
    NTFS_LOG_SET_INDEX_ENTRY_VCN_ALLOC      = 0x12,
    NTFS_LOG_UPDATE_FILENAME_ROOT           = 0x13,
    NTFS_LOG_UPDATE_FILENAME_ALLOC          = 0x14,
    NTFS_LOG_SET_BITS_BITMAP                = 0x15,
    NTFS_LOG_CLEAR_BITS_BITMAP              = 0x16,
    NTFS_LOG_HOTFIX                         = 0x17,
    NTFS_LOG_END_TOP_LEVEL_ACTION           = 0x18,
    NTFS_LOG_PREPARE_TXN                    = 0x19,
    NTFS_LOG_COMMIT_TXN                     = 0x1A,
    NTFS_LOG_FORGET_TXN                     = 0x1B,
    NTFS_LOG_OPEN_NONRESIDENT_ATTR          = 0x1C,
    NTFS_LOG_OPEN_ATTR_TABLE_DUMP           = 0x1D,
    NTFS_LOG_ATTR_NAMES_DUMP                = 0x1E,
    NTFS_LOG_DIRTY_PAGE_TABLE_DUMP          = 0x1F,
    NTFS_LOG_TXN_TABLE_DUMP                 = 0x20,
    NTFS_LOG_UPDATE_RECORD_DATA_ROOT        = 0x21,
    NTFS_LOG_UPDATE_RECORD_DATA_ALLOC       = 0x22,
    NTFS_LOG_UPDATE_REL_DATA_INDEX          = 0x23,
    NTFS_LOG_UPDATE_REL_DATA_INDEX2         = 0x24,
    NTFS_LOG_ZERO_END_OF_FRS                = 0x25
} ntfs_log_op_t;

/* Opaque journal handle */
typedef struct ntfs_journal ntfs_journal_t;

/* Opaque active transaction handle */
typedef uint32_t ntfs_txn_id_t;

/* Summary status from inspecting $LogFile */
typedef struct ntfs_journal_status {
    uint16_t   major_version;         /* 1 (1.1) or 2 (2.0) */
    uint16_t   minor_version;
    uint32_t   system_page_size;
    uint32_t   log_page_size;
    uint64_t   file_size;
    ntfs_lsn_t current_lsn;
    ntfs_lsn_t oldest_lsn;
    ntfs_lsn_t client_restart_lsn;
    bool       is_virgin_ff;          /* All 0xFF (freshly formatted or chkdsk reset) */
    bool       is_chkdsk_marked;      /* Magic == "CHKD" */
    bool       is_clean;              /* Cleanly unmounted, no replay needed */
} ntfs_journal_status_t;

/* Open and inspect $LogFile (MFT #2). */
ntfs_err_t ntfs_journal_open(ntfs_volume_t *vol, ntfs_journal_t **out_j);
void       ntfs_journal_close(ntfs_journal_t *j);
ntfs_err_t ntfs_journal_get_status(const ntfs_journal_t *j, ntfs_journal_status_t *out);

/*
 * Execute 3-pass ARIES recovery (Analysis -> Redo -> Undo).
 * Applies changes through vol->io (use a COW overlay io for read-only dry-run).
 */
ntfs_err_t ntfs_journal_recover(ntfs_journal_t *j, uint64_t *out_redone,
                                uint64_t *out_undone);

/* Runtime WAL transaction API */
ntfs_err_t ntfs_journal_txn_begin(ntfs_journal_t *j, ntfs_txn_id_t *out_txn);
ntfs_err_t ntfs_journal_log_op(ntfs_journal_t *j, ntfs_txn_id_t txn,
                               ntfs_log_op_t redo_op, ntfs_log_op_t undo_op,
                               ntfs_mft_no_t target_mft, ntfs_vcn_t target_vcn,
                               const ntfs_lcn_t *lcns, uint16_t lcn_count,
                               uint16_t record_off, uint16_t attr_off,
                               const void *redo_data, uint16_t redo_len,
                               const void *undo_data, uint16_t undo_len,
                               ntfs_lsn_t *out_lsn);
ntfs_err_t ntfs_journal_log_op_ex(ntfs_journal_t *j, ntfs_txn_id_t txn,
                                  ntfs_log_op_t redo_op, ntfs_log_op_t undo_op,
                                  ntfs_mft_no_t target_mft, ntfs_vcn_t target_vcn,
                                  const ntfs_lcn_t *lcns, uint16_t lcn_count,
                                  uint16_t cluster_block_off, uint16_t target_block_size,
                                  uint16_t record_off, uint16_t attr_off,
                                  const void *redo_data, uint16_t redo_len,
                                  const void *undo_data, uint16_t undo_len,
                                  ntfs_lsn_t *out_lsn);
ntfs_err_t ntfs_journal_txn_commit(ntfs_journal_t *j, ntfs_txn_id_t txn);
ntfs_err_t ntfs_journal_txn_abort(ntfs_journal_t *j, ntfs_txn_id_t txn);

/* Mark $LogFile RSTR dirty (clear RESTART_VOLUME_IS_CLEAN) and sync on RW mount. */
ntfs_err_t ntfs_journal_mark_dirty(ntfs_journal_t *j);

/* Flush $LogFile up to at least target_lsn (WAL durability barrier). */
ntfs_err_t ntfs_journal_flush_to_lsn(ntfs_journal_t *j, ntfs_lsn_t target_lsn);

/* Write periodic checkpoint and advance RSTR ping-pong page. */
ntfs_err_t ntfs_journal_checkpoint(ntfs_journal_t *j);

/* Execute clean unmount protocol (empty checkpoint + both RSTR pages with VOLUME_CLEAN). */
ntfs_err_t ntfs_journal_clean_unmount(ntfs_journal_t *j);

/* Compute canonical Windows default $LogFile size (bytes) for volume size. */
uint64_t   ntfs_journal_default_size(uint64_t total_sectors,
                                     uint32_t bytes_per_sector,
                                     uint32_t bytes_per_cluster);

/* Reset $LogFile (fill with 0xFF, optionally resizing to new_size_bytes if > 0; for chkdsk /F /L). */
ntfs_err_t ntfs_journal_reset(ntfs_volume_t *vol, uint64_t new_size_bytes);

#ifdef __cplusplus
}
#endif

#endif /* NTFS_JOURNAL_H */
