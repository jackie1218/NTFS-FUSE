#ifndef NTFS_INDEX_H
#define NTFS_INDEX_H

#include "ntfs/attr.h"
#include "ntfs/types.h"

#ifdef __cplusplus
extern "C" {
#endif

#define NTFS_INDX_MAGIC             0x58444E49u /* "INDX" */
#define NTFS_INDX_HDR_MIN_SIZE      0x28u
#define NTFS_INDEX_MAX_DEPTH        32u

/* INDEX_HEADER flags */
enum {
    NTFS_INDEX_SMALL                = 0x00u, /* Leaf / resident only */
    NTFS_INDEX_LARGE                = 0x01u  /* Has $INDEX_ALLOCATION subnodes */
};

/* INDEX_ENTRY flags */
enum {
    NTFS_IE_NODE                    = 0x0001u, /* Has 8-byte subnode_vcn at end */
    NTFS_IE_END                     = 0x0002u  /* Sentinel last entry in node */
};

/* Decoded INDEX_HEADER (16 bytes) */
typedef struct ntfs_index_hdr {
    uint32_t entries_offset;
    uint32_t index_length;
    uint32_t allocated_size;
    uint8_t  flags;
} ntfs_index_hdr_t;

/* Decoded $INDEX_ROOT (0x90) fixed header */
typedef struct ntfs_index_root {
    uint32_t         attr_type;
    uint32_t         collation_rule;
    uint32_t         index_block_size;
    int8_t           clusters_per_index_block;
    ntfs_index_hdr_t header;
} ntfs_index_root_t;

/* Decoded INDX block header (in $INDEX_ALLOCATION) */
typedef struct ntfs_index_block_hdr {
    uint32_t         magic;
    uint16_t         usa_offset;
    uint16_t         usa_count;
    ntfs_lsn_t       lsn;
    ntfs_vcn_t       vcn;
    ntfs_index_hdr_t header;
} ntfs_index_block_hdr_t;

/* Decoded INDEX_ENTRY view */
typedef struct ntfs_index_entry {
    ntfs_mft_ref_t indexed_file;    /* Valid for $I30; for view indexes use data_offset/data_len */
    uint16_t       data_offset;     /* Valid for view indexes ($SDH, $SII, $O, $Q, $R) */
    uint16_t       data_length;     /* Valid for view indexes */
    uint16_t       length;
    uint16_t       key_length;
    uint16_t       flags;
    const uint8_t *key;             /* Points into node buffer */
    ntfs_vcn_t     subnode_vcn;     /* Valid iff (flags & NTFS_IE_NODE) */
} ntfs_index_entry_t;

/* Parse index headers & entries */
ntfs_err_t ntfs_index_root_parse(const uint8_t *buf, size_t len, ntfs_index_root_t *out);
ntfs_err_t ntfs_index_block_parse(const uint8_t *buf, size_t len, ntfs_index_block_hdr_t *out);
ntfs_err_t ntfs_index_entry_parse(const uint8_t *buf, size_t avail, ntfs_index_entry_t *out);

/* Convert index block VCN to byte offset in $INDEX_ALLOCATION (cluster vs 512B sector rule). */
uint64_t   ntfs_index_vcn_to_offset(const ntfs_volume_t *vol, ntfs_vcn_t vcn);
ntfs_vcn_t ntfs_index_offset_to_vcn(const ntfs_volume_t *vol, uint64_t byte_offset);

/* ==========================================================================
 * Directory ($I30) Operations
 * ========================================================================== */

/* Lookup a UTF-16LE filename in directory dir_mft_no. */
ntfs_err_t ntfs_dir_lookup(ntfs_volume_t *vol, ntfs_mft_no_t dir_mft_no,
                           const uint8_t *name_utf16le, size_t name_chars,
                           bool case_sensitive,
                           ntfs_mft_ref_t *out_ref, ntfs_file_name_t *out_fn);

/* Callback for directory enumeration. Return false to stop early. */
typedef bool (*ntfs_dir_enum_cb)(ntfs_mft_ref_t ref, const ntfs_file_name_t *fn,
                                 uint64_t cookie, void *ctx);

/* Enumerate directory entries starting at opaque resume cookie (0 = beginning). */
ntfs_err_t ntfs_dir_enum(ntfs_volume_t *vol, ntfs_mft_no_t dir_mft_no,
                         uint64_t start_cookie, ntfs_dir_enum_cb cb, void *ctx);

/*
 * Key-based directory enumeration resume: yields entries strictly greater than
 * after_name_utf16le (using $I30 collation), or from the beginning if NULL/0.
 * Stable across concurrent unlink/create so rm -rf / tar never skip live files.
 */
ntfs_err_t ntfs_dir_enum_after(ntfs_volume_t *vol, ntfs_mft_no_t dir_mft_no,
                               const uint8_t *after_name_utf16le,
                               size_t after_name_chars,
                               ntfs_dir_enum_cb cb, void *ctx);

/* Insert a $FILE_NAME entry into directory $I30 (handles root promotion & B+ tree splits). */
ntfs_err_t ntfs_dir_insert(ntfs_volume_t *vol, ntfs_mft_no_t dir_mft_no,
                           ntfs_mft_ref_t file_ref, const ntfs_file_name_t *fn,
                           bool case_sensitive);

/* Delete a $FILE_NAME entry from directory $I30 (handles internal successor, split-on-delete, empty block reclaim). */
ntfs_err_t ntfs_dir_delete(ntfs_volume_t *vol, ntfs_mft_no_t dir_mft_no,
                           const uint8_t *name_utf16le, size_t name_chars,
                           bool case_sensitive);

/* Update cached duplicated info (sizes, timestamps, attrs, reparse tag) inside $I30 entry. */
ntfs_err_t ntfs_dir_update_fn(ntfs_volume_t *vol, ntfs_mft_no_t dir_mft_no,
                              ntfs_mft_ref_t file_ref, const ntfs_file_name_t *fn);

/* Check if directory contains zero entries (excluding "." if any). */
ntfs_err_t ntfs_dir_is_empty(ntfs_volume_t *vol, ntfs_mft_no_t dir_mft_no, bool *out_empty);

/* Rebuild a directory's $I30 B+ tree from scratch from a list of entries (for chkdsk Stage 2). */
typedef struct ntfs_dir_rebuild_item {
    ntfs_mft_ref_t   file_ref;
    ntfs_file_name_t fn;
} ntfs_dir_rebuild_item_t;

ntfs_err_t ntfs_dir_rebuild(ntfs_volume_t *vol, ntfs_mft_no_t dir_mft_no,
                            const ntfs_dir_rebuild_item_t *items, size_t count);

/* ==========================================================================
 * Generic View Index Operations ($SDH, $SII, $O, $Q, $R)
 * ========================================================================== */
ntfs_err_t ntfs_view_index_lookup(ntfs_volume_t *vol, ntfs_mft_no_t mft_no,
                                  const uint8_t *idx_name_utf16le, uint8_t idx_name_len,
                                  uint32_t collation_rule,
                                  const void *key, size_t key_len,
                                  void *out_data, size_t data_cap, size_t *out_data_len);

ntfs_err_t ntfs_view_index_insert(ntfs_volume_t *vol, ntfs_mft_no_t mft_no,
                                  const uint8_t *idx_name_utf16le, uint8_t idx_name_len,
                                  uint32_t collation_rule,
                                  const void *key, size_t key_len,
                                  const void *data, size_t data_len);

ntfs_err_t ntfs_view_index_delete(ntfs_volume_t *vol, ntfs_mft_no_t mft_no,
                                  const uint8_t *idx_name_utf16le, uint8_t idx_name_len,
                                  uint32_t collation_rule,
                                  const void *key, size_t key_len);

#ifdef __cplusplus
}
#endif

#endif /* NTFS_INDEX_H */
