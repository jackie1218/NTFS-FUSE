#ifndef NTFS_ATTR_H
#define NTFS_ATTR_H

#include "ntfs/runlist.h"
#include "ntfs/types.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Attribute header flags (offset 0x0C) */
enum {
    NTFS_ATTR_FLAG_COMPRESSED   = 0x0001u,
    NTFS_ATTR_FLAG_ENCRYPTED    = 0x4000u,
    NTFS_ATTR_FLAG_SPARSE       = 0x8000u
};

/* Resident attribute flags (offset 0x16) */
enum {
    NTFS_RES_ATTR_INDEXED       = 0x01u
};

/* $FILE_NAME namespace values (offset 0x41) */
enum {
    NTFS_FN_POSIX               = 0u,
    NTFS_FN_WIN32               = 1u,
    NTFS_FN_DOS                 = 2u,
    NTFS_FN_WIN32_AND_DOS       = 3u
};

/* Decoded common + resident/non-resident attribute record header */
typedef struct ntfs_attr_hdr {
    uint32_t   type;
    uint32_t   length;
    uint8_t    non_resident;
    uint8_t    name_length;           /* UTF-16LE code units */
    uint16_t   name_offset;
    uint16_t   flags;
    uint16_t   instance;

    /* Resident fields (valid when non_resident == 0) */
    uint32_t   value_length;
    uint16_t   value_offset;
    uint8_t    resident_flags;

    /* Non-resident fields (valid when non_resident == 1) */
    ntfs_vcn_t lowest_vcn;
    ntfs_vcn_t highest_vcn;
    uint16_t   mapping_pairs_offset;
    uint8_t    compression_unit;
    uint64_t   allocated_size;
    uint64_t   data_size;
    uint64_t   initialized_size;
    uint64_t   compressed_size;
    bool       has_compressed_size;
} ntfs_attr_hdr_t;

/* Decoded $STANDARD_INFORMATION (0x10) */
typedef struct ntfs_std_info {
    ntfs_time_t creation_time;
    ntfs_time_t mtime;
    ntfs_time_t ctime;
    ntfs_time_t atime;
    uint32_t    file_attributes;
    uint32_t    maximum_versions;
    uint32_t    dir_flags;            /* Offset 0x28: bit 0 = FILE_CS_FLAG_CASE_SENSITIVE_DIR */
    uint32_t    class_id;
    uint32_t    owner_id;             /* NTFS 3.0+ */
    uint32_t    security_id;          /* NTFS 3.0+ */
    uint64_t    quota_charged;        /* NTFS 3.0+ */
    uint64_t    usn;                  /* NTFS 3.0+ */
    bool        is_v3;                /* true if 72 bytes, false if 48 bytes */
} ntfs_std_info_t;

/* Decoded $FILE_NAME (0x30) */
typedef struct ntfs_file_name {
    ntfs_mft_ref_t parent_dir;
    ntfs_time_t    creation_time;
    ntfs_time_t    mtime;
    ntfs_time_t    ctime;
    ntfs_time_t    atime;
    uint64_t       allocated_size;
    uint64_t       data_size;
    uint32_t       file_attributes;
    uint32_t       ea_or_reparse_tag;
    uint8_t        name_len;          /* UTF-16LE code units (1..255) */
    uint8_t        name_type;         /* NTFS_FN_* */
    uint8_t        name_utf16le[512]; /* Raw UTF-16LE bytes (name_len * 2) */
} ntfs_file_name_t;

/* Decoded $ATTRIBUTE_LIST (0x20) entry */
typedef struct ntfs_attr_list_entry {
    uint32_t       type;
    uint16_t       length;
    uint8_t        name_length;
    uint8_t        name_offset;
    ntfs_vcn_t     lowest_vcn;
    ntfs_mft_ref_t mft_ref;
    uint16_t       instance;
    const uint8_t *name_utf16le;      /* Points into backing buffer */
} ntfs_attr_list_entry_t;

/* Decoded $VOLUME_INFORMATION (0x70) */
typedef struct ntfs_vol_info {
    uint8_t  major_ver;
    uint8_t  minor_ver;
    uint16_t flags;                   /* NTFS_VOL_* */
} ntfs_vol_info_t;

/* Decoded $EA_INFORMATION (0xD0) */
typedef struct ntfs_ea_info {
    uint16_t packed_ea_size;
    uint16_t need_ea_count;
    uint32_t query_ea_size;
} ntfs_ea_info_t;

/* Decoded $EA (0xE0) entry view */
typedef struct ntfs_ea_entry {
    uint8_t        flags;             /* 0x80 = FILE_NEED_EA */
    uint8_t        name_len;
    uint16_t       value_len;
    const char    *name;              /* ASCII name (NUL-terminated in buffer) */
    const uint8_t *value;
} ntfs_ea_entry_t;

/* Decoded $OBJECT_ID (0x40) */
typedef struct ntfs_object_id {
    uint8_t object_id[16];
    uint8_t birth_volume_id[16];
    uint8_t birth_object_id[16];
    uint8_t domain_id[16];
    size_t  len;                      /* 16, 32, 48, or 64 */
} ntfs_object_id_t;

/* Single-record attribute iterator */
typedef struct ntfs_attr_iter {
    const uint8_t *record;
    size_t         record_size;
    size_t         offset;
} ntfs_attr_iter_t;

/* Parse/serialize attribute headers and payload structs */
ntfs_err_t ntfs_attr_parse_hdr(const uint8_t *buf, size_t avail, ntfs_attr_hdr_t *out);
ntfs_err_t ntfs_attr_iter_init(const uint8_t *frs, size_t frs_size, ntfs_attr_iter_t *it);
ntfs_err_t ntfs_attr_iter_next(ntfs_attr_iter_t *it, ntfs_attr_hdr_t *out_hdr,
                               size_t *out_offset);

ntfs_err_t ntfs_std_info_parse(const uint8_t *val, size_t len, ntfs_std_info_t *out);
ntfs_err_t ntfs_std_info_serialize(const ntfs_std_info_t *si, uint8_t *out, size_t cap,
                                   size_t *out_len);

ntfs_err_t ntfs_file_name_parse(const uint8_t *val, size_t len, ntfs_file_name_t *out);
ntfs_err_t ntfs_file_name_serialize(const ntfs_file_name_t *fn, uint8_t *out, size_t cap,
                                    size_t *out_len);

ntfs_err_t ntfs_vol_info_parse(const uint8_t *val, size_t len, ntfs_vol_info_t *out);
ntfs_err_t ntfs_vol_info_serialize(const ntfs_vol_info_t *vi, uint8_t *out, size_t cap);

ntfs_err_t ntfs_ea_info_parse(const uint8_t *val, size_t len, ntfs_ea_info_t *out);
ntfs_err_t ntfs_ea_find(const uint8_t *ea_buf, size_t ea_len, const char *name,
                        ntfs_ea_entry_t *out);

/*
 * High-level attribute lookup & stream I/O across base + extension records
 * (transparently follows $ATTRIBUTE_LIST when present).
 */
typedef struct ntfs_attr_handle {
    ntfs_volume_t *vol;
    ntfs_mft_no_t  base_mft_no;
    uint32_t       type;
    uint8_t        name_utf16le[512];
    uint8_t        name_len;
    bool           non_resident;
    uint16_t       flags;
    uint8_t        compression_unit;
    uint64_t       allocated_size;
    uint64_t       data_size;
    uint64_t       initialized_size;
    uint64_t       compressed_size;
    ntfs_runlist_t runlist;           /* Decoded across all extents if non-resident */
} ntfs_attr_handle_t;

ntfs_err_t ntfs_attr_open(ntfs_volume_t *vol, ntfs_mft_no_t base_mft_no,
                          uint32_t type, const uint8_t *name_utf16le, uint8_t name_len,
                          ntfs_attr_handle_t *out);
void       ntfs_attr_close(ntfs_attr_handle_t *attr);

/* Read bytes from an opened attribute (respects sparse holes and initialized_size VDL). */
ntfs_err_t ntfs_attr_pread(ntfs_attr_handle_t *attr, void *buf, size_t len,
                           uint64_t offset, size_t *out_read);

/* Write bytes to an opened attribute (promotes resident->non-resident, zero-fills VDL gaps). */
ntfs_err_t ntfs_attr_pwrite(ntfs_attr_handle_t *attr, const void *buf, size_t len,
                            uint64_t offset, size_t *out_written);

/* Resize/truncate an opened attribute (updates allocated/data/initialized sizes & frees/allocs runs). */
ntfs_err_t ntfs_attr_truncate(ntfs_attr_handle_t *attr, uint64_t new_size);

/*
 * Persist a modified non-resident attribute's runlist and size fields to disk,
 * splitting extents across extension FRSs and updating $ATTRIBUTE_LIST as needed.
 * Shared by attr.c, compress.c, and alloc.c.
 */
ntfs_err_t ntfs_attr_persist_nonresident(ntfs_attr_handle_t *attr);

/* In-record resident attribute helpers (also used by chkdsk & index engine). */
ntfs_err_t ntfs_frs_find_attr(const uint8_t *frs, size_t frs_size,
                              uint32_t type, const uint8_t *name_utf16le, uint8_t name_len,
                              ntfs_attr_hdr_t *out_hdr, size_t *out_offset);
ntfs_err_t ntfs_frs_insert_resident_attr(uint8_t *frs, size_t frs_size,
                                         uint32_t type, const uint8_t *name_utf16le,
                                         uint8_t name_len, uint8_t res_flags,
                                         const void *val, size_t val_len);
ntfs_err_t ntfs_frs_delete_attr_at(uint8_t *frs, size_t frs_size, size_t attr_offset);

/* Spill attributes into an extension MFT record and build/update $ATTRIBUTE_LIST. */
ntfs_err_t ntfs_mft_spill_to_extension(ntfs_volume_t *vol, ntfs_mft_no_t base_mft_no,
                                       uint8_t *base_frs);

#ifdef __cplusplus
}
#endif

#endif /* NTFS_ATTR_H */
