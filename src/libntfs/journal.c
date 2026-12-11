#include "ntfs/journal.h"
#include "ntfs/alloc.h"
#include "ntfs/attr.h"
#include "ntfs/cache.h"
#include "ntfs/endian.h"
#include "ntfs/index.h"
#include "ntfs/mft.h"
#include "ntfs/usa.h"
#include "ntfs/volume.h"

#include <pthread.h>
#include <stdlib.h>
#include <string.h>

#define NTFS_LFS_REC_HDR_LEN        48u
#define NTFS_LOG_REC_HDR_FIXED_LEN  32u /* Fixed part before lcns_for_page[] */
#define NTFS_LFS_CLIENT_REC_LEN     160u
#define NTFS_LFS_PAGE_DATA_OFF      0x40u
#define NTFS_LFS_MAX_ACTIVE_TXNS    64u
#define NTFS_RESTART_ENTRY_ALLOC    0xFFFFFFFFu

typedef struct ntfs_active_txn {
    bool       in_use;
    uint32_t   id;
    uint8_t    state; /* 1=Active, 2=Prepared, 3=Committed */
    ntfs_lsn_t first_lsn;
    ntfs_lsn_t prev_lsn;
    ntfs_lsn_t undo_next_lsn;
} ntfs_active_txn_t;

typedef struct ro_tail_page {
    uint64_t target_off;
    uint8_t *data;
} ro_tail_page_t;

struct ntfs_journal {
    ntfs_volume_t    *vol;
    pthread_mutex_t   lock;

    uint16_t          major_version;
    uint16_t          minor_version;
    uint32_t          system_page_size;
    uint32_t          log_page_size;
    uint64_t          file_size;
    uint32_t          seq_number_bits;
    uint16_t          restart_offset;
    uint16_t          client_array_offset;
    uint16_t          record_header_length;
    uint16_t          log_page_data_offset;
    uint16_t          restart_flags;
    uint32_t          open_count;
    uint16_t          client_seq_number;

    ntfs_lsn_t        current_lsn;
    ntfs_lsn_t        oldest_lsn;
    ntfs_lsn_t        client_restart_lsn;
    ntfs_lsn_t        flushed_lsn;

    bool              is_virgin_ff;
    bool              is_chkdsk_marked;
    bool              is_clean;
    bool              initialized_for_write;

    /* Active write ring state */
    uint64_t          cur_seq;
    uint64_t          tail_page_off;
    uint32_t          next_rec_off;
    uint8_t          *tail_page;
    bool              tail_dirty;
    uint8_t           rstr_ping_pong; /* 0 or 1 */
    uint8_t           tail_copy_slot; /* LFS 1.1: 2..3; LFS 2.0: 2..33 */

    /* Cached $LogFile handle & RO reconciled tail-copy pages during recovery */
    bool               lf_cached;
    ntfs_attr_handle_t lf_attr;
    ro_tail_page_t    *ro_tc_pages;
    size_t             ro_tc_count;

    ntfs_active_txn_t txns[NTFS_LFS_MAX_ACTIVE_TXNS];
    uint32_t          next_txn_id;
};

/* ==========================================================================
 * LSN Encoding & Circular Ring Arithmetic
 * ========================================================================== */

static uint32_t calc_seq_number_bits(uint64_t file_size) {
    uint32_t bits = 0;
    uint64_t tmp = file_size;
    while (tmp > 0 && bits < 60u) {
        tmp >>= 1u;
        bits++;
    }
    return 67u - bits;
}

static inline uint64_t ring_start_off(const ntfs_journal_t *j) {
    return ((j->major_version >= 2u) ? 0x22ULL : 4ULL) * (uint64_t)j->log_page_size;
}

static inline uint64_t lsn_to_seq(const ntfs_journal_t *j, ntfs_lsn_t lsn) {
    return (uint64_t)lsn >> (64u - j->seq_number_bits);
}

static inline uint64_t lsn_to_off(const ntfs_journal_t *j, ntfs_lsn_t lsn) {
    if (j->seq_number_bits <= 3u || j->seq_number_bits >= 64u) {
        return 0;
    }
    return (((uint64_t)lsn << j->seq_number_bits) >> (j->seq_number_bits - 3u));
}

static inline ntfs_lsn_t make_lsn(const ntfs_journal_t *j, uint64_t seq, uint64_t off) {
    return (ntfs_lsn_t)((seq << (64u - j->seq_number_bits)) | (off >> 3u));
}

static uint64_t next_ring_page_off(const ntfs_journal_t *j, uint64_t page_off,
                                   uint64_t *io_seq) {
    uint64_t next = page_off + j->log_page_size;
    if (next >= j->file_size) {
        next = ring_start_off(j);
        if (io_seq != NULL) {
            (*io_seq)++;
        }
    }
    return next;
}

static bool is_all_ff(const uint8_t *buf, size_t len) {
    for (size_t i = 0; i < len; ++i) {
        if (buf[i] != 0xFFu) {
            return false;
        }
    }
    return true;
}

/* ==========================================================================
 * Low-level $LogFile Stream Read/Write Helpers
 * ========================================================================== */

static ntfs_err_t logfile_pread(ntfs_volume_t *vol, void *buf, size_t len, uint64_t off) {
    ntfs_attr_handle_t lf;
    ntfs_err_t err = ntfs_attr_open(vol, NTFS_MFT_LOGFILE, NTFS_AT_DATA, NULL, 0, &lf);
    if (err != NTFS_OK) {
        return err;
    }
    size_t got = 0;
    err = ntfs_attr_pread(&lf, buf, len, off, &got);
    ntfs_attr_close(&lf);
    if (err != NTFS_OK) {
        return err;
    }
    if (got < len) {
        return NTFS_ERR_JOURNAL;
    }
    return NTFS_OK;
}

static ntfs_err_t logfile_pwrite(ntfs_volume_t *vol, const void *buf, size_t len, uint64_t off) {
    ntfs_attr_handle_t lf;
    ntfs_err_t err = ntfs_attr_open(vol, NTFS_MFT_LOGFILE, NTFS_AT_DATA, NULL, 0, &lf);
    if (err != NTFS_OK) {
        return err;
    }
    size_t written = 0;
    err = ntfs_attr_pwrite(&lf, buf, len, off, &written);
    ntfs_attr_close(&lf);
    if (err != NTFS_OK) {
        return err;
    }
    if (written < len) {
        return NTFS_ERR_IO;
    }
    return NTFS_OK;
}

static ntfs_err_t logfile_pread_j(ntfs_journal_t *j, void *buf, size_t len, uint64_t off) {
    if (j != NULL && j->lf_cached) {
        size_t got = 0;
        ntfs_err_t err = ntfs_attr_pread(&j->lf_attr, buf, len, off, &got);
        if (err != NTFS_OK) {
            return err;
        }
        return (got < len) ? NTFS_ERR_JOURNAL : NTFS_OK;
    }
    return logfile_pread(j->vol, buf, len, off);
}

static void ro_tc_clear(ntfs_journal_t *j) {
    if (j->ro_tc_pages != NULL) {
        for (size_t i = 0; i < j->ro_tc_count; ++i) {
            free(j->ro_tc_pages[i].data);
        }
        free(j->ro_tc_pages);
        j->ro_tc_pages = NULL;
        j->ro_tc_count = 0;
    }
}

static void ro_tc_store(ntfs_journal_t *j, uint64_t target_off, const uint8_t *page_data) {
    for (size_t i = 0; i < j->ro_tc_count; ++i) {
        if (j->ro_tc_pages[i].target_off == target_off) {
            memcpy(j->ro_tc_pages[i].data, page_data, j->log_page_size);
            return;
        }
    }
    ro_tail_page_t *np = (ro_tail_page_t *)realloc(
        j->ro_tc_pages, (j->ro_tc_count + 1u) * sizeof(*np));
    if (np == NULL) {
        return;
    }
    uint8_t *cp = (uint8_t *)malloc(j->log_page_size);
    if (cp == NULL) {
        j->ro_tc_pages = np;
        return;
    }
    memcpy(cp, page_data, j->log_page_size);
    j->ro_tc_pages = np;
    j->ro_tc_pages[j->ro_tc_count].target_off = target_off;
    j->ro_tc_pages[j->ro_tc_count].data       = cp;
    j->ro_tc_count++;
}

/* ==========================================================================
 * RSTR Page Validation & Parsing
 * ========================================================================== */

typedef struct parsed_rstr {
    bool       valid;
    bool       is_chkd;
    ntfs_lsn_t chkdsk_lsn;
    uint16_t   major_ver;
    uint16_t   minor_ver;
    uint32_t   sys_page_size;
    uint32_t   log_page_size;
    uint16_t   restart_off;
    uint16_t   client_arr_off;
    uint16_t   rec_hdr_len;
    uint16_t   log_page_data_off;
    uint16_t   flags;
    uint32_t   seq_bits;
    uint64_t   file_size;
    uint32_t   open_count;
    ntfs_lsn_t current_lsn;
    uint16_t   client_in_use;
    ntfs_lsn_t oldest_lsn;
    ntfs_lsn_t client_restart_lsn;
    uint16_t   client_seq_num;
} parsed_rstr_t;

static void parse_rstr_page(uint8_t *page, size_t page_len, uint64_t lf_data_size,
                            parsed_rstr_t *out) {
    memset(out, 0, sizeof(*out));
    if (page_len < 512u) {
        return;
    }
    uint32_t magic = ntfs_le32(page);
    if (magic == NTFS_LFS_MAGIC_CHKD) {
        out->valid      = true;
        out->is_chkd    = true;
        out->chkdsk_lsn = ntfs_sle64(page + 0x08);
        return;
    }
    if (magic != NTFS_LFS_MAGIC_RSTR) {
        return;
    }

    uint32_t sys_pg = ntfs_le32(page + 0x10);
    uint32_t log_pg = ntfs_le32(page + 0x14);
    uint16_t rest_off = ntfs_le16(page + 0x18);
    uint16_t minor = ntfs_le16(page + 0x1A);
    uint16_t major = ntfs_le16(page + 0x1C);

    if (!NTFS_IS_POW2(sys_pg) || sys_pg < 512u || sys_pg > page_len) {
        return;
    }
    if (!NTFS_IS_POW2(log_pg) || log_pg < 512u || log_pg > 65536u) {
        return;
    }
    if (!((major == 1u && (minor == 0u || minor == 1u)) || (major == 2u && minor == 0u))) {
        return;
    }
    uint16_t usa_off = ntfs_le16(page + 0x04);
    uint16_t usa_cnt = ntfs_le16(page + 0x06);
    if (ntfs_usa_unfixup(page, sys_pg, 0x1Eu, NULL) != NTFS_OK) {
        /* Fallback matching Windows/ntfs-3g/ntfs3: accept if sector-0 USN matches and RA fits in sector 0 */
        bool sec0_ok = (usa_off >= 0x1Eu && usa_cnt >= 2u &&
                        (size_t)usa_off + 4u <= 510u &&
                        memcmp(page + 510u, page + usa_off, 2u) == 0 &&
                        rest_off >= 0x20u && (size_t)rest_off + 0x18u <= 510u);
        if (!sec0_ok) {
            return;
        }
        uint16_t pre_ra_len = ntfs_le16(page + rest_off + 0x14);
        if ((size_t)rest_off + (size_t)pre_ra_len > 510u) {
            return;
        }
        memcpy(page + 510u, page + usa_off + 2u, 2u);
    }
    if (rest_off < 0x20u || (rest_off & 7u) != 0 ||
        (size_t)usa_off + (size_t)usa_cnt * 2u > (size_t)rest_off ||
        (size_t)rest_off + 0x30u > sys_pg) {
        return;
    }

    const uint8_t *ra = page + rest_off;
    ntfs_lsn_t cur_lsn    = ntfs_sle64(ra + 0x00);
    uint16_t   log_cli    = ntfs_le16(ra + 0x08);
    uint16_t   cli_in_use = ntfs_le16(ra + 0x0C);
    uint16_t   flags      = ntfs_le16(ra + 0x0E);
    uint32_t   seq_bits   = ntfs_le32(ra + 0x10);
    uint16_t   ra_len     = ntfs_le16(ra + 0x14);
    uint16_t   cli_off    = ntfs_le16(ra + 0x16);
    int64_t    fsize      = ntfs_sle64(ra + 0x18);
    uint16_t   rec_hlen   = ntfs_le16(ra + 0x24);
    uint16_t   data_off   = ntfs_le16(ra + 0x26);
    uint32_t   open_cnt   = ntfs_le32(ra + 0x28);

    if ((size_t)rest_off + (size_t)ra_len > sys_pg ||
        (size_t)rest_off + (size_t)cli_off + NTFS_LFS_CLIENT_REC_LEN > sys_pg) {
        return;
    }
    uint64_t min_fsize = ((major >= 2u) ? 0x24ULL : 6ULL) * (uint64_t)log_pg;
    if (fsize < (int64_t)min_fsize || (uint64_t)fsize > lf_data_size) {
        return;
    }
    if (data_off < 0x30u || data_off >= log_pg || (data_off & 7u) != 0) {
        return;
    }

    out->valid             = true;
    out->major_ver         = major;
    out->minor_ver         = minor;
    out->sys_page_size     = sys_pg;
    out->log_page_size     = log_pg;
    out->restart_off       = rest_off;
    out->client_arr_off    = cli_off;
    out->rec_hdr_len       = (rec_hlen >= NTFS_LFS_REC_HDR_LEN && rec_hlen <= 256u)
                                 ? rec_hlen
                                 : (uint16_t)NTFS_LFS_REC_HDR_LEN;
    out->log_page_data_off = data_off;
    out->flags             = flags;
    out->seq_bits          = (seq_bits > 3u && seq_bits < 64u)
                                 ? seq_bits
                                 : calc_seq_number_bits((uint64_t)fsize);
    out->file_size         = (uint64_t)fsize;
    out->open_count        = open_cnt;
    out->current_lsn       = cur_lsn;
    out->client_in_use     = cli_in_use;

    if (log_cli >= 1u && cli_in_use != 0xFFFFu && cli_in_use < log_cli) {
        size_t coff = (size_t)rest_off + (size_t)cli_off
                    + (size_t)cli_in_use * NTFS_LFS_CLIENT_REC_LEN;
        if (coff + NTFS_LFS_CLIENT_REC_LEN <= sys_pg) {
            const uint8_t *cr = page + coff;
            out->oldest_lsn         = ntfs_sle64(cr + 0x00);
            out->client_restart_lsn = ntfs_sle64(cr + 0x08);
            out->client_seq_num     = ntfs_le16(cr + 0x14);
        }
    }
}

/* ==========================================================================
 * Log Record Reading (Single & Multi-Page Reassembly)
 * ========================================================================== */

typedef struct read_log_rec {
    ntfs_lsn_t this_lsn;
    ntfs_lsn_t prev_lsn;
    ntfs_lsn_t undo_next_lsn;
    uint32_t   data_len;
    uint16_t   client_seq;
    uint16_t   client_idx;
    uint32_t   record_type;
    uint32_t   txn_id;
    uint16_t   flags;
    uint8_t   *payload; /* malloc'd buffer of size data_len */
    ntfs_lsn_t next_lsn;
} read_log_rec_t;

static void read_log_rec_free(read_log_rec_t *r) {
    free(r->payload);
    r->payload = NULL;
}

static ntfs_err_t read_rcrd_page(ntfs_journal_t *j, uint64_t page_off, uint8_t *page_buf) {
    for (size_t i = 0; i < j->ro_tc_count; ++i) {
        if (j->ro_tc_pages[i].target_off == page_off) {
            memcpy(page_buf, j->ro_tc_pages[i].data, j->log_page_size);
            return NTFS_OK;
        }
    }
    ntfs_err_t err = logfile_pread_j(j, page_buf, j->log_page_size, page_off);
    if (err != NTFS_OK) {
        return err;
    }
    if (ntfs_le32(page_buf) != NTFS_LFS_MAGIC_RCRD) {
        return NTFS_ERR_JOURNAL;
    }
    return ntfs_usa_unfixup(page_buf, j->log_page_size, 0x28u, NULL);
}

static ntfs_err_t read_log_record_at(ntfs_journal_t *j, ntfs_lsn_t lsn,
                                     read_log_rec_t *out) {
    memset(out, 0, sizeof(*out));
    if (lsn <= 0) {
        return NTFS_ERR_INVAL;
    }
    uint16_t rec_hdr_len = (j->record_header_length >= NTFS_LFS_REC_HDR_LEN)
        ? j->record_header_length
        : (uint16_t)NTFS_LFS_REC_HDR_LEN;
    uint64_t seq = lsn_to_seq(j, lsn);
    uint64_t off = lsn_to_off(j, lsn);
    uint64_t rstart = ring_start_off(j);
    if (off < rstart || off >= j->file_size || (off & 7u) != 0) {
        return NTFS_ERR_JOURNAL;
    }

    uint64_t page_off = off & ~((uint64_t)j->log_page_size - 1u);
    uint32_t in_page  = (uint32_t)(off - page_off);
    if (in_page < j->log_page_data_offset || in_page + rec_hdr_len > j->log_page_size) {
        return NTFS_ERR_JOURNAL;
    }

    uint8_t *page = (uint8_t *)malloc(j->log_page_size);
    if (page == NULL) {
        return NTFS_ERR_NOMEM;
    }
    ntfs_err_t err = read_rcrd_page(j, page_off, page);
    if (err != NTFS_OK) {
        free(page);
        return err;
    }

    const uint8_t *rh = page + in_page;
    ntfs_lsn_t this_lsn = ntfs_sle64(rh + 0x00);
    if (this_lsn != lsn) {
        free(page);
        return NTFS_ERR_JOURNAL;
    }

    out->this_lsn      = this_lsn;
    out->prev_lsn      = ntfs_sle64(rh + 0x08);
    out->undo_next_lsn = ntfs_sle64(rh + 0x10);
    out->data_len      = ntfs_le32(rh + 0x18);
    out->client_seq    = ntfs_le16(rh + 0x1C);
    out->client_idx    = ntfs_le16(rh + 0x1E);
    out->record_type   = ntfs_le32(rh + 0x20);
    out->txn_id        = ntfs_le32(rh + 0x24);
    out->flags         = ntfs_le16(rh + 0x28);

    if (out->data_len > 16u * 1024u * 1024u) {
        free(page);
        return NTFS_ERR_JOURNAL;
    }

    if (out->data_len > 0) {
        out->payload = (uint8_t *)malloc(out->data_len);
        if (out->payload == NULL) {
            free(page);
            return NTFS_ERR_NOMEM;
        }
    }

    uint32_t pos = in_page + rec_hdr_len;
    uint32_t copied = 0;
    uint64_t cur_page_off = page_off;
    uint64_t cur_seq = seq;

    while (copied < out->data_len) {
        if (pos >= j->log_page_size) {
            cur_page_off = next_ring_page_off(j, cur_page_off, &cur_seq);
            err = read_rcrd_page(j, cur_page_off, page);
            if (err != NTFS_OK) {
                read_log_rec_free(out);
                free(page);
                return err;
            }
            pos = j->log_page_data_offset;
        }
        uint32_t avail = j->log_page_size - pos;
        uint32_t need  = out->data_len - copied;
        uint32_t take  = (avail < need) ? avail : need;
        memcpy(out->payload + copied, page + pos, take);
        copied += take;
        pos    += take;
    }

    /* Advance to next page ONLY if this_lsn == page_last_lsn or header won't fit */
    ntfs_lsn_t page_last_lsn = ntfs_sle64(page + 0x08);
    uint32_t next_in_page    = (uint32_t)NTFS_ALIGN8(pos);
    if (this_lsn == page_last_lsn ||
        next_in_page + rec_hdr_len > j->log_page_size) {
        cur_page_off = next_ring_page_off(j, cur_page_off, &cur_seq);
        next_in_page = j->log_page_data_offset;
    }
    out->next_lsn = make_lsn(j, cur_seq, cur_page_off + next_in_page);

    free(page);
    return NTFS_OK;
}

/* ==========================================================================
 * Open / Close / Status
 * ========================================================================== */

ntfs_err_t ntfs_journal_open(ntfs_volume_t *vol, ntfs_journal_t **out_j) {
    if (vol == NULL || out_j == NULL) {
        return NTFS_ERR_INVAL;
    }
    *out_j = NULL;

    ntfs_attr_handle_t lf;
    ntfs_err_t err = ntfs_attr_open(vol, NTFS_MFT_LOGFILE, NTFS_AT_DATA, NULL, 0, &lf);
    if (err != NTFS_OK) {
        return err;
    }
    uint64_t lf_size = lf.data_size;
    ntfs_attr_close(&lf);

    uint32_t default_pg = (vol->boot.bytes_per_sector > 4096u)
        ? vol->boot.bytes_per_sector
        : 4096u;
    if (lf_size < (uint64_t)8u * default_pg) {
        return NTFS_ERR_JOURNAL;
    }

    ntfs_journal_t *j = (ntfs_journal_t *)calloc(1, sizeof(*j));
    if (j == NULL) {
        return NTFS_ERR_NOMEM;
    }
    if (pthread_mutex_init(&j->lock, NULL) != 0) {
        free(j);
        return NTFS_ERR_NOMEM;
    }
    j->vol         = vol;
    j->next_txn_id = 1u;

    uint32_t read_pg = default_pg;
    uint8_t *pg0 = (uint8_t *)malloc(read_pg);
    uint8_t *pg1 = (uint8_t *)malloc(read_pg);
    if (pg0 == NULL || pg1 == NULL) {
        free(pg0);
        free(pg1);
        pthread_mutex_destroy(&j->lock);
        free(j);
        return NTFS_ERR_NOMEM;
    }

    err = logfile_pread(vol, pg0, read_pg, 0);
    if (err == NTFS_OK && ntfs_le32(pg0) == NTFS_LFS_MAGIC_RSTR) {
        uint32_t hdr_sys_pg = ntfs_le32(pg0 + 0x10);
        if (NTFS_IS_POW2(hdr_sys_pg) && hdr_sys_pg > read_pg &&
            hdr_sys_pg <= 65536u && lf_size >= 2ULL * (uint64_t)hdr_sys_pg) {
            uint8_t *np0 = (uint8_t *)malloc(hdr_sys_pg);
            uint8_t *np1 = (uint8_t *)malloc(hdr_sys_pg);
            if (np0 != NULL && np1 != NULL) {
                free(pg0);
                free(pg1);
                pg0 = np0;
                pg1 = np1;
                read_pg = hdr_sys_pg;
                err = logfile_pread(vol, pg0, read_pg, 0);
            } else {
                free(np0);
                free(np1);
            }
        }
    }
    if (err == NTFS_OK) {
        err = logfile_pread(vol, pg1, read_pg, read_pg);
    }
    if (err != NTFS_OK) {
        free(pg0);
        free(pg1);
        pthread_mutex_destroy(&j->lock);
        free(j);
        return err;
    }

    if (is_all_ff(pg0, read_pg) && is_all_ff(pg1, read_pg)) {
        j->is_virgin_ff         = true;
        j->is_clean             = true;
        bool can_v2             = (vol->boot.bytes_per_sector >= 4096u) &&
                                  (lf_size >= 0x26ULL * (uint64_t)default_pg);
        j->major_version        = (uint16_t)(can_v2 ? 2u : 1u);
        j->minor_version        = (uint16_t)(can_v2 ? 0u : 1u);
        j->system_page_size     = default_pg;
        j->log_page_size        = default_pg;
        j->file_size            = (lf_size / default_pg) * default_pg;
        j->seq_number_bits      = calc_seq_number_bits(j->file_size);
        j->restart_offset       = 0x30u;
        j->client_array_offset  = (j->major_version >= 2u) ? 0x40u : 0x30u;
        j->record_header_length = NTFS_LFS_REC_HDR_LEN;
        j->log_page_data_offset = NTFS_LFS_PAGE_DATA_OFF;
        j->restart_flags        = NTFS_LFS_RESTART_VOLUME_CLEAN;
        j->cur_seq              = 1u;
        j->tail_page_off        = ring_start_off(j);
        j->next_rec_off         = j->log_page_data_offset;
        j->tail_copy_slot       = 2u;
        free(pg0);
        free(pg1);
        *out_j = j;
        return NTFS_OK;
    }

    parsed_rstr_t r0, r1;
    parse_rstr_page(pg0, read_pg, lf_size, &r0);
    parse_rstr_page(pg1, read_pg, lf_size, &r1);
    free(pg0);
    free(pg1);

    const parsed_rstr_t *sel = NULL;
    if (r0.valid && r1.valid) {
        if (r0.is_chkd && r1.is_chkd) {
            sel = &r0;
        } else if (r0.is_chkd) {
            sel = (r0.chkdsk_lsn == 0 || r0.chkdsk_lsn >= r1.current_lsn) ? &r0 : &r1;
            j->rstr_ping_pong = (sel == &r0) ? 1u : 0u;
        } else if (r1.is_chkd) {
            sel = (r1.chkdsk_lsn == 0 || r1.chkdsk_lsn >= r0.current_lsn) ? &r1 : &r0;
            j->rstr_ping_pong = (sel == &r0) ? 1u : 0u;
        } else {
            bool r0_dirty = (r0.flags & NTFS_LFS_RESTART_VOLUME_CLEAN) == 0;
            bool r1_dirty = (r1.flags & NTFS_LFS_RESTART_VOLUME_CLEAN) == 0;
            if (r0.current_lsn > r1.current_lsn ||
                (r0.current_lsn == r1.current_lsn &&
                 (r0.open_count > r1.open_count ||
                  (r0.open_count == r1.open_count && (r0_dirty || !r1_dirty))))) {
                sel = &r0;
                j->rstr_ping_pong = 1u;
            } else {
                sel = &r1;
                j->rstr_ping_pong = 0u;
            }
        }
    } else if (r0.valid) {
        sel = &r0;
        j->rstr_ping_pong = 1u;
    } else if (r1.valid) {
        sel = &r1;
        j->rstr_ping_pong = 0u;
    } else {
        pthread_mutex_destroy(&j->lock);
        free(j);
        return NTFS_ERR_JOURNAL;
    }

    if (sel->is_chkd) {
        j->is_chkdsk_marked     = true;
        j->is_clean             = true;
        bool can_v2             = (vol->boot.bytes_per_sector >= 4096u) &&
                                  (lf_size >= 0x26ULL * (uint64_t)default_pg);
        j->major_version        = (uint16_t)(can_v2 ? 2u : 1u);
        j->minor_version        = (uint16_t)(can_v2 ? 0u : 1u);
        j->system_page_size     = default_pg;
        j->log_page_size        = default_pg;
        j->file_size            = (lf_size / default_pg) * default_pg;
        j->seq_number_bits      = calc_seq_number_bits(j->file_size);
        j->restart_offset       = 0x30u;
        j->client_array_offset  = (j->major_version >= 2u) ? 0x40u : 0x30u;
        j->record_header_length = NTFS_LFS_REC_HDR_LEN;
        j->log_page_data_offset = NTFS_LFS_PAGE_DATA_OFF;
        j->restart_flags        = NTFS_LFS_RESTART_VOLUME_CLEAN;
        j->cur_seq              = 1u;
        j->tail_page_off        = ring_start_off(j);
        j->next_rec_off         = j->log_page_data_offset;
        j->tail_copy_slot       = 2u;
        *out_j = j;
        return NTFS_OK;
    }

    j->major_version        = sel->major_ver;
    j->minor_version        = sel->minor_ver;
    j->system_page_size     = sel->sys_page_size;
    j->log_page_size        = sel->log_page_size;
    j->file_size            = sel->file_size;
    j->seq_number_bits      = sel->seq_bits;
    j->restart_offset       = sel->restart_off;
    j->client_array_offset  = sel->client_arr_off;
    j->record_header_length = sel->rec_hdr_len;
    j->log_page_data_offset = sel->log_page_data_off;
    j->restart_flags        = sel->flags;
    j->open_count           = sel->open_count;
    j->current_lsn          = sel->current_lsn;
    j->oldest_lsn           = sel->oldest_lsn;
    j->client_restart_lsn   = sel->client_restart_lsn;
    j->client_seq_number    = sel->client_seq_num;
    j->flushed_lsn          = sel->current_lsn;
    j->tail_copy_slot       = 2u;

    /* Determine cleanliness (honor VOLUME_CLEAN on both LFS 1.1 and 2.0) */
    if (sel->client_in_use == 0xFFFFu || sel->client_restart_lsn == 0) {
        j->is_clean = true;
    } else if ((sel->flags & NTFS_LFS_RESTART_VOLUME_CLEAN) != 0) {
        j->is_clean = true;
    } else {
        j->is_clean = false;
    }

    /* Set next write position after current_lsn */
    if (j->current_lsn > 0) {
        j->cur_seq       = lsn_to_seq(j, j->current_lsn);
        uint64_t off     = lsn_to_off(j, j->current_lsn);
        uint64_t pgoff   = off & ~((uint64_t)j->log_page_size - 1u);
        j->tail_page_off = next_ring_page_off(j, pgoff, &j->cur_seq);
        j->next_rec_off  = j->log_page_data_offset;
    } else {
        j->cur_seq       = 1u;
        j->tail_page_off = ring_start_off(j);
        j->next_rec_off  = j->log_page_data_offset;
    }

    *out_j = j;
    return NTFS_OK;
}

void ntfs_journal_close(ntfs_journal_t *j) {
    if (j == NULL) {
        return;
    }
    if (j->lf_cached) {
        ntfs_attr_close(&j->lf_attr);
        j->lf_cached = false;
    }
    ro_tc_clear(j);
    free(j->tail_page);
    pthread_mutex_destroy(&j->lock);
    free(j);
}

ntfs_err_t ntfs_journal_get_status(const ntfs_journal_t *j, ntfs_journal_status_t *out) {
    if (j == NULL || out == NULL) {
        return NTFS_ERR_INVAL;
    }
    out->major_version      = j->major_version;
    out->minor_version      = j->minor_version;
    out->system_page_size   = j->system_page_size;
    out->log_page_size      = j->log_page_size;
    out->file_size          = j->file_size;
    out->current_lsn        = j->current_lsn;
    out->oldest_lsn         = j->oldest_lsn;
    out->client_restart_lsn = j->client_restart_lsn;
    out->is_virgin_ff       = j->is_virgin_ff;
    out->is_chkdsk_marked   = j->is_chkdsk_marked;
    out->is_clean           = j->is_clean;
    return NTFS_OK;
}

/* ==========================================================================
 * 3-Pass ARIES Dirty-Volume Recovery
 * ========================================================================== */

typedef struct dpt_entry {
    uint16_t   target_attr;
    ntfs_vcn_t vcn;
    ntfs_lsn_t oldest_lsn;
    uint16_t   lcn_count;
    ntfs_lcn_t lcns[8];
} dpt_entry_t;

typedef struct tt_entry {
    uint32_t   txn_id;
    uint8_t    state; /* 1=Active, 2=Prepared, 3=Committed */
    ntfs_lsn_t first_lsn;
    ntfs_lsn_t prev_lsn;
    ntfs_lsn_t undo_next_lsn;
} tt_entry_t;

typedef struct oat_entry {
    uint16_t      target_attr;
    ntfs_mft_no_t mft_no;
    uint32_t      attr_type;
    bool          is_named;
    uint8_t       name_chars;
    uint8_t       name_u16[512];
} oat_entry_t;

typedef struct aries_ctx {
    dpt_entry_t *dpt;
    size_t       dpt_count;
    size_t       dpt_cap;

    tt_entry_t  *tt;
    size_t       tt_count;
    size_t       tt_cap;

    oat_entry_t *oat;
    size_t       oat_count;
    size_t       oat_cap;
} aries_ctx_t;

static void oat_add(aries_ctx_t *ctx, uint16_t target_attr,
                    ntfs_mft_no_t mft_no, uint32_t attr_type,
                    bool is_named, const uint8_t *name_u16, uint8_t name_chars) {
    for (size_t i = 0; i < ctx->oat_count; ++i) {
        if (ctx->oat[i].target_attr == target_attr) {
            ctx->oat[i].mft_no     = mft_no;
            ctx->oat[i].attr_type  = attr_type;
            ctx->oat[i].is_named   = is_named;
            ctx->oat[i].name_chars = name_chars;
            if (name_chars > 0 && name_u16 != NULL) {
                memcpy(ctx->oat[i].name_u16, name_u16, (size_t)name_chars * 2u);
            }
            return;
        }
    }
    if (ctx->oat_count == ctx->oat_cap) {
        size_t nc = (ctx->oat_cap == 0) ? 16u : ctx->oat_cap * 2u;
        oat_entry_t *np = (oat_entry_t *)realloc(ctx->oat, nc * sizeof(*np));
        if (np == NULL) {
            return;
        }
        ctx->oat     = np;
        ctx->oat_cap = nc;
    }
    oat_entry_t *e = &ctx->oat[ctx->oat_count++];
    memset(e, 0, sizeof(*e));
    e->target_attr = target_attr;
    e->mft_no      = mft_no;
    e->attr_type   = attr_type;
    e->is_named    = is_named;
    e->name_chars  = name_chars;
    if (name_chars > 0 && name_u16 != NULL) {
        memcpy(e->name_u16, name_u16, (size_t)name_chars * 2u);
    }
}

static const oat_entry_t *oat_find(const aries_ctx_t *ctx, uint16_t target_attr) {
    for (size_t i = 0; i < ctx->oat_count; ++i) {
        if (ctx->oat[i].target_attr == target_attr) {
            return &ctx->oat[i];
        }
    }
    return NULL;
}

static dpt_entry_t *dpt_find(aries_ctx_t *ctx, uint16_t attr, ntfs_vcn_t vcn) {
    for (size_t i = 0; i < ctx->dpt_count; ++i) {
        if (ctx->dpt[i].target_attr == attr) {
            ntfs_vcn_t span = (ctx->dpt[i].lcn_count > 0) ? (ntfs_vcn_t)ctx->dpt[i].lcn_count : 1;
            if (vcn >= ctx->dpt[i].vcn && vcn < ctx->dpt[i].vcn + span) {
                return &ctx->dpt[i];
            }
        }
    }
    return NULL;
}

static ntfs_err_t dpt_add(aries_ctx_t *ctx, uint16_t attr, ntfs_vcn_t vcn,
                          ntfs_lsn_t oldest_lsn, const ntfs_lcn_t *lcns, uint16_t lcn_count) {
    if (dpt_find(ctx, attr, vcn) != NULL) {
        return NTFS_OK;
    }
    if (ctx->dpt_count == ctx->dpt_cap) {
        size_t nc = (ctx->dpt_cap == 0) ? 32u : ctx->dpt_cap * 2u;
        dpt_entry_t *np = (dpt_entry_t *)realloc(ctx->dpt, nc * sizeof(*np));
        if (np == NULL) {
            return NTFS_ERR_NOMEM;
        }
        ctx->dpt     = np;
        ctx->dpt_cap = nc;
    }
    dpt_entry_t *e = &ctx->dpt[ctx->dpt_count++];
    memset(e, 0, sizeof(*e));
    e->target_attr = attr;
    e->vcn         = vcn;
    e->oldest_lsn  = oldest_lsn;
    e->lcn_count   = (lcn_count > 8u) ? 8u : lcn_count;
    for (uint16_t i = 0; i < e->lcn_count; ++i) {
        e->lcns[i] = lcns[i];
    }
    return NTFS_OK;
}

static void dpt_remove_lcn_range(aries_ctx_t *ctx, ntfs_lcn_t start, int64_t count) {
    if (count <= 0) {
        return;
    }
    ntfs_lcn_t end = 0;
    if (!ntfs_add_s64(start, count, &end)) {
        end = INT64_MAX;
    }
    for (size_t i = 0; i < ctx->dpt_count; ) {
        bool hit = false;
        for (uint16_t k = 0; k < ctx->dpt[i].lcn_count; ++k) {
            if (ctx->dpt[i].lcns[k] >= start && ctx->dpt[i].lcns[k] < end) {
                hit = true;
                break;
            }
        }
        if (hit) {
            ctx->dpt[i] = ctx->dpt[--ctx->dpt_count];
        } else {
            i++;
        }
    }
}

static tt_entry_t *tt_find(aries_ctx_t *ctx, uint32_t txn_id) {
    for (size_t i = 0; i < ctx->tt_count; ++i) {
        if (ctx->tt[i].txn_id == txn_id) {
            return &ctx->tt[i];
        }
    }
    return NULL;
}

static tt_entry_t *tt_get_or_add(aries_ctx_t *ctx, uint32_t txn_id, ntfs_lsn_t first_lsn) {
    tt_entry_t *e = tt_find(ctx, txn_id);
    if (e != NULL) {
        return e;
    }
    if (ctx->tt_count == ctx->tt_cap) {
        size_t nc = (ctx->tt_cap == 0) ? 16u : ctx->tt_cap * 2u;
        tt_entry_t *np = (tt_entry_t *)realloc(ctx->tt, nc * sizeof(*np));
        if (np == NULL) {
            return NULL;
        }
        ctx->tt     = np;
        ctx->tt_cap = nc;
    }
    e = &ctx->tt[ctx->tt_count++];
    memset(e, 0, sizeof(*e));
    e->txn_id        = txn_id;
    e->state         = 1u; /* Active */
    e->first_lsn     = first_lsn;
    e->prev_lsn      = first_lsn;
    e->undo_next_lsn = first_lsn;
    return e;
}

static void tt_remove(aries_ctx_t *ctx, uint32_t txn_id) {
    for (size_t i = 0; i < ctx->tt_count; ++i) {
        if (ctx->tt[i].txn_id == txn_id) {
            ctx->tt[i] = ctx->tt[--ctx->tt_count];
            return;
        }
    }
}

typedef struct tc_cand {
    uint64_t   target_off;
    ntfs_lsn_t last_lsn;
    uint8_t   *page;
} tc_cand_t;

static void reconcile_tail_copy_pages(ntfs_journal_t *j) {
    ro_tc_clear(j);
    if ((j->restart_flags & NTFS_LFS_RESTART_SINGLE_PAGE_IO) != 0) {
        return;
    }
    uint8_t *tc = (uint8_t *)malloc(j->log_page_size);
    uint8_t *rp = (uint8_t *)malloc(j->log_page_size);
    if (tc == NULL || rp == NULL) {
        free(tc);
        free(rp);
        return;
    }

    uint64_t rstart = ring_start_off(j);
    uint64_t max_slot = (j->major_version >= 2u) ? 33u : 3u;
    uint64_t total_pages = j->file_size / j->log_page_size;
    if (max_slot >= total_pages) {
        max_slot = (total_pages > 2u) ? (total_pages - 1u) : 1u;
    }

    tc_cand_t cands[32];
    size_t cand_count = 0;

    for (uint64_t slot = 2u; slot <= max_slot && cand_count < 32u; ++slot) {
        if (logfile_pread_j(j, tc, j->log_page_size, slot * j->log_page_size) != NTFS_OK) {
            continue;
        }
        if (ntfs_le32(tc) != NTFS_LFS_MAGIC_RCRD) {
            continue;
        }
        if (ntfs_usa_unfixup(tc, j->log_page_size, 0x28u, NULL) != NTFS_OK) {
            continue;
        }

        uint64_t target_off = 0;
        ntfs_lsn_t tc_lsn = 0;
        if (j->major_version >= 2u) {
            target_off = (uint64_t)ntfs_le32(tc + 0x3Cu);
            tc_lsn     = ntfs_sle64(tc + 0x08u);
        } else {
            target_off = ntfs_le64(tc + 0x08u);
            tc_lsn     = ntfs_sle64(tc + 0x20u);
        }

        if (target_off < rstart || target_off >= j->file_size ||
            (target_off & (j->log_page_size - 1u)) != 0 || tc_lsn <= 0) {
            continue;
        }
        uint64_t lsn_off = lsn_to_off(j, tc_lsn);
        if (lsn_off < rstart || lsn_off >= j->file_size) {
            continue;
        }

        bool use_tc = false;
        if (logfile_pread_j(j, rp, j->log_page_size, target_off) != NTFS_OK ||
            ntfs_le32(rp) != NTFS_LFS_MAGIC_RCRD ||
            ntfs_usa_unfixup(rp, j->log_page_size, 0x28u, NULL) != NTFS_OK) {
            use_tc = true;
        } else {
            ntfs_lsn_t rp_lsn = (j->major_version >= 2u)
                ? ntfs_sle64(rp + 0x08u)
                : ntfs_sle64(rp + 0x20u);
            if (tc_lsn > rp_lsn) {
                use_tc = true;
            }
        }

        if (use_tc) {
            uint8_t *copy = (uint8_t *)malloc(j->log_page_size);
            if (copy != NULL) {
                memcpy(copy, tc, j->log_page_size);
                if (j->major_version >= 2u) {
                    ntfs_put_le32(copy + 0x3Cu, 0u);
                } else {
                    ntfs_put_sle64(copy + 0x08u, tc_lsn);
                }
                cands[cand_count].target_off = target_off;
                cands[cand_count].last_lsn   = tc_lsn;
                cands[cand_count].page       = copy;
                cand_count++;
            }
        }
    }

    /* Sort candidates ascending by last_lsn so newer pages overwrite older ones */
    for (size_t i = 1u; i < cand_count; ++i) {
        tc_cand_t key = cands[i];
        size_t k = i;
        while (k > 0 && cands[k - 1u].last_lsn > key.last_lsn) {
            cands[k] = cands[k - 1u];
            k--;
        }
        cands[k] = key;
    }

    for (size_t i = 0; i < cand_count; ++i) {
        if (j->vol->opts.read_only) {
            ro_tc_store(j, cands[i].target_off, cands[i].page);
        } else {
            if (ntfs_usa_fixup(cands[i].page, j->log_page_size, 0x28u) == NTFS_OK) {
                (void)logfile_pwrite(j->vol, cands[i].page, j->log_page_size,
                                     cands[i].target_off);
            }
        }
        free(cands[i].page);
    }

    free(tc);
    free(rp);
}

/* Scatter/gather read or write across lcns[0..lcn_count-1] starting at clus_blk_off*512 */
static ntfs_err_t rw_lcns_block(ntfs_volume_t *vol, const ntfs_lcn_t *lcns,
                                uint16_t lcn_count, uint16_t clus_blk_off,
                                uint8_t *buf, uint32_t blk_bytes, bool is_write) {
    uint32_t clus_size = vol->boot.bytes_per_cluster;
    uint32_t off_in_clus = (uint32_t)clus_blk_off * 512u;
    if (off_in_clus >= clus_size) {
        return NTFS_ERR_JOURNAL;
    }
    for (uint16_t k = 0; k < lcn_count; ++k) {
        if (lcns[k] < 0 || (uint64_t)lcns[k] >= vol->boot.total_clusters) {
            return NTFS_ERR_JOURNAL;
        }
    }

    uint32_t done = 0;
    uint16_t idx  = 0;
    while (done < blk_bytes) {
        if (idx >= lcn_count) {
            return NTFS_ERR_JOURNAL;
        }
        uint32_t take = clus_size - off_in_clus;
        if (take > blk_bytes - done) {
            take = blk_bytes - done;
        }
        uint64_t base_off = 0, disk_off = 0;
        if (!ntfs_mul_u64((uint64_t)lcns[idx], clus_size, &base_off) ||
            !ntfs_add_u64(base_off, off_in_clus, &disk_off)) {
            return NTFS_ERR_OVERFLOW;
        }
        ntfs_err_t err = is_write
            ? ntfs_io_pwrite(vol->io, buf + done, take, disk_off)
            : ntfs_io_pread(vol->io, buf + done, take, disk_off);
        if (err != NTFS_OK) {
            return err;
        }
        done        += take;
        off_in_clus  = 0;
        idx++;
    }
    return NTFS_OK;
}

static bool is_skip_op(uint16_t op) {
    return op == NTFS_LOG_NOOP ||
           op == NTFS_LOG_COMPENSATION_RECORD ||
           op == NTFS_LOG_DELETE_DIRTY_CLUSTERS ||
           (op >= NTFS_LOG_HOTFIX && op <= NTFS_LOG_TXN_TABLE_DUMP);
}

static bool is_mft_op(uint16_t op) {
    switch ((ntfs_log_op_t)op) {
    case NTFS_LOG_INIT_FRS:
    case NTFS_LOG_DEALLOC_FRS:
    case NTFS_LOG_WRITE_END_OF_FRS:
    case NTFS_LOG_CREATE_ATTR:
    case NTFS_LOG_DELETE_ATTR:
    case NTFS_LOG_UPDATE_RESIDENT_VALUE:
    case NTFS_LOG_UPDATE_MAPPING_PAIRS:
    case NTFS_LOG_SET_NEW_ATTR_SIZES:
    case NTFS_LOG_ADD_INDEX_ENTRY_ROOT:
    case NTFS_LOG_DELETE_INDEX_ENTRY_ROOT:
    case NTFS_LOG_SET_INDEX_ENTRY_VCN_ROOT:
    case NTFS_LOG_UPDATE_FILENAME_ROOT:
    case NTFS_LOG_UPDATE_RECORD_DATA_ROOT:
    case NTFS_LOG_UPDATE_REL_DATA_INDEX:
    case NTFS_LOG_ZERO_END_OF_FRS:
        return true;
    default:
        return false;
    }
}

static bool is_indx_op(uint16_t op) {
    switch ((ntfs_log_op_t)op) {
    case NTFS_LOG_ADD_INDEX_ENTRY_ALLOC:
    case NTFS_LOG_DELETE_INDEX_ENTRY_ALLOC:
    case NTFS_LOG_WRITE_END_OF_INDEX_BUF:
    case NTFS_LOG_SET_INDEX_ENTRY_VCN_ALLOC:
    case NTFS_LOG_UPDATE_FILENAME_ALLOC:
    case NTFS_LOG_UPDATE_RECORD_DATA_ALLOC:
    case NTFS_LOG_UPDATE_REL_DATA_INDEX2:
        return true;
    default:
        return false;
    }
}

/* Resize an attribute at attr_pos inside an FRS buffer by signed delta (8-byte aligned). */
static bool frs_resize_attr_inplace(uint8_t *buf, uint32_t blk_bytes,
                                    size_t attr_pos, int64_t delta) {
    if (blk_bytes < 0x20u || attr_pos + 16u > blk_bytes) {
        return false;
    }
    uint32_t used = ntfs_le32(buf + 0x18);
    uint32_t alen = ntfs_le32(buf + attr_pos + 4u);
    if (used > blk_bytes || alen < 16u || attr_pos + alen > used) {
        return false;
    }
    int64_t new_alen_s = (int64_t)alen + delta;
    int64_t new_used_s = (int64_t)used + delta;
    if (new_alen_s < 16 || new_used_s < (int64_t)(attr_pos + 16u) ||
        new_used_s > (int64_t)blk_bytes) {
        return false;
    }
    size_t tail_src = attr_pos + alen;
    size_t tail_dst = attr_pos + (size_t)new_alen_s;
    size_t tail_len = (size_t)used - tail_src;
    if (tail_len > 0) {
        memmove(buf + tail_dst, buf + tail_src, tail_len);
    }
    if (delta < 0) {
        memset(buf + (size_t)new_used_s, 0, (size_t)(-delta));
    }
    ntfs_put_le32(buf + attr_pos + 4u, (uint32_t)new_alen_s);
    ntfs_put_le32(buf + 0x18, (uint32_t)new_used_s);
    return true;
}

/* Apply a single NTFS redo or undo operation to its target on-disk block. */
static ntfs_err_t apply_ntfs_log_op(ntfs_volume_t *vol,
                                    uint16_t op,
                                    const ntfs_lcn_t *lcns, uint16_t lcn_count,
                                    uint16_t record_off, uint16_t attr_off,
                                    uint16_t clus_blk_off, uint16_t target_blk_size,
                                    const uint8_t *data, uint16_t data_len,
                                    ntfs_lsn_t record_lsn, bool check_idempotency,
                                    bool *out_applied) {
    *out_applied = false;
    if (is_skip_op(op) || lcn_count == 0) {
        return NTFS_OK;
    }

    uint32_t clus_size   = vol->boot.bytes_per_cluster;
    uint32_t off_in_clus = (uint32_t)clus_blk_off * 512u;
    uint64_t total_span  = (uint64_t)clus_size * (uint64_t)lcn_count;
    if (off_in_clus >= total_span) {
        return NTFS_ERR_JOURNAL;
    }
    uint64_t max_avail = total_span - off_in_clus;

    bool mft_op  = is_mft_op(op);
    bool indx_op = is_indx_op(op);
    uint32_t blk_bytes = 0;
    if (target_blk_size > 0) {
        blk_bytes = (uint32_t)target_blk_size * 512u;
    } else if (mft_op) {
        blk_bytes = vol->boot.mft_record_size;
    } else if (indx_op) {
        blk_bytes = vol->boot.index_block_size;
    } else {
        blk_bytes = (max_avail > 65536u) ? 65536u : (uint32_t)max_avail;
    }
    if ((uint64_t)blk_bytes > max_avail) {
        blk_bytes = (uint32_t)max_avail;
    }
    if (blk_bytes == 0 || blk_bytes > 65536u) {
        return NTFS_ERR_JOURNAL;
    }

    uint8_t *buf = (uint8_t *)malloc(blk_bytes);
    if (buf == NULL) {
        return NTFS_ERR_NOMEM;
    }

    ntfs_err_t err = rw_lcns_block(vol, lcns, lcn_count, clus_blk_off, buf, blk_bytes, false);
    if (err != NTFS_OK) {
        free(buf);
        return err;
    }

    uint32_t magic = (blk_bytes >= 4u) ? ntfs_le32(buf) : 0u;
    bool op_allows_usa = mft_op || indx_op;
    bool is_usa_page = op_allows_usa &&
                       (magic == NTFS_MFT_MAGIC_FILE || magic == NTFS_INDX_MAGIC);
    if (is_usa_page) {
        size_t min_hdr = (magic == NTFS_MFT_MAGIC_FILE) ? NTFS_MFT_HDR_MIN_SIZE : 0x28u;
        ntfs_err_t uerr = ntfs_usa_unfixup(buf, blk_bytes, min_hdr, NULL);
        if (uerr != NTFS_OK) {
            if (op != NTFS_LOG_INIT_FRS &&
                !(op == NTFS_LOG_WRITE_END_OF_INDEX_BUF && record_off == 0u && attr_off == 0u)) {
                free(buf);
                return uerr;
            }
        } else if (check_idempotency && blk_bytes >= 16u) {
            ntfs_lsn_t page_lsn = ntfs_sle64(buf + 0x08);
            if (page_lsn >= record_lsn) {
                free(buf);
                return NTFS_OK;
            }
        }
    }

    bool modified = false;
    switch ((ntfs_log_op_t)op) {
    case NTFS_LOG_INIT_FRS:
        if (data_len > 0 && (size_t)record_off + data_len <= blk_bytes) {
            if (record_off == 0) {
                memset(buf, 0, blk_bytes);
            }
            memcpy(buf + record_off, data, data_len);
            is_usa_page = (blk_bytes >= 4u && ntfs_le32(buf) == NTFS_MFT_MAGIC_FILE);
            modified = true;
        }
        break;

    case NTFS_LOG_DEALLOC_FRS:
        if (blk_bytes >= 0x18u) {
            uint16_t seq = ntfs_le16(buf + 0x10);
            seq = (seq == 0xFFFFu) ? 1u : (uint16_t)(seq + 1u);
            ntfs_put_le16(buf + 0x10, seq);
            uint16_t fl = ntfs_le16(buf + 0x16);
            fl &= (uint16_t)~NTFS_MFT_REC_IN_USE;
            ntfs_put_le16(buf + 0x16, fl);
            modified = true;
        }
        break;

    case NTFS_LOG_WRITE_END_OF_FRS:
        if (data_len > 0 && (size_t)record_off + data_len <= blk_bytes) {
            memcpy(buf + record_off, data, data_len);
            if (blk_bytes >= 0x20u) {
                ntfs_put_le32(buf + 0x18, (uint32_t)record_off + (uint32_t)data_len);
            }
            modified = true;
        }
        break;

    case NTFS_LOG_ZERO_END_OF_FRS:
        if (record_off < blk_bytes) {
            size_t zlen = (data_len > 0 && (size_t)record_off + data_len <= blk_bytes)
                ? (size_t)data_len
                : (size_t)(blk_bytes - record_off);
            memset(buf + record_off, 0, zlen);
            modified = true;
        }
        break;

    case NTFS_LOG_CREATE_ATTR:
        if (data_len >= 16u && blk_bytes >= 0x20u) {
            uint32_t used = ntfs_le32(buf + 0x18);
            size_t ins_len = NTFS_ALIGN8((size_t)data_len);
            if (used <= blk_bytes && record_off <= used && used + ins_len <= blk_bytes) {
                size_t tail = (size_t)used - (size_t)record_off;
                if (tail > 0) {
                    memmove(buf + record_off + ins_len, buf + record_off, tail);
                }
                memset(buf + record_off, 0, ins_len);
                memcpy(buf + record_off, data, data_len);
                ntfs_put_le32(buf + 0x18, (uint32_t)(used + ins_len));
                modified = true;
            }
        }
        break;

    case NTFS_LOG_DELETE_ATTR:
        if (blk_bytes >= 0x20u && (size_t)record_off + 16u <= blk_bytes) {
            uint32_t used = ntfs_le32(buf + 0x18);
            uint32_t alen = ntfs_le32(buf + record_off + 4u);
            if (used <= blk_bytes && alen >= 16u && (size_t)record_off + alen <= used) {
                size_t tail = (size_t)used - ((size_t)record_off + alen);
                if (tail > 0) {
                    memmove(buf + record_off, buf + record_off + alen, tail);
                }
                memset(buf + used - alen, 0, alen);
                ntfs_put_le32(buf + 0x18, used - alen);
                modified = true;
            }
        }
        break;

    case NTFS_LOG_UPDATE_RESIDENT_VALUE: {
        if (blk_bytes >= 0x20u && (size_t)record_off + 0x18u <= blk_bytes &&
            buf[record_off + 8u] == 0u) {
            uint32_t alen = ntfs_le32(buf + record_off + 4u);
            uint32_t vlen = ntfs_le32(buf + record_off + 0x10);
            uint16_t voff = ntfs_le16(buf + record_off + 0x14);
            size_t new_end = (size_t)attr_off + (size_t)data_len;
            if (alen >= 0x18u && (size_t)record_off + alen <= blk_bytes &&
                voff >= 0x18u && (size_t)voff + (size_t)vlen <= alen) {
                if (new_end > alen) {
                    size_t new_alen = NTFS_ALIGN8(new_end);
                    if (!frs_resize_attr_inplace(buf, blk_bytes, record_off,
                                                 (int64_t)new_alen - (int64_t)alen)) {
                        break;
                    }
                    alen = (uint32_t)new_alen;
                }
                if (data_len > 0 && (size_t)record_off + new_end <= blk_bytes) {
                    memcpy(buf + record_off + attr_off, data, data_len);
                }
                if (attr_off >= voff) {
                    uint32_t end_val = (uint32_t)(attr_off - voff) + (uint32_t)data_len;
                    if (end_val > vlen || data_len == 0) {
                        ntfs_put_le32(buf + record_off + 0x10, end_val);
                    }
                }
                modified = true;
            }
        }
        break;
    }

    case NTFS_LOG_UPDATE_MAPPING_PAIRS: {
        if (blk_bytes >= 0x20u && (size_t)record_off + 0x40u <= blk_bytes &&
            buf[record_off + 8u] != 0u) {
            uint32_t alen = ntfs_le32(buf + record_off + 4u);
            size_t new_end = (size_t)attr_off + (size_t)data_len;
            if (alen >= 0x40u && (size_t)record_off + alen <= blk_bytes) {
                if (new_end > alen) {
                    size_t new_alen = NTFS_ALIGN8(new_end);
                    if (!frs_resize_attr_inplace(buf, blk_bytes, record_off,
                                                 (int64_t)new_alen - (int64_t)alen)) {
                        break;
                    }
                    alen = (uint32_t)new_alen;
                }
                if (data_len > 0 && (size_t)record_off + new_end <= blk_bytes) {
                    memcpy(buf + record_off + attr_off, data, data_len);
                }
                /* Recompute highest_vcn (+0x18) from updated mapping pairs */
                uint16_t mp_off = ntfs_le16(buf + record_off + 0x20);
                if (mp_off >= 0x40u && mp_off < alen) {
                    ntfs_vcn_t lvcn = ntfs_sle64(buf + record_off + 0x10);
                    ntfs_runlist_t rl;
                    ntfs_runlist_init(&rl);
                    if (ntfs_runlist_decode(buf + record_off + mp_off, alen - mp_off,
                                            lvcn, vol->boot.total_clusters, &rl) == NTFS_OK) {
                        ntfs_vcn_t hvcn = (rl.count > 0)
                            ? (rl.runs[rl.count - 1u].vcn + (ntfs_vcn_t)rl.runs[rl.count - 1u].len - 1)
                            : (lvcn - 1);
                        ntfs_put_sle64(buf + record_off + 0x18, hvcn);
                    }
                    ntfs_runlist_free(&rl);
                }
                modified = true;
            }
        }
        break;
    }

    case NTFS_LOG_UPDATE_NONRESIDENT_VALUE: {
        size_t off = (size_t)record_off + (size_t)attr_off;
        if (data_len > 0 && off + data_len <= blk_bytes) {
            memcpy(buf + off, data, data_len);
            modified = true;
        }
        break;
    }

    case NTFS_LOG_SET_NEW_ATTR_SIZES:
        /* Windows NEW_ATTRIBUTE_SIZES order: {alloc(+0x00), valid(+0x08), data(+0x10), total(+0x18)}
         * On-disk non-res header order:      {alloc(+0x28), data(+0x30), valid(+0x38), total(+0x40)} */
        if (data_len >= 24u && (size_t)record_off + 0x40u <= blk_bytes) {
            uint64_t alloc_sz = ntfs_le64(data + 0x00);
            uint64_t valid_sz = ntfs_le64(data + 0x08);
            uint64_t data_sz  = ntfs_le64(data + 0x10);
            ntfs_put_le64(buf + record_off + 0x28u, alloc_sz);
            ntfs_put_le64(buf + record_off + 0x30u, data_sz);
            ntfs_put_le64(buf + record_off + 0x38u, valid_sz);
            if (data_len >= 32u && (size_t)record_off + 0x48u <= blk_bytes) {
                uint16_t aflags = ntfs_le16(buf + record_off + 0x0Cu);
                if ((aflags & (NTFS_ATTR_FLAG_COMPRESSED | NTFS_ATTR_FLAG_SPARSE)) != 0) {
                    ntfs_put_le64(buf + record_off + 0x40u, ntfs_le64(data + 0x18));
                }
            }
            modified = true;
        }
        break;

    case NTFS_LOG_ADD_INDEX_ENTRY_ROOT:
        if (data_len >= 16u && blk_bytes >= 0x20u && (size_t)record_off + 0x18u <= blk_bytes &&
            buf[record_off + 8u] == 0u) {
            uint32_t alen = ntfs_le32(buf + record_off + 4u);
            uint32_t vlen = ntfs_le32(buf + record_off + 0x10);
            uint16_t voff = ntfs_le16(buf + record_off + 0x14);
            size_t ins_end = (size_t)voff + (size_t)vlen;
            if (alen >= 0x18u && (size_t)record_off + alen <= blk_bytes &&
                voff >= 0x18u && (size_t)voff + 0x1Cu <= alen && ins_end <= alen &&
                attr_off >= voff + 0x20u && (size_t)attr_off <= ins_end) {
                size_t new_vlen = (size_t)vlen + (size_t)data_len;
                size_t new_alen = NTFS_ALIGN8((size_t)voff + new_vlen);
                if (new_alen != alen) {
                    if (!frs_resize_attr_inplace(buf, blk_bytes, record_off,
                                                 (int64_t)new_alen - (int64_t)alen)) {
                        break;
                    }
                }
                size_t tail = ins_end - (size_t)attr_off;
                if (tail > 0) {
                    memmove(buf + record_off + attr_off + data_len,
                            buf + record_off + attr_off, tail);
                }
                memcpy(buf + record_off + attr_off, data, data_len);
                ntfs_put_le32(buf + record_off + 0x10, (uint32_t)new_vlen);
                /* Update INDEX_HEADER at attr + voff + 0x10 */
                size_t ih = (size_t)record_off + (size_t)voff + 0x10u;
                ntfs_put_le32(buf + ih + 0x04u, ntfs_le32(buf + ih + 0x04u) + data_len);
                ntfs_put_le32(buf + ih + 0x08u, ntfs_le32(buf + ih + 0x08u) + data_len);
                modified = true;
            }
        }
        break;

    case NTFS_LOG_DELETE_INDEX_ENTRY_ROOT:
        if (blk_bytes >= 0x20u && (size_t)record_off + 0x18u <= blk_bytes &&
            buf[record_off + 8u] == 0u) {
            uint32_t alen = ntfs_le32(buf + record_off + 4u);
            uint32_t vlen = ntfs_le32(buf + record_off + 0x10);
            uint16_t voff = ntfs_le16(buf + record_off + 0x14);
            size_t cur_end = (size_t)voff + (size_t)vlen;
            if (alen >= 0x18u && (size_t)record_off + alen <= blk_bytes &&
                voff >= 0x18u && (size_t)voff + 0x1Cu <= alen && cur_end <= alen &&
                attr_off >= voff + 0x20u && (size_t)attr_off + 16u <= cur_end) {
                uint16_t elen = ntfs_le16(buf + record_off + attr_off + 8u);
                if (elen >= 16u && (size_t)attr_off + elen <= cur_end) {
                    size_t tail = cur_end - ((size_t)attr_off + elen);
                    if (tail > 0) {
                        memmove(buf + record_off + attr_off,
                                buf + record_off + attr_off + elen, tail);
                    }
                    size_t new_vlen = (size_t)vlen - elen;
                    ntfs_put_le32(buf + record_off + 0x10, (uint32_t)new_vlen);
                    size_t ih = (size_t)record_off + (size_t)voff + 0x10u;
                    uint32_t ih_used  = ntfs_le32(buf + ih + 0x04u);
                    uint32_t ih_alloc = ntfs_le32(buf + ih + 0x08u);
                    ntfs_put_le32(buf + ih + 0x04u, (ih_used >= elen) ? (ih_used - elen) : 0u);
                    ntfs_put_le32(buf + ih + 0x08u, (ih_alloc >= elen) ? (ih_alloc - elen) : 0u);
                    size_t new_alen = NTFS_ALIGN8((size_t)voff + new_vlen);
                    if (new_alen < alen) {
                        (void)frs_resize_attr_inplace(buf, blk_bytes, record_off,
                                                      (int64_t)new_alen - (int64_t)alen);
                    }
                    modified = true;
                }
            }
        }
        break;

    case NTFS_LOG_ADD_INDEX_ENTRY_ALLOC:
        if (data_len >= 16u && (size_t)record_off + 0x28u <= blk_bytes) {
            uint8_t *ib = buf + record_off;
            size_t ib_max = blk_bytes - record_off;
            uint32_t used = ntfs_le32(ib + 0x18u + 0x04u);
            size_t end_off = 0x18u + (size_t)used;
            if (attr_off >= 0x28u && (size_t)attr_off <= end_off && end_off + data_len <= ib_max) {
                size_t tail = end_off - (size_t)attr_off;
                if (tail > 0) {
                    memmove(ib + attr_off + data_len, ib + attr_off, tail);
                }
                memcpy(ib + attr_off, data, data_len);
                ntfs_put_le32(ib + 0x18u + 0x04u, used + data_len);
                modified = true;
            }
        }
        break;

    case NTFS_LOG_DELETE_INDEX_ENTRY_ALLOC:
        if ((size_t)record_off + 0x28u <= blk_bytes) {
            uint8_t *ib = buf + record_off;
            size_t ib_max = blk_bytes - record_off;
            uint32_t used = ntfs_le32(ib + 0x18u + 0x04u);
            size_t end_off = 0x18u + (size_t)used;
            if (end_off <= ib_max && attr_off >= 0x28u && (size_t)attr_off + 16u <= end_off) {
                uint16_t elen = ntfs_le16(ib + attr_off + 8u);
                if (elen >= 16u && (size_t)attr_off + elen <= end_off) {
                    size_t tail = end_off - ((size_t)attr_off + elen);
                    if (tail > 0) {
                        memmove(ib + attr_off, ib + attr_off + elen, tail);
                    }
                    ntfs_put_le32(ib + 0x18u + 0x04u, (used >= elen) ? (used - elen) : 0u);
                    modified = true;
                }
            }
        }
        break;

    case NTFS_LOG_WRITE_END_OF_INDEX_BUF:
        if (data_len > 0 && (size_t)record_off + (size_t)attr_off + data_len <= blk_bytes) {
            uint8_t *ib = buf + record_off;
            memcpy(ib + attr_off, data, data_len);
            if (record_off == 0u && attr_off == 0u) {
                is_usa_page = (blk_bytes >= 4u && ntfs_le32(buf) == NTFS_INDX_MAGIC);
            }
            if (attr_off >= 0x18u && (size_t)record_off + 0x28u <= blk_bytes) {
                ntfs_put_le32(ib + 0x18u + 0x04u,
                              (uint32_t)(attr_off - 0x18u) + (uint32_t)data_len);
            }
            modified = true;
        }
        break;

    case NTFS_LOG_SET_INDEX_ENTRY_VCN_ROOT:
    case NTFS_LOG_SET_INDEX_ENTRY_VCN_ALLOC: {
        size_t eoff = (size_t)record_off + (size_t)attr_off;
        if (data_len >= 8u && eoff + 16u <= blk_bytes) {
            uint16_t elen = ntfs_le16(buf + eoff + 8u);
            if (elen >= 24u && eoff + elen <= blk_bytes) {
                memcpy(buf + eoff + elen - 8u, data, 8u);
                modified = true;
            }
        }
        break;
    }

    case NTFS_LOG_UPDATE_FILENAME_ROOT:
    case NTFS_LOG_UPDATE_FILENAME_ALLOC: {
        size_t eoff = (size_t)record_off + (size_t)attr_off;
        if (data_len > 0 && eoff + 0x18u + data_len <= blk_bytes) {
            memcpy(buf + eoff + 0x18u, data, data_len);
            modified = true;
        }
        break;
    }

    case NTFS_LOG_UPDATE_RECORD_DATA_ROOT:
    case NTFS_LOG_UPDATE_RECORD_DATA_ALLOC: {
        size_t eoff = (size_t)record_off + (size_t)attr_off;
        if (data_len > 0 && eoff + 16u <= blk_bytes) {
            uint16_t doff = ntfs_le16(buf + eoff + 0x00u);
            if (doff >= 16u && eoff + doff + data_len <= blk_bytes) {
                memcpy(buf + eoff + doff, data, data_len);
                modified = true;
            }
        }
        break;
    }

    case NTFS_LOG_UPDATE_REL_DATA_INDEX:
    case NTFS_LOG_UPDATE_REL_DATA_INDEX2: {
        size_t off = (size_t)record_off + (size_t)attr_off;
        if (data_len > 0 && off + data_len <= blk_bytes) {
            memcpy(buf + off, data, data_len);
            modified = true;
        }
        break;
    }

    case NTFS_LOG_SET_BITS_BITMAP:
    case NTFS_LOG_CLEAR_BITS_BITMAP:
        if (data_len >= 8u) {
            size_t bm_off = (size_t)record_off;
            if (bm_off < blk_bytes) {
                uint32_t start_bit = ntfs_le32(data + 0);
                uint32_t bit_count = ntfs_le32(data + 4);
                uint32_t max_bits  = (uint32_t)((blk_bytes - bm_off) * 8u);
                if (start_bit < max_bits) {
                    if (bit_count > max_bits - start_bit) {
                        bit_count = max_bits - start_bit;
                    }
                    bool set_val = (op == NTFS_LOG_SET_BITS_BITMAP);
                    for (uint32_t b = 0; b < bit_count; ++b) {
                        uint32_t idx = start_bit + b;
                        if (set_val) {
                            buf[bm_off + (idx >> 3)] |= (uint8_t)(1u << (idx & 7u));
                        } else {
                            buf[bm_off + (idx >> 3)] &= (uint8_t)~(1u << (idx & 7u));
                        }
                        modified = true;
                    }
                }
            }
        }
        break;

    default:
        /* Refuse to silently skip unimplemented mutating opcodes */
        free(buf);
        return NTFS_ERR_NOTSUP;
    }

    if (modified) {
        if (is_usa_page && blk_bytes >= 16u) {
            ntfs_put_sle64(buf + 0x08, record_lsn);
            size_t min_hdr = (ntfs_le32(buf) == NTFS_MFT_MAGIC_FILE)
                ? NTFS_MFT_HDR_MIN_SIZE
                : 0x28u;
            err = ntfs_usa_fixup(buf, blk_bytes, min_hdr);
            if (err != NTFS_OK) {
                free(buf);
                return err;
            }
        }
        err = rw_lcns_block(vol, lcns, lcn_count, clus_blk_off, buf, blk_bytes, true);
        if (err != NTFS_OK) {
            free(buf);
            return err;
        }
        *out_applied = true;
    }

    free(buf);
    return NTFS_OK;
}

static void parse_oat_dump(aries_ctx_t *ctx, const uint8_t *buf, size_t len,
                           uint16_t ntfs_restart_major_ver) {
    if (len < 0x18u) {
        return;
    }
    uint16_t entry_size  = ntfs_le16(buf + 0x00);
    uint16_t num_entries = ntfs_le16(buf + 0x02);
    if (entry_size < 0x24u) {
        return;
    }
    /* major_ver >= 1 (Vista/7/8/10/11, 0x28B): attr_type@0x08, is_attr_name@0x0D, mft_ref@0x10
     * major_ver == 0 (XP/2K, 0x2CB):           mft_ref@0x08, is_attr_name@0x19, attr_type@0x1C */
    for (uint16_t i = 0; i < num_entries; ++i) {
        size_t off = 0x18u + (size_t)i * entry_size;
        if (off + entry_size > len) {
            break;
        }
        const uint8_t *e = buf + off;
        if (ntfs_le32(e + 0x00) != NTFS_RESTART_ENTRY_ALLOC) {
            continue;
        }
        uint32_t atype = (ntfs_restart_major_ver >= 1u)
            ? ntfs_le32(e + 0x08u)
            : ntfs_le32(e + 0x1Cu);
        ntfs_mft_ref_t mref = (ntfs_restart_major_ver >= 1u)
            ? ntfs_le64(e + 0x10u)
            : ntfs_le64(e + 0x08u);
        bool is_named = (ntfs_restart_major_ver >= 1u)
            ? (e[0x0Du] != 0u)
            : (e[0x19u] != 0u);
        oat_add(ctx, (uint16_t)off, NTFS_MFT_NO(mref), atype, is_named, NULL, 0u);
    }
}

static void parse_dpt_dump(aries_ctx_t *ctx, const uint8_t *buf, size_t len,
                           uint16_t ntfs_restart_major_ver) {
    if (len < 0x18u) {
        return;
    }
    uint16_t entry_size = ntfs_le16(buf + 0x00);
    uint16_t num_entries = ntfs_le16(buf + 0x02);
    if (entry_size < 0x28u) {
        return;
    }
    /* major_ver >= 1 (Vista/7/8/10/11): vcn@0x10, oldest_lsn@0x18, lcns@0x20 regardless of entry_size.
     * major_ver == 0 (XP/2K):           vcn@0x14, oldest_lsn@0x1C, lcns@0x24. */
    size_t vcn_off  = (ntfs_restart_major_ver == 0u) ? 0x14u : 0x10u;
    size_t lsn_off  = vcn_off + 8u;
    size_t lcns_off = lsn_off + 8u;

    for (uint16_t i = 0; i < num_entries; ++i) {
        size_t off = 0x18u + (size_t)i * entry_size;
        if (off + entry_size > len) {
            break;
        }
        const uint8_t *e = buf + off;
        if (ntfs_le32(e + 0x00) != NTFS_RESTART_ENTRY_ALLOC) {
            continue;
        }
        uint16_t target_attr = (uint16_t)ntfs_le32(e + 0x04);
        uint32_t lcn_cnt     = ntfs_le32(e + 0x0C);
        ntfs_vcn_t vcn       = ntfs_sle64(e + vcn_off);
        ntfs_lsn_t old_lsn   = ntfs_sle64(e + lsn_off);
        ntfs_lcn_t lcns[8]   = {0};
        uint16_t n = (lcn_cnt > 8u) ? 8u : (uint16_t)lcn_cnt;
        uint16_t valid_n = 0;
        for (uint16_t k = 0; k < n; ++k) {
            if (lcns_off + (size_t)(k + 1u) * 8u <= entry_size) {
                lcns[valid_n++] = ntfs_sle64(e + lcns_off + (size_t)k * 8u);
            }
        }
        (void)dpt_add(ctx, target_attr, vcn, old_lsn, lcns, valid_n);
    }
}

static void parse_tt_dump(aries_ctx_t *ctx, const uint8_t *buf, size_t len) {
    if (len < 0x18u) {
        return;
    }
    uint16_t entry_size  = ntfs_le16(buf + 0x00);
    uint16_t num_entries = ntfs_le16(buf + 0x02);
    if (entry_size < 0x28u) {
        return;
    }
    for (uint16_t i = 0; i < num_entries; ++i) {
        size_t off = 0x18u + (size_t)i * entry_size;
        if (off + entry_size > len) {
            break;
        }
        const uint8_t *e = buf + off;
        if (ntfs_le32(e + 0x00) != NTFS_RESTART_ENTRY_ALLOC) {
            continue;
        }
        uint32_t tid = (uint32_t)off;
        tt_entry_t *t = tt_get_or_add(ctx, tid, ntfs_sle64(e + 0x08));
        if (t != NULL) {
            t->state         = e[0x04];
            t->prev_lsn      = ntfs_sle64(e + 0x10);
            t->undo_next_lsn = ntfs_sle64(e + 0x18);
        }
    }
}

static ntfs_err_t ensure_write_ready_locked(ntfs_journal_t *j);
static ntfs_err_t flush_tail_page_locked(ntfs_journal_t *j, bool advance_page);
static ntfs_err_t write_rstr_page_locked(ntfs_journal_t *j, uint32_t page_idx,
                                         bool mark_clean);
static ntfs_err_t append_record_locked(ntfs_journal_t *j, uint32_t record_type,
                                       uint32_t txn_id, ntfs_lsn_t prev_lsn,
                                       ntfs_lsn_t undo_next_lsn,
                                       const uint8_t *payload, uint32_t payload_len,
                                       ntfs_lsn_t *out_lsn);

ntfs_err_t ntfs_journal_recover(ntfs_journal_t *j, uint64_t *out_redone,
                                uint64_t *out_undone) {
    if (j == NULL) {
        return NTFS_ERR_INVAL;
    }
    if (out_redone != NULL) {
        *out_redone = 0;
    }
    if (out_undone != NULL) {
        *out_undone = 0;
    }
    if (j->is_clean || j->is_virgin_ff || j->is_chkdsk_marked || j->client_restart_lsn <= 0) {
        return NTFS_OK;
    }

    pthread_mutex_lock(&j->lock);

    /* Cache $LogFile attribute handle for fast reads during recovery */
    if (!j->lf_cached &&
        ntfs_attr_open(j->vol, NTFS_MFT_LOGFILE, NTFS_AT_DATA, NULL, 0, &j->lf_attr) == NTFS_OK) {
        j->lf_cached = true;
    }

    /* Step 0: Reconcile Tail Copy / Fast Copy Pages */
    reconcile_tail_copy_pages(j);

    /* Read NTFS_RESTART_AREA at client_restart_lsn */
    read_log_rec_t restart_rec;
    ntfs_err_t err = read_log_record_at(j, j->client_restart_lsn, &restart_rec);
    if (err != NTFS_OK) {
        if (j->lf_cached) {
            ntfs_attr_close(&j->lf_attr);
            j->lf_cached = false;
        }
        ro_tc_clear(j);
        pthread_mutex_unlock(&j->lock);
        return err;
    }
    if (restart_rec.record_type != NTFS_LFS_CLIENT_RESTART) {
        read_log_rec_free(&restart_rec);
        if (j->lf_cached) {
            ntfs_attr_close(&j->lf_attr);
            j->lf_cached = false;
        }
        ro_tc_clear(j);
        pthread_mutex_unlock(&j->lock);
        return NTFS_ERR_JOURNAL;
    }
    uint16_t   ntfs_major_ver = 0;
    ntfs_lsn_t start_of_ckpt  = 0;
    ntfs_lsn_t oat_lsn        = 0;
    ntfs_lsn_t dpt_lsn        = 0;
    ntfs_lsn_t tt_lsn         = 0;
    if (restart_rec.data_len == 0) {
        /* Empty ClientRestart (e.g. post-clean-unmount): fall through to Pass 1
         * so any post-mount pre-checkpoint transactions after client_restart_lsn are replayed */
        read_log_rec_free(&restart_rec);
    } else if (restart_rec.data_len < 0x30u) {
        read_log_rec_free(&restart_rec);
        if (j->lf_cached) {
            ntfs_attr_close(&j->lf_attr);
            j->lf_cached = false;
        }
        ro_tc_clear(j);
        pthread_mutex_unlock(&j->lock);
        return NTFS_ERR_JOURNAL;
    } else {
        ntfs_major_ver = ntfs_le16(restart_rec.payload + 0x00);
        start_of_ckpt  = ntfs_sle64(restart_rec.payload + 0x08);
        oat_lsn        = ntfs_sle64(restart_rec.payload + 0x10);
        dpt_lsn        = ntfs_sle64(restart_rec.payload + 0x20);
        tt_lsn         = ntfs_sle64(restart_rec.payload + 0x28);
        read_log_rec_free(&restart_rec);
    }

    aries_ctx_t ctx;
    memset(&ctx, 0, sizeof(ctx));

    /* Load checkpoint OAT, DPT & TT if present (use r.data_len - roff for >64 KiB dumps) */
    if (oat_lsn > 0) {
        read_log_rec_t r;
        if (read_log_record_at(j, oat_lsn, &r) == NTFS_OK) {
            if (r.data_len > NTFS_LOG_REC_HDR_FIXED_LEN) {
                uint16_t roff = ntfs_le16(r.payload + 0x04);
                if (roff < r.data_len) {
                    parse_oat_dump(&ctx, r.payload + roff, (size_t)r.data_len - roff, ntfs_major_ver);
                }
            }
            read_log_rec_free(&r);
        }
    }
    if (dpt_lsn > 0) {
        read_log_rec_t r;
        if (read_log_record_at(j, dpt_lsn, &r) == NTFS_OK) {
            if (r.data_len > NTFS_LOG_REC_HDR_FIXED_LEN) {
                uint16_t roff = ntfs_le16(r.payload + 0x04);
                if (roff < r.data_len) {
                    parse_dpt_dump(&ctx, r.payload + roff, (size_t)r.data_len - roff, ntfs_major_ver);
                }
            }
            read_log_rec_free(&r);
        }
    }
    if (tt_lsn > 0) {
        read_log_rec_t r;
        if (read_log_record_at(j, tt_lsn, &r) == NTFS_OK) {
            if (r.data_len > NTFS_LOG_REC_HDR_FIXED_LEN) {
                uint16_t roff = ntfs_le16(r.payload + 0x04);
                if (roff < r.data_len) {
                    parse_tt_dump(&ctx, r.payload + roff, (size_t)r.data_len - roff);
                }
            }
            read_log_rec_free(&r);
        }
    }

    /* Pass 1: Analysis Pass */
    ntfs_lsn_t scan_lsn = (start_of_ckpt > 0) ? start_of_ckpt : j->client_restart_lsn;
    ntfs_lsn_t last_valid_lsn = 0;
    ntfs_lsn_t last_next_lsn  = 0;
    size_t max_steps = (size_t)(j->file_size / 48u);

    for (size_t step = 0; step < max_steps && scan_lsn > 0; ++step) {
        read_log_rec_t rec;
        if (read_log_record_at(j, scan_lsn, &rec) != NTFS_OK) {
            break;
        }
        if (last_valid_lsn > 0 && rec.this_lsn <= last_valid_lsn) {
            read_log_rec_free(&rec);
            break;
        }
        last_valid_lsn = rec.this_lsn;
        last_next_lsn  = rec.next_lsn;

        if (rec.record_type == NTFS_LFS_CLIENT_RECORD && rec.data_len >= NTFS_LOG_REC_HDR_FIXED_LEN) {
            uint16_t redo_op   = ntfs_le16(rec.payload + 0x00);
            uint16_t undo_op   = ntfs_le16(rec.payload + 0x02);
            uint16_t redo_off  = ntfs_le16(rec.payload + 0x04);
            uint16_t redo_len  = ntfs_le16(rec.payload + 0x06);
            uint16_t targ_attr = ntfs_le16(rec.payload + 0x0C);
            uint16_t lcn_cnt   = ntfs_le16(rec.payload + 0x0E);
            ntfs_vcn_t vcn     = ntfs_sle64(rec.payload + 0x18);

            if (rec.txn_id != 0) {
                tt_entry_t *t = tt_get_or_add(&ctx, rec.txn_id, rec.this_lsn);
                if (t != NULL) {
                    t->prev_lsn = rec.this_lsn;
                    t->undo_next_lsn = (undo_op == NTFS_LOG_COMPENSATION_RECORD ||
                                        redo_op == NTFS_LOG_END_TOP_LEVEL_ACTION)
                        ? rec.undo_next_lsn
                        : rec.this_lsn;
                    if (redo_op == NTFS_LOG_PREPARE_TXN) {
                        t->state = 2u;
                    } else if (redo_op == NTFS_LOG_COMMIT_TXN) {
                        t->state = 3u;
                    } else if (redo_op == NTFS_LOG_FORGET_TXN) {
                        tt_remove(&ctx, rec.txn_id);
                    }
                }
            }

            if (redo_op == NTFS_LOG_OPEN_NONRESIDENT_ATTR &&
                (size_t)redo_off + 0x20u <= rec.data_len) {
                const uint8_t *oe = rec.payload + redo_off;
                uint32_t atype = (ntfs_major_ver >= 1u)
                    ? ntfs_le32(oe + 0x08u)
                    : ntfs_le32(oe + 0x1Cu);
                ntfs_mft_ref_t mref = (ntfs_major_ver >= 1u)
                    ? ntfs_le64(oe + 0x10u)
                    : ntfs_le64(oe + 0x08u);
                bool is_named = (ntfs_major_ver >= 1u)
                    ? (oe[0x0Du] != 0u)
                    : (oe[0x19u] != 0u);
                uint16_t u_off = ntfs_le16(rec.payload + 0x08);
                uint16_t u_len = ntfs_le16(rec.payload + 0x0A);
                const uint8_t *aname = NULL;
                uint8_t achars = 0;
                if (u_len >= 2u && (u_len & 1u) == 0u && u_len <= 510u &&
                    (size_t)u_off + u_len <= rec.data_len) {
                    aname  = rec.payload + u_off;
                    achars = (uint8_t)(u_len / 2u);
                }
                oat_add(&ctx, targ_attr, NTFS_MFT_NO(mref), atype,
                        is_named, aname, achars);
            } else if (redo_op == NTFS_LOG_DELETE_DIRTY_CLUSTERS &&
                (size_t)redo_off + redo_len <= rec.data_len) {
                for (size_t p = 0; p + 16u <= redo_len; p += 16u) {
                    ntfs_lcn_t dlcn = ntfs_sle64(rec.payload + redo_off + p);
                    int64_t    dcnt = ntfs_sle64(rec.payload + redo_off + p + 8u);
                    dpt_remove_lcn_range(&ctx, dlcn, dcnt);
                }
            } else if (lcn_cnt > 0 && !is_skip_op(redo_op) &&
                       (size_t)NTFS_LOG_REC_HDR_FIXED_LEN + (size_t)lcn_cnt * 8u <= rec.data_len) {
                ntfs_lcn_t lcns[8] = {0};
                uint16_t n = (lcn_cnt > 8u) ? 8u : lcn_cnt;
                for (uint16_t k = 0; k < n; ++k) {
                    lcns[k] = ntfs_sle64(rec.payload + NTFS_LOG_REC_HDR_FIXED_LEN + (size_t)k * 8u);
                }
                (void)dpt_add(&ctx, targ_attr, vcn, rec.this_lsn, lcns, n);
            }
        }

        ntfs_lsn_t next = rec.next_lsn;
        read_log_rec_free(&rec);
        scan_lsn = next;
    }

    /* Pass 2: Redo Pass */
    uint64_t redone = 0;
    ntfs_lsn_t redo_start = 0;
    for (size_t i = 0; i < ctx.dpt_count; ++i) {
        if (ctx.dpt[i].oldest_lsn > 0 &&
            (redo_start == 0 || ctx.dpt[i].oldest_lsn < redo_start)) {
            redo_start = ctx.dpt[i].oldest_lsn;
        }
    }

    if (redo_start > 0 && last_valid_lsn >= redo_start) {
        ntfs_lsn_t cur = redo_start;
        for (size_t step = 0; step < max_steps && cur > 0 && cur <= last_valid_lsn; ++step) {
            read_log_rec_t rec;
            if (read_log_record_at(j, cur, &rec) != NTFS_OK) {
                break;
            }
            if (rec.record_type == NTFS_LFS_CLIENT_RECORD &&
                rec.data_len >= NTFS_LOG_REC_HDR_FIXED_LEN) {
                uint16_t redo_op   = ntfs_le16(rec.payload + 0x00);
                uint16_t redo_off  = ntfs_le16(rec.payload + 0x04);
                uint16_t redo_len  = ntfs_le16(rec.payload + 0x06);
                uint16_t targ_attr = ntfs_le16(rec.payload + 0x0C);
                uint16_t lcn_cnt   = ntfs_le16(rec.payload + 0x0E);
                uint16_t rec_off   = ntfs_le16(rec.payload + 0x10);
                uint16_t attr_off  = ntfs_le16(rec.payload + 0x12);
                uint16_t blk_off   = ntfs_le16(rec.payload + 0x14);
                uint16_t blk_sz    = ntfs_le16(rec.payload + 0x16);
                ntfs_vcn_t vcn     = ntfs_sle64(rec.payload + 0x18);

                if (!is_skip_op(redo_op) &&
                    lcn_cnt > 0 &&
                    (size_t)NTFS_LOG_REC_HDR_FIXED_LEN + (size_t)lcn_cnt * 8u <= rec.data_len &&
                    (size_t)redo_off + redo_len <= rec.data_len) {
                    dpt_entry_t *de = dpt_find(&ctx, targ_attr, vcn);
                    if (de != NULL && rec.this_lsn >= de->oldest_lsn) {
                        ntfs_lcn_t lcns[8] = {0};
                        uint16_t n = (lcn_cnt > 8u) ? 8u : lcn_cnt;
                        for (uint16_t k = 0; k < n; ++k) {
                            lcns[k] = ntfs_sle64(rec.payload + NTFS_LOG_REC_HDR_FIXED_LEN + (size_t)k * 8u);
                        }
                        bool applied = false;
                        err = apply_ntfs_log_op(j->vol, redo_op, lcns, n,
                                                rec_off, attr_off, blk_off, blk_sz,
                                                rec.payload + redo_off, redo_len,
                                                rec.this_lsn, true, &applied);
                        if (err != NTFS_OK) {
                            read_log_rec_free(&rec);
                            free(ctx.dpt);
                            free(ctx.tt);
                            free(ctx.oat);
                            if (j->lf_cached) {
                                ntfs_attr_close(&j->lf_attr);
                                j->lf_cached = false;
                            }
                            ro_tc_clear(j);
                            pthread_mutex_unlock(&j->lock);
                            return err;
                        }
                        if (applied) {
                            redone++;
                        }
                    }
                }
            }
            ntfs_lsn_t next = rec.next_lsn;
            read_log_rec_free(&rec);
            if (next <= cur) {
                break;
            }
            cur = next;
        }
    }

    /* Pass 3: Undo Pass (uncommitted Active / Prepared transactions, largest LSN first) */
    uint64_t undone = 0;
    for (size_t undo_steps = 0; undo_steps < max_steps; ++undo_steps) {
        size_t best_idx = SIZE_MAX;
        ntfs_lsn_t best_lsn = 0;
        for (size_t i = 0; i < ctx.tt_count; ++i) {
            if ((ctx.tt[i].state == 1u || ctx.tt[i].state == 2u) &&
                ctx.tt[i].undo_next_lsn > best_lsn) {
                best_lsn = ctx.tt[i].undo_next_lsn;
                best_idx = i;
            }
        }
        if (best_idx == SIZE_MAX) {
            break;
        }

        read_log_rec_t rec;
        if (read_log_record_at(j, best_lsn, &rec) != NTFS_OK) {
            ctx.tt[best_idx].undo_next_lsn = 0;
            continue;
        }

        ntfs_lsn_t next_undo = rec.undo_next_lsn;
        if (rec.record_type == NTFS_LFS_CLIENT_RECORD &&
            rec.data_len >= NTFS_LOG_REC_HDR_FIXED_LEN) {
            uint16_t undo_op   = ntfs_le16(rec.payload + 0x02);
            uint16_t undo_off  = ntfs_le16(rec.payload + 0x08);
            uint16_t undo_len  = ntfs_le16(rec.payload + 0x0A);
            uint16_t targ_attr = ntfs_le16(rec.payload + 0x0C);
            uint16_t lcn_cnt   = ntfs_le16(rec.payload + 0x0E);
            uint16_t rec_off   = ntfs_le16(rec.payload + 0x10);
            uint16_t attr_off  = ntfs_le16(rec.payload + 0x12);
            uint16_t blk_off   = ntfs_le16(rec.payload + 0x14);
            uint16_t blk_sz    = ntfs_le16(rec.payload + 0x16);
            ntfs_vcn_t vcn     = ntfs_sle64(rec.payload + 0x18);

            if (!is_skip_op(undo_op) &&
                (size_t)undo_off + undo_len <= rec.data_len) {
                ntfs_lcn_t lcns[8] = {0};
                uint16_t n = 0;
                if (lcn_cnt > 0 &&
                    (size_t)NTFS_LOG_REC_HDR_FIXED_LEN + (size_t)lcn_cnt * 8u <= rec.data_len) {
                    n = (lcn_cnt > 8u) ? 8u : lcn_cnt;
                    for (uint16_t k = 0; k < n; ++k) {
                        lcns[k] = ntfs_sle64(rec.payload + NTFS_LOG_REC_HDR_FIXED_LEN + (size_t)k * 8u);
                    }
                } else {
                    /* Resolve LCNs from DPT or OAT when Undo record has lcn_cnt == 0 */
                    dpt_entry_t *de = dpt_find(&ctx, targ_attr, vcn);
                    if (de != NULL && de->lcn_count > 0) {
                        uint16_t start_k = (uint16_t)(vcn - de->vcn);
                        for (uint16_t k = start_k; k < de->lcn_count && n < 8u; ++k) {
                            lcns[n++] = de->lcns[k];
                        }
                    } else {
                        const oat_entry_t *oe = oat_find(&ctx, targ_attr);
                        if (oe != NULL && oe->attr_type != 0 &&
                            (!oe->is_named || oe->name_chars > 0u)) {
                            ntfs_attr_handle_t ah;
                            const uint8_t *aname = (oe->name_chars > 0u) ? oe->name_u16 : NULL;
                            if (ntfs_attr_open(j->vol, oe->mft_no, oe->attr_type,
                                               aname, oe->name_chars, &ah) == NTFS_OK) {
                                if (ah.non_resident) {
                                    ntfs_lcn_t lcn = NTFS_LCN_HOLE;
                                    uint64_t contig = 0;
                                    if (ntfs_runlist_vcn_to_lcn(&ah.runlist, vcn,
                                                                &lcn, &contig) == NTFS_OK &&
                                        lcn >= 0) {
                                        lcns[n++] = lcn;
                                    }
                                }
                                ntfs_attr_close(&ah);
                            }
                        }
                    }
                }

                if (n > 0) {
                    bool applied = false;
                    err = apply_ntfs_log_op(j->vol, undo_op, lcns, n,
                                            rec_off, attr_off, blk_off, blk_sz,
                                            rec.payload + undo_off, undo_len,
                                            rec.this_lsn, false, &applied);
                    if (err != NTFS_OK) {
                        read_log_rec_free(&rec);
                        free(ctx.dpt);
                        free(ctx.tt);
                        free(ctx.oat);
                        if (j->lf_cached) {
                            ntfs_attr_close(&j->lf_attr);
                            j->lf_cached = false;
                        }
                        ro_tc_clear(j);
                        pthread_mutex_unlock(&j->lock);
                        return err;
                    }
                    if (applied) {
                        undone++;
                    }
                }
            }
        }
        /* Strictly monotonic decrease guard against cyclic log pointers */
        ctx.tt[best_idx].undo_next_lsn = (next_undo > 0 && next_undo < best_lsn) ? next_undo : 0;
        read_log_rec_free(&rec);
    }

    free(ctx.dpt);
    free(ctx.tt);
    free(ctx.oat);
    if (j->lf_cached) {
        ntfs_attr_close(&j->lf_attr);
        j->lf_cached = false;
    }
    ro_tc_clear(j);

    if (j->vol->mft_cache != NULL) {
        ntfs_mft_cache_invalidate_all(j->vol->mft_cache);
    }
    if (j->vol->indx_cache != NULL) {
        ntfs_indx_cache_invalidate_all(j->vol->indx_cache);
    }
    (void)ntfs_io_sync(j->vol->io);

    j->is_clean = true;
    if (last_valid_lsn > j->current_lsn) {
        j->current_lsn = last_valid_lsn;
    }
    ntfs_lsn_t pos_lsn = (last_next_lsn > j->current_lsn) ? last_next_lsn : j->current_lsn;
    if (pos_lsn > 0) {
        j->cur_seq       = lsn_to_seq(j, pos_lsn);
        uint64_t off     = lsn_to_off(j, pos_lsn);
        uint64_t pgoff   = off & ~((uint64_t)j->log_page_size - 1u);
        j->tail_page_off = next_ring_page_off(j, pgoff, &j->cur_seq);
        j->next_rec_off  = j->log_page_data_offset;
    }

    /* Commit a fresh post-recovery restart checkpoint on RW volumes so pre-recovery
     * transactions can NEVER be replayed/undone over post-recovery writes on a 2nd crash! */
    if (!j->vol->opts.read_only) {
        ntfs_err_t cerr = ensure_write_ready_locked(j);
        if (cerr == NTFS_OK) {
            if (j->next_rec_off + NTFS_LFS_REC_HDR_LEN > j->log_page_size) {
                cerr = flush_tail_page_locked(j, true);
            }
        }
        if (cerr == NTFS_OK) {
            ntfs_lsn_t new_rlsn = make_lsn(j, j->cur_seq, j->tail_page_off + j->next_rec_off);
            uint8_t nra[0x40];
            memset(nra, 0, sizeof(nra));
            ntfs_put_sle64(nra + 0x08, new_rlsn);
            ntfs_lsn_t written_lsn = 0;
            cerr = append_record_locked(j, NTFS_LFS_CLIENT_RESTART, 0, 0, 0,
                                        nra, (uint32_t)sizeof(nra), &written_lsn);
            if (cerr == NTFS_OK) {
                cerr = flush_tail_page_locked(j, true);
            }
            if (cerr == NTFS_OK) {
                cerr = ntfs_io_sync(j->vol->io);
            }
            if (cerr == NTFS_OK) {
                j->client_restart_lsn = written_lsn;
                j->oldest_lsn         = written_lsn;
                j->current_lsn        = written_lsn;
                cerr = write_rstr_page_locked(j, j->rstr_ping_pong, true);
                j->rstr_ping_pong ^= 1u;
            }
            if (cerr == NTFS_OK) {
                cerr = ntfs_io_sync(j->vol->io);
            }
        }
        if (cerr != NTFS_OK) {
            pthread_mutex_unlock(&j->lock);
            return cerr;
        }
    }

    if (out_redone != NULL) {
        *out_redone = redone;
    }
    if (out_undone != NULL) {
        *out_undone = undone;
    }
    pthread_mutex_unlock(&j->lock);
    return NTFS_OK;
}

/* ==========================================================================
 * Runtime WAL Writer, Checkpointing & Clean Unmount
 * ========================================================================== */

static void init_tail_page_locked(ntfs_journal_t *j) {
    memset(j->tail_page, 0, j->log_page_size);
    ntfs_put_le32(j->tail_page + 0x00, NTFS_LFS_MAGIC_RCRD);
    ntfs_put_le16(j->tail_page + 0x04, 0x28u);
    ntfs_put_le16(j->tail_page + 0x06, (uint16_t)(1u + j->log_page_size / NTFS_USA_STRIDE));
    ntfs_put_le16(j->tail_page + 0x14, 1u);
    ntfs_put_le16(j->tail_page + 0x16, 1u);
    ntfs_put_le16(j->tail_page + 0x18, j->log_page_data_offset);
    j->next_rec_off = j->log_page_data_offset;
    j->tail_dirty   = false;
}

static ntfs_err_t flush_tail_page_locked(ntfs_journal_t *j, bool advance_page) {
    if (j->tail_page == NULL || !j->tail_dirty) {
        return NTFS_OK;
    }
    uint8_t *wbuf = (uint8_t *)malloc(j->log_page_size);
    if (wbuf == NULL) {
        return NTFS_ERR_NOMEM;
    }

    ntfs_put_le16(j->tail_page + 0x18,
                  (uint16_t)((j->next_rec_off <= UINT16_MAX) ? j->next_rec_off : UINT16_MAX));

    /* Write Tail Copy / Fast Copy page first if not SINGLE_PAGE_IO */
    if ((j->restart_flags & NTFS_LFS_RESTART_SINGLE_PAGE_IO) == 0) {
        memcpy(wbuf, j->tail_page, j->log_page_size);
        if (j->major_version >= 2u) {
            ntfs_put_sle64(wbuf + 0x08u, j->current_lsn);
            ntfs_put_le32(wbuf + 0x3Cu, (uint32_t)j->tail_page_off);
        } else {
            ntfs_put_le64(wbuf + 0x08u, j->tail_page_off);
        }
        ntfs_err_t err = ntfs_usa_fixup(wbuf, j->log_page_size, 0x28u);
        if (err == NTFS_OK) {
            err = logfile_pwrite(j->vol, wbuf, j->log_page_size,
                                 (uint64_t)j->tail_copy_slot * j->log_page_size);
        }
        if (err == NTFS_OK) {
            err = ntfs_io_sync(j->vol->io);
        }
        if (err != NTFS_OK) {
            free(wbuf);
            return err;
        }
        if (j->major_version >= 2u) {
            j->tail_copy_slot = (j->tail_copy_slot >= 33u)
                ? 2u
                : (uint8_t)(j->tail_copy_slot + 1u);
        } else {
            j->tail_copy_slot = (j->tail_copy_slot == 2u) ? 3u : 2u;
        }
    }

    /* Write authoritative ring page */
    memcpy(wbuf, j->tail_page, j->log_page_size);
    ntfs_put_sle64(wbuf + 0x08u, j->current_lsn);
    if (j->major_version >= 2u) {
        ntfs_put_le32(wbuf + 0x3Cu, 0u);
    }
    ntfs_err_t err = ntfs_usa_fixup(wbuf, j->log_page_size, 0x28u);
    if (err == NTFS_OK) {
        err = logfile_pwrite(j->vol, wbuf, j->log_page_size, j->tail_page_off);
    }
    free(wbuf);
    if (err != NTFS_OK) {
        return err;
    }

    j->flushed_lsn = j->current_lsn;
    j->tail_dirty  = false;
    if (advance_page) {
        j->tail_page_off = next_ring_page_off(j, j->tail_page_off, &j->cur_seq);
        init_tail_page_locked(j);
    }
    return NTFS_OK;
}

static ntfs_err_t write_rstr_page_locked(ntfs_journal_t *j, uint32_t page_idx,
                                         bool mark_clean) {
    uint8_t *buf = (uint8_t *)calloc(1, j->system_page_size);
    if (buf == NULL) {
        return NTFS_ERR_NOMEM;
    }

    /* Windows uses usa_off = 0x1E for both LFS 1.1 and LFS 2.0 */
    uint16_t usa_off  = 0x1Eu;
    uint16_t usa_cnt  = (uint16_t)(1u + j->system_page_size / NTFS_USA_STRIDE);
    uint16_t min_roff = (uint16_t)NTFS_ALIGN8((size_t)usa_off + (size_t)usa_cnt * 2u);
    uint16_t rest_off = (j->restart_offset >= min_roff) ? j->restart_offset : min_roff;
    uint16_t rec_hlen = (j->record_header_length >= NTFS_LFS_REC_HDR_LEN)
        ? j->record_header_length
        : (uint16_t)NTFS_LFS_REC_HDR_LEN;

    ntfs_put_le32(buf + 0x00, NTFS_LFS_MAGIC_RSTR);
    ntfs_put_le16(buf + 0x04, usa_off);
    ntfs_put_le16(buf + 0x06, usa_cnt);
    ntfs_put_sle64(buf + 0x08, 0);
    ntfs_put_le32(buf + 0x10, j->system_page_size);
    ntfs_put_le32(buf + 0x14, j->log_page_size);
    ntfs_put_le16(buf + 0x18, rest_off);
    ntfs_put_le16(buf + 0x1A, j->minor_version);
    ntfs_put_le16(buf + 0x1C, j->major_version);

    uint8_t *ra = buf + rest_off;
    uint16_t flags = j->restart_flags;
    if (mark_clean) {
        flags |= NTFS_LFS_RESTART_VOLUME_CLEAN;
    } else {
        flags &= (uint16_t)~NTFS_LFS_RESTART_VOLUME_CLEAN;
    }
    uint16_t ra_len = (uint16_t)(j->client_array_offset + NTFS_LFS_CLIENT_REC_LEN);

    ntfs_put_sle64(ra + 0x00, j->current_lsn);
    ntfs_put_le16(ra + 0x08, 1u);     /* log_clients = 1 */
    ntfs_put_le16(ra + 0x0A, 0xFFFFu);/* client_free_list = none */
    ntfs_put_le16(ra + 0x0C, 0u);     /* client_in_use_list = 0 */
    ntfs_put_le16(ra + 0x0E, flags);
    ntfs_put_le32(ra + 0x10, j->seq_number_bits);
    ntfs_put_le16(ra + 0x14, ra_len);
    ntfs_put_le16(ra + 0x16, j->client_array_offset);
    ntfs_put_sle64(ra + 0x18, (int64_t)j->file_size);
    ntfs_put_le32(ra + 0x20, 0x40u);  /* last_lsn_data_length */
    ntfs_put_le16(ra + 0x24, rec_hlen);
    ntfs_put_le16(ra + 0x26, j->log_page_data_offset);
    ntfs_put_le32(ra + 0x28, j->open_count);

    /* Client 0: "NTFS" */
    uint8_t *cr = ra + j->client_array_offset;
    ntfs_put_sle64(cr + 0x00, j->oldest_lsn);
    ntfs_put_sle64(cr + 0x08, j->client_restart_lsn);
    ntfs_put_le16(cr + 0x10, 0xFFFFu);
    ntfs_put_le16(cr + 0x12, 0xFFFFu);
    ntfs_put_le16(cr + 0x14, j->client_seq_number);
    ntfs_put_le32(cr + 0x1C, 8u);
    cr[0x20] = 'N'; cr[0x22] = 'T'; cr[0x24] = 'F'; cr[0x26] = 'S';

    ntfs_err_t err = ntfs_usa_fixup(buf, j->system_page_size, 0x1Eu);
    if (err == NTFS_OK) {
        err = logfile_pwrite(j->vol, buf, j->system_page_size,
                             (uint64_t)page_idx * j->system_page_size);
    }
    free(buf);
    return err;
}

static ntfs_err_t ensure_write_ready_locked(ntfs_journal_t *j) {
    if (j->vol->opts.read_only) {
        return NTFS_ERR_ROFS;
    }
    if (j->tail_page == NULL) {
        j->tail_page = (uint8_t *)malloc(j->log_page_size);
        if (j->tail_page == NULL) {
            return NTFS_ERR_NOMEM;
        }
        init_tail_page_locked(j);
    }
    if (!j->initialized_for_write) {
        j->open_count++;
        j->is_virgin_ff     = false;
        j->is_chkdsk_marked = false;
        j->is_clean         = false;
        j->initialized_for_write = true;
    }
    return NTFS_OK;
}

static ntfs_err_t append_record_locked(ntfs_journal_t *j, uint32_t record_type,
                                       uint32_t txn_id, ntfs_lsn_t prev_lsn,
                                       ntfs_lsn_t undo_next_lsn,
                                       const uint8_t *payload, uint32_t payload_len,
                                       ntfs_lsn_t *out_lsn) {
    ntfs_err_t err = ensure_write_ready_locked(j);
    if (err != NTFS_OK) {
        return err;
    }

    if (j->next_rec_off + NTFS_LFS_REC_HDR_LEN > j->log_page_size) {
        err = flush_tail_page_locked(j, true);
        if (err != NTFS_OK) {
            return err;
        }
    }

    ntfs_lsn_t lsn = make_lsn(j, j->cur_seq, j->tail_page_off + j->next_rec_off);
    bool multi = (j->next_rec_off + NTFS_LFS_REC_HDR_LEN + payload_len > j->log_page_size);

    uint8_t *rh = j->tail_page + j->next_rec_off;
    memset(rh, 0, NTFS_LFS_REC_HDR_LEN);
    ntfs_put_sle64(rh + 0x00, lsn);
    ntfs_put_sle64(rh + 0x08, prev_lsn);
    ntfs_put_sle64(rh + 0x10, undo_next_lsn);
    ntfs_put_le32(rh + 0x18, payload_len);
    ntfs_put_le16(rh + 0x1C, j->client_seq_number);
    ntfs_put_le16(rh + 0x1E, 0u);
    ntfs_put_le32(rh + 0x20, record_type);
    ntfs_put_le32(rh + 0x24, txn_id);
    ntfs_put_le16(rh + 0x28, multi ? NTFS_LFS_REC_MULTI_PAGE : 0u);

    j->next_rec_off += NTFS_LFS_REC_HDR_LEN;
    j->tail_dirty   = true;

    uint32_t written = 0;
    while (written < payload_len) {
        if (j->next_rec_off >= j->log_page_size) {
            /* Continuation page: stamp lsn at +0x20 if empty so Tail Copy recognizes it */
            if (ntfs_sle64(j->tail_page + 0x20) == 0) {
                ntfs_put_sle64(j->tail_page + 0x20, lsn);
            }
            j->current_lsn = lsn;
            err = flush_tail_page_locked(j, true);
            if (err != NTFS_OK) {
                return err;
            }
        }
        uint32_t avail = j->log_page_size - j->next_rec_off;
        uint32_t need  = payload_len - written;
        uint32_t take  = (avail < need) ? avail : need;
        memcpy(j->tail_page + j->next_rec_off, payload + written, take);
        j->next_rec_off += take;
        j->tail_dirty   = true;
        written        += take;
    }

    j->next_rec_off = (uint32_t)NTFS_ALIGN8(j->next_rec_off);
    uint32_t pflags = ntfs_le32(j->tail_page + 0x10) | NTFS_LFS_PAGE_LOG_RECORD_END;
    ntfs_put_le32(j->tail_page + 0x10, pflags);
    ntfs_put_sle64(j->tail_page + 0x20, lsn);

    j->current_lsn = lsn;
    if (j->oldest_lsn == 0) {
        j->oldest_lsn = lsn;
    }
    if (out_lsn != NULL) {
        *out_lsn = lsn;
    }
    return NTFS_OK;
}

ntfs_err_t ntfs_journal_txn_begin(ntfs_journal_t *j, ntfs_txn_id_t *out_txn) {
    if (j == NULL || out_txn == NULL) {
        return NTFS_ERR_INVAL;
    }
    if (j->vol->opts.read_only) {
        return NTFS_ERR_ROFS;
    }

    pthread_mutex_lock(&j->lock);
    for (uint32_t i = 0; i < NTFS_LFS_MAX_ACTIVE_TXNS; ++i) {
        if (!j->txns[i].in_use) {
            uint32_t tid = j->next_txn_id++;
            if (tid == 0) {
                tid = j->next_txn_id++;
            }
            j->txns[i].in_use        = true;
            j->txns[i].id            = tid;
            j->txns[i].state         = 1u;
            j->txns[i].first_lsn     = 0;
            j->txns[i].prev_lsn      = 0;
            j->txns[i].undo_next_lsn = 0;
            *out_txn = tid;
            pthread_mutex_unlock(&j->lock);
            return NTFS_OK;
        }
    }
    pthread_mutex_unlock(&j->lock);
    return NTFS_ERR_BUSY;
}

static ntfs_active_txn_t *find_active_txn_locked(ntfs_journal_t *j, ntfs_txn_id_t txn) {
    for (uint32_t i = 0; i < NTFS_LFS_MAX_ACTIVE_TXNS; ++i) {
        if (j->txns[i].in_use && j->txns[i].id == txn) {
            return &j->txns[i];
        }
    }
    return NULL;
}

ntfs_err_t ntfs_journal_log_op_ex(ntfs_journal_t *j, ntfs_txn_id_t txn,
                                  ntfs_log_op_t redo_op, ntfs_log_op_t undo_op,
                                  ntfs_mft_no_t target_mft, ntfs_vcn_t target_vcn,
                                  const ntfs_lcn_t *lcns, uint16_t lcn_count,
                                  uint16_t cluster_block_off, uint16_t target_block_size,
                                  uint16_t record_off, uint16_t attr_off,
                                  const void *redo_data, uint16_t redo_len,
                                  const void *undo_data, uint16_t undo_len,
                                  ntfs_lsn_t *out_lsn) {
    if (j == NULL) {
        return NTFS_ERR_INVAL;
    }
    if (j->vol->opts.read_only) {
        return NTFS_ERR_ROFS;
    }

    pthread_mutex_lock(&j->lock);
    ntfs_active_txn_t *t = find_active_txn_locked(j, txn);
    if (t == NULL) {
        pthread_mutex_unlock(&j->lock);
        return NTFS_ERR_INVAL;
    }

    uint32_t hdr_len  = NTFS_LOG_REC_HDR_FIXED_LEN + (uint32_t)lcn_count * 8u;
    uint32_t redo_off = hdr_len;
    uint32_t undo_off = (uint32_t)NTFS_ALIGN8(redo_off + redo_len);
    uint32_t total    = undo_off + undo_len;
    if (redo_off > UINT16_MAX || undo_off > UINT16_MAX || total > UINT16_MAX) {
        pthread_mutex_unlock(&j->lock);
        return NTFS_ERR_INVAL;
    }

    uint8_t *payload = (uint8_t *)calloc(1, total);
    if (payload == NULL) {
        pthread_mutex_unlock(&j->lock);
        return NTFS_ERR_NOMEM;
    }

    ntfs_put_le16(payload + 0x00, (uint16_t)redo_op);
    ntfs_put_le16(payload + 0x02, (uint16_t)undo_op);
    ntfs_put_le16(payload + 0x04, (uint16_t)redo_off);
    ntfs_put_le16(payload + 0x06, redo_len);
    ntfs_put_le16(payload + 0x08, (uint16_t)undo_off);
    ntfs_put_le16(payload + 0x0A, undo_len);
    ntfs_put_le16(payload + 0x0C, (uint16_t)(target_mft & 0xFFFFu));
    ntfs_put_le16(payload + 0x0E, lcn_count);
    ntfs_put_le16(payload + 0x10, record_off);
    ntfs_put_le16(payload + 0x12, attr_off);
    ntfs_put_le16(payload + 0x14, cluster_block_off);
    ntfs_put_le16(payload + 0x16, target_block_size);
    ntfs_put_sle64(payload + 0x18, target_vcn);

    for (uint16_t i = 0; i < lcn_count; ++i) {
        ntfs_put_sle64(payload + NTFS_LOG_REC_HDR_FIXED_LEN + (size_t)i * 8u, lcns[i]);
    }
    if (redo_len > 0 && redo_data != NULL) {
        memcpy(payload + redo_off, redo_data, redo_len);
    }
    if (undo_len > 0 && undo_data != NULL) {
        memcpy(payload + undo_off, undo_data, undo_len);
    }

    ntfs_lsn_t lsn = 0;
    ntfs_err_t err = append_record_locked(j, NTFS_LFS_CLIENT_RECORD, txn,
                                          t->prev_lsn, t->undo_next_lsn,
                                          payload, total, &lsn);
    free(payload);

    if (err == NTFS_OK) {
        if (t->first_lsn == 0) {
            t->first_lsn = lsn;
        }
        t->prev_lsn      = lsn;
        t->undo_next_lsn = lsn;
        if (out_lsn != NULL) {
            *out_lsn = lsn;
        }
    }
    pthread_mutex_unlock(&j->lock);
    return err;
}

ntfs_err_t ntfs_journal_log_op(ntfs_journal_t *j, ntfs_txn_id_t txn,
                               ntfs_log_op_t redo_op, ntfs_log_op_t undo_op,
                               ntfs_mft_no_t target_mft, ntfs_vcn_t target_vcn,
                               const ntfs_lcn_t *lcns, uint16_t lcn_count,
                               uint16_t record_off, uint16_t attr_off,
                               const void *redo_data, uint16_t redo_len,
                               const void *undo_data, uint16_t undo_len,
                               ntfs_lsn_t *out_lsn) {
    if (j == NULL) {
        return NTFS_ERR_INVAL;
    }
    uint16_t clus_blk_off = 0u;
    uint16_t target_blk_sz = (uint16_t)(j->vol->boot.bytes_per_cluster / 512u);
    if (redo_op == NTFS_LOG_INIT_FRS || redo_op == NTFS_LOG_DEALLOC_FRS ||
        redo_op == NTFS_LOG_WRITE_END_OF_FRS || redo_op == NTFS_LOG_ZERO_END_OF_FRS ||
        redo_op == NTFS_LOG_UPDATE_RESIDENT_VALUE || redo_op == NTFS_LOG_UPDATE_MAPPING_PAIRS ||
        redo_op == NTFS_LOG_SET_NEW_ATTR_SIZES || redo_op == NTFS_LOG_UPDATE_FILENAME_ROOT ||
        redo_op == NTFS_LOG_UPDATE_RECORD_DATA_ROOT || redo_op == NTFS_LOG_SET_INDEX_ENTRY_VCN_ROOT) {
        uint32_t frs_sz  = j->vol->boot.mft_record_size;
        uint32_t clus_sz = j->vol->boot.bytes_per_cluster;
        target_blk_sz = (uint16_t)(frs_sz / 512u);
        if (clus_sz > frs_sz) {
            clus_blk_off = (uint16_t)(((target_mft * frs_sz) % clus_sz) / 512u);
        }
    } else if (redo_op == NTFS_LOG_WRITE_END_OF_INDEX_BUF ||
               redo_op == NTFS_LOG_UPDATE_FILENAME_ALLOC ||
               redo_op == NTFS_LOG_UPDATE_RECORD_DATA_ALLOC ||
               redo_op == NTFS_LOG_SET_INDEX_ENTRY_VCN_ALLOC) {
        target_blk_sz = (uint16_t)(j->vol->boot.index_block_size / 512u);
    }
    return ntfs_journal_log_op_ex(j, txn, redo_op, undo_op, target_mft, target_vcn,
                                  lcns, lcn_count, clus_blk_off, target_blk_sz,
                                  record_off, attr_off, redo_data, redo_len,
                                  undo_data, undo_len, out_lsn);
}

ntfs_err_t ntfs_journal_txn_commit(ntfs_journal_t *j, ntfs_txn_id_t txn) {
    if (j == NULL) {
        return NTFS_ERR_INVAL;
    }
    if (j->vol->opts.read_only) {
        return NTFS_ERR_ROFS;
    }

    pthread_mutex_lock(&j->lock);
    ntfs_active_txn_t *t = find_active_txn_locked(j, txn);
    if (t == NULL) {
        pthread_mutex_unlock(&j->lock);
        return NTFS_ERR_INVAL;
    }

    uint8_t rec_buf[NTFS_LOG_REC_HDR_FIXED_LEN];
    memset(rec_buf, 0, sizeof(rec_buf));
    ntfs_put_le16(rec_buf + 0x00, (uint16_t)NTFS_LOG_COMMIT_TXN);
    ntfs_lsn_t commit_lsn = 0;
    ntfs_err_t err = append_record_locked(j, NTFS_LFS_CLIENT_RECORD, txn,
                                          t->prev_lsn, 0, rec_buf,
                                          (uint32_t)sizeof(rec_buf), &commit_lsn);
    if (err == NTFS_OK) {
        ntfs_put_le16(rec_buf + 0x00, (uint16_t)NTFS_LOG_FORGET_TXN);
        err = append_record_locked(j, NTFS_LFS_CLIENT_RECORD, txn,
                                   commit_lsn, 0, rec_buf,
                                   (uint32_t)sizeof(rec_buf), NULL);
    }
    t->in_use = false;
    pthread_mutex_unlock(&j->lock);
    return err;
}

ntfs_err_t ntfs_journal_txn_abort(ntfs_journal_t *j, ntfs_txn_id_t txn) {
    if (j == NULL) {
        return NTFS_ERR_INVAL;
    }
    if (j->vol->opts.read_only) {
        return NTFS_ERR_ROFS;
    }

    pthread_mutex_lock(&j->lock);
    ntfs_active_txn_t *t = find_active_txn_locked(j, txn);
    if (t == NULL) {
        pthread_mutex_unlock(&j->lock);
        return NTFS_ERR_INVAL;
    }

    /* Flush tail so we can read back records if needed */
    ntfs_err_t err = flush_tail_page_locked(j, false);
    ntfs_lsn_t cur = t->undo_next_lsn;
    size_t max_steps = (size_t)(j->file_size / 48u);
    for (size_t step = 0; err == NTFS_OK && cur > 0 && step < max_steps; ++step) {
        read_log_rec_t rec;
        if (read_log_record_at(j, cur, &rec) != NTFS_OK) {
            break;
        }
        if (rec.record_type == NTFS_LFS_CLIENT_RECORD &&
            rec.data_len >= NTFS_LOG_REC_HDR_FIXED_LEN) {
            uint16_t undo_op  = ntfs_le16(rec.payload + 0x02);
            uint16_t undo_off = ntfs_le16(rec.payload + 0x08);
            uint16_t undo_len = ntfs_le16(rec.payload + 0x0A);
            uint16_t lcn_cnt  = ntfs_le16(rec.payload + 0x0E);
            uint16_t rec_off  = ntfs_le16(rec.payload + 0x10);
            uint16_t attr_off = ntfs_le16(rec.payload + 0x12);
            uint16_t blk_off  = ntfs_le16(rec.payload + 0x14);
            uint16_t blk_sz   = ntfs_le16(rec.payload + 0x16);

            if (undo_op != NTFS_LOG_NOOP && undo_op != NTFS_LOG_COMPENSATION_RECORD &&
                lcn_cnt > 0 &&
                (size_t)NTFS_LOG_REC_HDR_FIXED_LEN + (size_t)lcn_cnt * 8u <= rec.data_len &&
                (size_t)undo_off + undo_len <= rec.data_len) {
                ntfs_lcn_t lcns[8] = {0};
                uint16_t n = (lcn_cnt > 8u) ? 8u : lcn_cnt;
                for (uint16_t k = 0; k < n; ++k) {
                    lcns[k] = ntfs_sle64(rec.payload + NTFS_LOG_REC_HDR_FIXED_LEN + (size_t)k * 8u);
                }
                bool applied = false;
                err = apply_ntfs_log_op(j->vol, undo_op, lcns, n,
                                        rec_off, attr_off, blk_off, blk_sz,
                                        rec.payload + undo_off, undo_len,
                                        j->current_lsn + 1, false, &applied);
            }
        }
        ntfs_lsn_t prev = rec.prev_lsn;
        read_log_rec_free(&rec);
        if (prev >= cur) {
            break;
        }
        cur = prev;
    }

    uint8_t forget_buf[NTFS_LOG_REC_HDR_FIXED_LEN];
    memset(forget_buf, 0, sizeof(forget_buf));
    ntfs_put_le16(forget_buf + 0x00, (uint16_t)NTFS_LOG_FORGET_TXN);
    (void)append_record_locked(j, NTFS_LFS_CLIENT_RECORD, txn,
                               t->prev_lsn, 0, forget_buf,
                               (uint32_t)sizeof(forget_buf), NULL);
    t->in_use = false;
    pthread_mutex_unlock(&j->lock);
    return err;
}

ntfs_err_t ntfs_journal_mark_dirty(ntfs_journal_t *j) {
    if (j == NULL) {
        return NTFS_ERR_INVAL;
    }
    if (j->vol->opts.read_only) {
        return NTFS_ERR_ROFS;
    }

    pthread_mutex_lock(&j->lock);
    bool was_ready = j->initialized_for_write;
    ntfs_err_t err = ensure_write_ready_locked(j);
    if (err == NTFS_OK && was_ready) {
        j->open_count++;
    }
    if (err == NTFS_OK) {
        if (j->client_restart_lsn == 0) {
            /* Write an initial restart record so dirty RSTR has a valid client_restart_lsn */
            uint8_t nra[0x40];
            memset(nra, 0, sizeof(nra));
            ntfs_lsn_t start_lsn = make_lsn(j, j->cur_seq, j->tail_page_off + j->next_rec_off);
            ntfs_put_sle64(nra + 0x08, start_lsn);
            ntfs_lsn_t rlsn = 0;
            err = append_record_locked(j, NTFS_LFS_CLIENT_RESTART, 0, 0, 0,
                                       nra, (uint32_t)sizeof(nra), &rlsn);
            if (err == NTFS_OK) {
                err = flush_tail_page_locked(j, true);
            }
            if (err == NTFS_OK) {
                err = ntfs_io_sync(j->vol->io);
            }
            if (err == NTFS_OK) {
                j->client_restart_lsn = rlsn;
                j->oldest_lsn         = rlsn;
            }
        }
        if (err == NTFS_OK) {
            j->restart_flags &= (uint16_t)~NTFS_LFS_RESTART_VOLUME_CLEAN;
            j->is_clean       = false;
            err = write_rstr_page_locked(j, j->rstr_ping_pong, false);
            j->rstr_ping_pong ^= 1u;
            if (err == NTFS_OK) {
                err = ntfs_io_sync(j->vol->io);
            }
        }
    }
    pthread_mutex_unlock(&j->lock);
    return err;
}

ntfs_err_t ntfs_journal_flush_to_lsn(ntfs_journal_t *j, ntfs_lsn_t target_lsn) {
    if (j == NULL) {
        return NTFS_ERR_INVAL;
    }
    if (j->vol->opts.read_only) {
        return NTFS_OK;
    }
    pthread_mutex_lock(&j->lock);
    ntfs_err_t err = NTFS_OK;
    if (target_lsn == 0 || j->flushed_lsn < target_lsn || j->tail_dirty) {
        err = flush_tail_page_locked(j, false);
        if (err == NTFS_OK) {
            err = ntfs_io_sync(j->vol->io);
        }
    }
    pthread_mutex_unlock(&j->lock);
    return err;
}

ntfs_err_t ntfs_journal_checkpoint(ntfs_journal_t *j) {
    if (j == NULL) {
        return NTFS_ERR_INVAL;
    }
    if (j->vol->opts.read_only) {
        return NTFS_OK;
    }

    /* Flush dirty metadata caches first */
    if (j->vol->mft_cache != NULL) {
        ntfs_err_t cerr = ntfs_mft_cache_flush_all(j->vol->mft_cache);
        if (cerr != NTFS_OK) {
            return cerr;
        }
    }
    if (j->vol->indx_cache != NULL) {
        ntfs_err_t cerr = ntfs_indx_cache_flush_all(j->vol->indx_cache);
        if (cerr != NTFS_OK) {
            return cerr;
        }
    }
    if (j->vol->alloc != NULL) {
        ntfs_err_t aerr = ntfs_alloc_flush(j->vol->alloc);
        if (aerr != NTFS_OK) {
            return aerr;
        }
    }

    pthread_mutex_lock(&j->lock);
    ntfs_lsn_t min_active = 0;
    for (uint32_t i = 0; i < NTFS_LFS_MAX_ACTIVE_TXNS; ++i) {
        if (j->txns[i].in_use && j->txns[i].first_lsn > 0) {
            if (min_active == 0 || j->txns[i].first_lsn < min_active) {
                min_active = j->txns[i].first_lsn;
            }
        }
    }
    ntfs_err_t err = ensure_write_ready_locked(j);
    if (err == NTFS_OK && j->next_rec_off + NTFS_LFS_REC_HDR_LEN > j->log_page_size) {
        err = flush_tail_page_locked(j, true);
    }
    ntfs_lsn_t next_rlsn = make_lsn(j, j->cur_seq, j->tail_page_off + j->next_rec_off);
    uint8_t nra[0x40];
    memset(nra, 0, sizeof(nra));
    ntfs_put_sle64(nra + 0x08, (min_active > 0) ? min_active : next_rlsn);

    ntfs_lsn_t restart_lsn = 0;
    if (err == NTFS_OK) {
        err = append_record_locked(j, NTFS_LFS_CLIENT_RESTART, 0, 0, 0,
                                   nra, (uint32_t)sizeof(nra), &restart_lsn);
    }
    if (err == NTFS_OK) {
        err = flush_tail_page_locked(j, true);
    }
    if (err == NTFS_OK) {
        err = ntfs_io_sync(j->vol->io);
    }
    if (err == NTFS_OK) {
        j->client_restart_lsn = restart_lsn;
        j->oldest_lsn         = (min_active > 0) ? min_active : restart_lsn;
        err = write_rstr_page_locked(j, j->rstr_ping_pong, false);
        j->rstr_ping_pong ^= 1u;
    }
    if (err == NTFS_OK) {
        err = ntfs_io_sync(j->vol->io);
    }
    pthread_mutex_unlock(&j->lock);
    return err;
}

ntfs_err_t ntfs_journal_clean_unmount(ntfs_journal_t *j) {
    if (j == NULL) {
        return NTFS_ERR_INVAL;
    }
    if (j->vol->opts.read_only) {
        return NTFS_OK;
    }

    pthread_mutex_lock(&j->lock);
    /* Write empty NTFS_RESTART_AREA with start_of_checkpoint == its own LSN */
    ntfs_err_t err = ensure_write_ready_locked(j);
    if (err == NTFS_OK && j->next_rec_off + NTFS_LFS_REC_HDR_LEN > j->log_page_size) {
        err = flush_tail_page_locked(j, true);
    }
    uint8_t nra[0x40];
    memset(nra, 0, sizeof(nra));
    ntfs_lsn_t start_ckpt = make_lsn(j, j->cur_seq, j->tail_page_off + j->next_rec_off);
    ntfs_put_sle64(nra + 0x08, start_ckpt);

    ntfs_lsn_t clean_lsn = 0;
    if (err == NTFS_OK) {
        err = append_record_locked(j, NTFS_LFS_CLIENT_RESTART, 0, 0, 0,
                                   nra, (uint32_t)sizeof(nra), &clean_lsn);
    }
    if (err == NTFS_OK) {
        err = flush_tail_page_locked(j, true);
    }
    if (err == NTFS_OK) {
        err = ntfs_io_sync(j->vol->io);
    }
    if (err == NTFS_OK) {
        j->current_lsn        = clean_lsn;
        j->client_restart_lsn = clean_lsn;
        j->oldest_lsn         = clean_lsn;
        j->restart_flags     |= NTFS_LFS_RESTART_VOLUME_CLEAN;
        j->is_clean           = true;

        /* Commit BOTH Page 0 and Page 1 with RESTART_VOLUME_IS_CLEAN set, synced in between */
        err = write_rstr_page_locked(j, 0u, true);
        if (err == NTFS_OK) {
            err = ntfs_io_sync(j->vol->io);
        }
        if (err == NTFS_OK) {
            err = write_rstr_page_locked(j, 1u, true);
        }
        if (err == NTFS_OK) {
            err = ntfs_io_sync(j->vol->io);
        }
    }
    pthread_mutex_unlock(&j->lock);
    return err;
}

uint64_t ntfs_journal_default_size(uint64_t total_sectors,
                                   uint32_t bytes_per_sector,
                                   uint32_t bytes_per_cluster) {
    uint64_t vol_bytes = 0;
    if (!ntfs_mul_u64(total_sectors, bytes_per_sector, &vol_bytes)) {
        vol_bytes = UINT64_MAX;
    }

    uint64_t align = (bytes_per_cluster > 4096u) ? (uint64_t)bytes_per_cluster : 4096ULL;
    const uint64_t k256KiB = 256ULL * 1024ULL;
    const uint64_t k2MiB   = 2ULL * 1024ULL * 1024ULL;
    const uint64_t k64MiB  = 64ULL * 1024ULL * 1024ULL;

    uint64_t size = k2MiB;
    if (vol_bytes < 16ULL * 1024ULL * 1024ULL) {
        /* Small test volumes: keep $LogFile modest (256 KiB .. 1 MiB) */
        size = vol_bytes / 16u;
        if (size < k256KiB) {
            size = k256KiB;
        }
    } else if (vol_bytes <= 400ULL * 1024ULL * 1024ULL) {
        size = k2MiB;
    } else {
        size = vol_bytes / 200u;
        if (size < k2MiB) {
            size = k2MiB;
        }
        if (size > k64MiB) {
            size = k64MiB;
        }
    }

    size = ((size + align - 1u) / align) * align;
    if (size < k256KiB) {
        size = k256KiB;
    }
    return size;
}

ntfs_err_t ntfs_journal_reset(ntfs_volume_t *vol, uint64_t new_size_bytes) {
    if (vol == NULL) {
        return NTFS_ERR_INVAL;
    }
    if (vol->opts.read_only) {
        return NTFS_ERR_ROFS;
    }

    ntfs_attr_handle_t lf;
    ntfs_err_t err = ntfs_attr_open(vol, NTFS_MFT_LOGFILE, NTFS_AT_DATA, NULL, 0, &lf);
    if (err != NTFS_OK) {
        return err;
    }

    uint64_t target_size = (new_size_bytes > 0) ? new_size_bytes : lf.data_size;
    if (target_size < 256ULL * 1024ULL) {
        target_size = 256ULL * 1024ULL;
    }
    uint64_t align = (vol->boot.bytes_per_cluster > 4096u)
        ? (uint64_t)vol->boot.bytes_per_cluster
        : 4096ULL;
    target_size = ((target_size + align - 1u) / align) * align;

    if (new_size_bytes > 0 && target_size != lf.data_size) {
        err = ntfs_attr_truncate(&lf, target_size);
        if (err != NTFS_OK) {
            ntfs_attr_close(&lf);
            return err;
        }
    }

    const size_t chunk_sz = 65536u;
    uint8_t *ff_buf = (uint8_t *)malloc(chunk_sz);
    if (ff_buf == NULL) {
        ntfs_attr_close(&lf);
        return NTFS_ERR_NOMEM;
    }
    memset(ff_buf, 0xFF, chunk_sz);

    uint64_t off = 0;
    while (off < target_size) {
        size_t step = (target_size - off < chunk_sz) ? (size_t)(target_size - off) : chunk_sz;
        size_t wr = 0;
        err = ntfs_attr_pwrite(&lf, ff_buf, step, off, &wr);
        if (err != NTFS_OK) {
            break;
        }
        off += step;
    }

    free(ff_buf);
    ntfs_attr_close(&lf);
    if (err == NTFS_OK) {
        err = ntfs_io_sync(vol->io);
    }
    return err;
}
