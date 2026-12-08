#ifndef NTFS_IO_H
#define NTFS_IO_H

#include "ntfs/types.h"

#ifdef __cplusplus
extern "C" {
#endif

/* ==========================================================================
 * Block Device / Image I/O Abstraction
 * Supports POSIX files/block devices (strict O_RDONLY in dry-run/RO mode),
 * in-memory buffers, copy-on-write overlays (for RO $LogFile replay),
 * and fault-injection wrappers (bad sectors, power-loss torn-write cutoff).
 * ========================================================================== */

typedef struct ntfs_io ntfs_io_t;

typedef struct ntfs_io_ops {
    ntfs_err_t (*pread)(ntfs_io_t *io, void *buf, size_t len, uint64_t offset);
    ntfs_err_t (*pwrite)(ntfs_io_t *io, const void *buf, size_t len, uint64_t offset);
    ntfs_err_t (*sync)(ntfs_io_t *io);
    ntfs_err_t (*discard)(ntfs_io_t *io, uint64_t offset, uint64_t len);
    ntfs_err_t (*get_size)(ntfs_io_t *io, uint64_t *out_size);
    ntfs_err_t (*get_sector_size)(ntfs_io_t *io, uint32_t *out_sector_size);
    void       (*close)(ntfs_io_t *io);
} ntfs_io_ops_t;

struct ntfs_io {
    const ntfs_io_ops_t *ops;
    void                *priv;
    bool                 read_only;
    uint64_t             bytes_read;
    uint64_t             bytes_written;
};

/* Open flags for POSIX block device / image backend */
enum {
    NTFS_IO_RDONLY  = 0x0001u, /* Strictly O_RDONLY; all writes return NTFS_ERR_ROFS */
    NTFS_IO_RDWR    = 0x0002u,
    NTFS_IO_EXCL    = 0x0004u, /* O_EXCL + flock(LOCK_EX | LOCK_NB) */
    NTFS_IO_DIRECT  = 0x0008u  /* Request O_DIRECT if supported by target */
};

/* Open a POSIX file or block device. */
ntfs_err_t ntfs_io_open_posix(const char *path, uint32_t flags, ntfs_io_t **out_io);

/* Create an in-memory I/O backend (copies initial_data if non-NULL, else zero-filled). */
ntfs_err_t ntfs_io_open_mem(uint64_t size, uint32_t sector_size,
                            const void *initial_data, bool read_only,
                            ntfs_io_t **out_io);

/*
 * Wrap an underlying read-only (or RW) backend in an in-memory Copy-on-Write
 * page overlay. Writes are stored in RAM and never touch the base backend.
 * Used by ntfs-chkdsk in read-only mode for in-memory $LogFile replay.
 */
ntfs_err_t ntfs_io_open_cow_overlay(ntfs_io_t *base, uint32_t page_size,
                                    ntfs_io_t **out_io);

/* Fault-injection configuration for crash & bad-sector testing */
typedef struct ntfs_fault_cfg {
    uint64_t fail_write_after_ops;   /* 0 = disabled; fail all writes after N write calls */
    uint64_t torn_write_bytes;       /* If > 0, write only first N bytes on failing op */
    uint64_t bad_range_start;        /* Byte offset of simulated bad sector range */
    uint64_t bad_range_len;          /* Byte length of simulated bad sector range (0 = none) */
    bool     fail_reads_in_bad_range;
    bool     fail_writes_in_bad_range;
} ntfs_fault_cfg_t;

/* Wrap an existing backend with deterministic fault injection (does not own base). */
ntfs_err_t ntfs_io_open_fault(ntfs_io_t *base, const ntfs_fault_cfg_t *cfg,
                              ntfs_io_t **out_io);
ntfs_err_t ntfs_io_fault_update(ntfs_io_t *fault_io, const ntfs_fault_cfg_t *cfg);
uint64_t   ntfs_io_fault_write_count(const ntfs_io_t *fault_io);

/* Core I/O dispatch helpers */
ntfs_err_t ntfs_io_pread(ntfs_io_t *io, void *buf, size_t len, uint64_t offset);
ntfs_err_t ntfs_io_pwrite(ntfs_io_t *io, const void *buf, size_t len, uint64_t offset);
ntfs_err_t ntfs_io_sync(ntfs_io_t *io);
ntfs_err_t ntfs_io_discard(ntfs_io_t *io, uint64_t offset, uint64_t len);
ntfs_err_t ntfs_io_size(ntfs_io_t *io, uint64_t *out_size);
ntfs_err_t ntfs_io_sector_size(ntfs_io_t *io, uint32_t *out_sector_size);
void       ntfs_io_close(ntfs_io_t *io);

#ifdef __cplusplus
}
#endif

#endif /* NTFS_IO_H */
