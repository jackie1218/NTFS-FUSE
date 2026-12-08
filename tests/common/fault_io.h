#ifndef NTFS_TEST_FAULT_IO_H
#define NTFS_TEST_FAULT_IO_H

#include "ntfs/io.h"
#include "ntfs/types.h"

#ifdef __cplusplus
extern "C" {
#endif

/* ==========================================================================
 * Fault-Injection Helpers for Crash / Torn-Write / Bad-Sector Tests
 * Wraps libntfs's ntfs_io_open_fault with convenience builders & assertions.
 * ========================================================================== */

/* Wrap base IO to fail all writes after `n_writes` (with optional torn bytes). */
ntfs_err_t test_fault_wrap_powerloss(ntfs_io_t *base, uint64_t fail_after_writes,
                                     uint64_t torn_bytes, ntfs_io_t **out_io);

/* Wrap base IO to return NTFS_ERR_IO / bad-sector on reads/writes in [start, start+len). */
ntfs_err_t test_fault_wrap_bad_range(ntfs_io_t *base, uint64_t start_offset,
                                     uint64_t len, bool fail_reads, bool fail_writes,
                                     ntfs_io_t **out_io);

/* Reset fault config on an existing fault wrapper (e.g. after simulated reboot). */
ntfs_err_t test_fault_clear(ntfs_io_t *fault_io);

#ifdef __cplusplus
}
#endif

#endif /* NTFS_TEST_FAULT_IO_H */
