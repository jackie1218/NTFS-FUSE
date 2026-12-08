#include "fault_io.h"

#include <string.h>

ntfs_err_t test_fault_wrap_powerloss(ntfs_io_t *base, uint64_t fail_after_writes,
                                     uint64_t torn_bytes, ntfs_io_t **out_io) {
    if (!base || !out_io) {
        return NTFS_ERR_INVAL;
    }
    ntfs_fault_cfg_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.fail_write_after_ops = fail_after_writes;
    cfg.torn_write_bytes = torn_bytes;
    return ntfs_io_open_fault(base, &cfg, out_io);
}

ntfs_err_t test_fault_wrap_bad_range(ntfs_io_t *base, uint64_t start_offset,
                                     uint64_t len, bool fail_reads, bool fail_writes,
                                     ntfs_io_t **out_io) {
    if (!base || !out_io) {
        return NTFS_ERR_INVAL;
    }
    ntfs_fault_cfg_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.bad_range_start = start_offset;
    cfg.bad_range_len = len;
    cfg.fail_reads_in_bad_range = fail_reads;
    cfg.fail_writes_in_bad_range = fail_writes;
    return ntfs_io_open_fault(base, &cfg, out_io);
}

ntfs_err_t test_fault_clear(ntfs_io_t *fault_io) {
    if (!fault_io) {
        return NTFS_ERR_INVAL;
    }
    ntfs_fault_cfg_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    return ntfs_io_fault_update(fault_io, &cfg);
}
