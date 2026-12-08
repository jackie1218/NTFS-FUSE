#include "ntfs/boot.h"

#include "ntfs/endian.h"

#include <string.h>

#define NTFS_MAX_CLUSTER_SIZE (2u * 1024u * 1024u) /* 2 MiB */
#define NTFS_MAX_RECORD_SIZE  65536u

static bool decode_signed_block_size(int8_t encoded, uint32_t bytes_per_cluster,
                                     uint32_t *out_size) {
    if (encoded == 0) {
        return false;
    }
    if (encoded > 0) {
        uint64_t sz = 0;
        if (!ntfs_mul_u64((uint64_t)(uint8_t)encoded, (uint64_t)bytes_per_cluster, &sz)) {
            return false;
        }
        if (sz < 512ULL || sz > (uint64_t)NTFS_MAX_RECORD_SIZE || !NTFS_IS_POW2(sz)) {
            return false;
        }
        *out_size = (uint32_t)sz;
        return true;
    }
    int32_t neg = -(int32_t)encoded;
    if (neg < 9 || neg > 16) {
        return false;
    }
    *out_size = 1u << (uint32_t)neg;
    return true;
}

static uint32_t log2_pow2_u32(uint32_t v) {
    uint32_t shift = 0;
    while (v > 1u) {
        v >>= 1u;
        shift++;
    }
    return shift;
}

ntfs_err_t ntfs_boot_parse(const uint8_t *buf, size_t len,
                           uint64_t device_size_bytes, ntfs_boot_t *out) {
    if (buf == NULL || out == NULL || len < NTFS_BOOT_SECTOR_MIN_SIZE) {
        return NTFS_ERR_INVAL;
    }

    if (memcmp(buf + 0x03, NTFS_BOOT_OEM_ID, 8) != 0) {
        return NTFS_ERR_BAD_BOOT;
    }
    if (ntfs_le16(buf + 0x1FE) != NTFS_BOOT_SIGNATURE) {
        return NTFS_ERR_BAD_BOOT;
    }

    uint16_t bps = ntfs_le16(buf + 0x0B);
    if (bps < 512u || bps > 4096u || !NTFS_IS_POW2(bps)) {
        return NTFS_ERR_BAD_BOOT;
    }

    uint8_t raw_spc = buf[0x0D];
    uint32_t spc = 0;
    if (raw_spc == 0u) {
        return NTFS_ERR_BAD_BOOT;
    }
    if (raw_spc <= 128u) {
        if (!NTFS_IS_POW2(raw_spc)) {
            return NTFS_ERR_BAD_BOOT;
        }
        spc = (uint32_t)raw_spc;
    } else if (raw_spc >= 0xF4u) {
        /* Large cluster encoding (0xF4..0xFF -> 2^(256 - raw_spc) sectors/cluster) */
        uint32_t shift = 256u - (uint32_t)raw_spc;
        if (shift > 12u) {
            return NTFS_ERR_BAD_BOOT;
        }
        spc = 1u << shift;
    } else {
        return NTFS_ERR_BAD_BOOT;
    }

    uint64_t bpc64 = 0;
    if (!ntfs_mul_u64((uint64_t)bps, (uint64_t)spc, &bpc64) ||
        bpc64 < (uint64_t)bps || bpc64 > (uint64_t)NTFS_MAX_CLUSTER_SIZE ||
        !NTFS_IS_POW2(bpc64)) {
        return NTFS_ERR_BAD_BOOT;
    }
    uint32_t bpc = (uint32_t)bpc64;

    /* Required zero BPB fields (ntfs-core.md §1.2) */
    if (ntfs_le16(buf + 0x0E) != 0u) { /* reserved_sectors */
        return NTFS_ERR_BAD_BOOT;
    }
    if (buf[0x10] != 0u || buf[0x11] != 0u || buf[0x12] != 0u) { /* zero_1 */
        return NTFS_ERR_BAD_BOOT;
    }
    if (ntfs_le16(buf + 0x13) != 0u) { /* zero_2 */
        return NTFS_ERR_BAD_BOOT;
    }
    if (ntfs_le16(buf + 0x16) != 0u) { /* zero_3 */
        return NTFS_ERR_BAD_BOOT;
    }
    if (ntfs_le32(buf + 0x20) != 0u) { /* zero_4 */
        return NTFS_ERR_BAD_BOOT;
    }

    uint64_t total_sectors = ntfs_le64(buf + 0x28);
    if (total_sectors == 0u) {
        return NTFS_ERR_BAD_BOOT;
    }

    uint64_t total_sectors_plus_backup = 0;
    uint64_t volume_bytes = 0;
    uint64_t backup_off = 0;
    if (!ntfs_add_u64(total_sectors, 1ULL, &total_sectors_plus_backup) ||
        !ntfs_mul_u64(total_sectors_plus_backup, (uint64_t)bps, &volume_bytes) ||
        !ntfs_mul_u64(total_sectors, (uint64_t)bps, &backup_off)) {
        return NTFS_ERR_BAD_BOOT;
    }
    if (device_size_bytes > 0u && volume_bytes > device_size_bytes) {
        return NTFS_ERR_BAD_BOOT;
    }

    uint64_t total_clusters = total_sectors / (uint64_t)spc;
    if (total_clusters == 0u) {
        return NTFS_ERR_BAD_BOOT;
    }

    uint64_t mft_lcn = ntfs_le64(buf + 0x30);
    uint64_t mftmirr_lcn = ntfs_le64(buf + 0x38);
    if (mft_lcn == 0u || mft_lcn >= total_clusters ||
        mftmirr_lcn == 0u || mftmirr_lcn >= total_clusters) {
        return NTFS_ERR_BAD_BOOT;
    }

    int8_t cpmr = (int8_t)buf[0x40];
    int8_t cpib = (int8_t)buf[0x44];
    uint32_t mft_rec_size = 0;
    uint32_t idx_blk_size = 0;
    if (!decode_signed_block_size(cpmr, bpc, &mft_rec_size) || mft_rec_size < (uint32_t)bps) {
        return NTFS_ERR_BAD_BOOT;
    }
    if (!decode_signed_block_size(cpib, bpc, &idx_blk_size)) {
        return NTFS_ERR_BAD_BOOT;
    }

    uint32_t mftmirr_records = bpc / mft_rec_size;
    if (mftmirr_records < 4u) {
        mftmirr_records = 4u;
    }

    memset(out, 0, sizeof(*out));
    out->bytes_per_sector = bps;
    out->raw_sectors_per_cluster = raw_spc;
    out->sectors_per_cluster = spc;
    out->bytes_per_cluster = bpc;
    out->cluster_shift = log2_pow2_u32(bpc);
    out->media_descriptor = buf[0x15];
    out->total_sectors = total_sectors;
    out->total_clusters = total_clusters;
    out->mft_lcn = mft_lcn;
    out->mftmirr_lcn = mftmirr_lcn;
    out->clusters_per_mft_record = cpmr;
    out->mft_record_size = mft_rec_size;
    out->clusters_per_index_block = cpib;
    out->index_block_size = idx_blk_size;
    out->volume_serial_number = ntfs_le64(buf + 0x48);
    out->mftmirr_records = mftmirr_records;
    out->backup_boot_offset = backup_off;
    return NTFS_OK;
}

static ntfs_err_t read_backup_boot_sector(ntfs_io_t *io, uint64_t dev_size,
                                          uint32_t dev_sector_size,
                                          uint8_t *out_raw, size_t out_cap,
                                          ntfs_boot_t *out_boot) {
    uint32_t candidates[3] = { dev_sector_size, 512u, 4096u };
    for (size_t i = 0; i < 3u; ++i) {
        uint32_t cand = candidates[i];
        if (cand < 512u || cand > 4096u || cand > out_cap || dev_size < (uint64_t)cand) {
            continue;
        }
        bool dup = false;
        for (size_t j = 0; j < i; ++j) {
            if (candidates[j] == cand) {
                dup = true;
                break;
            }
        }
        if (dup) {
            continue;
        }

        uint64_t off = dev_size - (uint64_t)cand;
        ntfs_err_t err = ntfs_io_pread(io, out_raw, cand, off);
        if (err != NTFS_OK) {
            continue;
        }
        ntfs_boot_t parsed;
        if (ntfs_boot_parse(out_raw, cand, dev_size, &parsed) == NTFS_OK) {
            /* If the volume's sector size is larger than cand, re-read full sector if possible. */
            if (parsed.bytes_per_sector > cand && parsed.bytes_per_sector <= out_cap &&
                parsed.backup_boot_offset + parsed.bytes_per_sector <= dev_size) {
                err = ntfs_io_pread(io, out_raw, parsed.bytes_per_sector,
                                    parsed.backup_boot_offset);
                if (err != NTFS_OK) {
                    continue;
                }
            }
            *out_boot = parsed;
            return NTFS_OK;
        }
    }
    return NTFS_ERR_BAD_BOOT;
}

ntfs_err_t ntfs_boot_read(ntfs_io_t *io, bool allow_backup_fallback,
                          ntfs_boot_t *out, bool *out_used_backup) {
    if (io == NULL || out == NULL) {
        return NTFS_ERR_INVAL;
    }
    if (out_used_backup != NULL) {
        *out_used_backup = false;
    }

    uint64_t dev_size = 0;
    uint32_t dev_sec = 512u;
    ntfs_err_t err = ntfs_io_size(io, &dev_size);
    if (err != NTFS_OK) {
        return err;
    }
    err = ntfs_io_sector_size(io, &dev_sec);
    if (err != NTFS_OK) {
        return err;
    }
    if (dev_size < NTFS_BOOT_SECTOR_MIN_SIZE) {
        return NTFS_ERR_BAD_BOOT;
    }

    uint8_t raw[4096];
    size_t read_len = (dev_sec >= 512u && dev_sec <= sizeof(raw)) ? dev_sec : 512u;
    if ((uint64_t)read_len > dev_size) {
        read_len = NTFS_BOOT_SECTOR_MIN_SIZE;
    }

    err = ntfs_io_pread(io, raw, read_len, 0);
    if (err == NTFS_OK) {
        err = ntfs_boot_parse(raw, read_len, dev_size, out);
        if (err == NTFS_OK) {
            return NTFS_OK;
        }
    }

    if (!allow_backup_fallback) {
        return (err == NTFS_OK) ? NTFS_ERR_BAD_BOOT : err;
    }

    err = read_backup_boot_sector(io, dev_size, dev_sec, raw, sizeof(raw), out);
    if (err == NTFS_OK && out_used_backup != NULL) {
        *out_used_backup = true;
    }
    return err;
}

ntfs_err_t ntfs_boot_serialize(const ntfs_boot_t *boot, uint8_t *buf, size_t len) {
    if (boot == NULL || buf == NULL || len < NTFS_BOOT_SECTOR_MIN_SIZE) {
        return NTFS_ERR_INVAL;
    }

    /* Preserve existing jump instruction if present, else write standard x86 jump */
    if (buf[0] == 0u && buf[1] == 0u && buf[2] == 0u) {
        buf[0] = 0xEBu;
        buf[1] = 0x52u;
        buf[2] = 0x90u;
    }

    memcpy(buf + 0x03, NTFS_BOOT_OEM_ID, 8);
    ntfs_put_le16(buf + 0x0B, boot->bytes_per_sector);

    uint8_t raw_spc = boot->raw_sectors_per_cluster;
    if (raw_spc == 0u && boot->sectors_per_cluster > 0u &&
        NTFS_IS_POW2(boot->sectors_per_cluster)) {
        if (boot->sectors_per_cluster <= 128u) {
            raw_spc = (uint8_t)boot->sectors_per_cluster;
        } else {
            uint32_t shift = log2_pow2_u32(boot->sectors_per_cluster);
            if (shift > 12u) {
                return NTFS_ERR_INVAL;
            }
            raw_spc = (uint8_t)(256u - shift);
        }
    }
    buf[0x0D] = raw_spc;

    ntfs_put_le16(buf + 0x0E, 0u);
    buf[0x10] = 0u;
    buf[0x11] = 0u;
    buf[0x12] = 0u;
    ntfs_put_le16(buf + 0x13, 0u);
    buf[0x15] = (boot->media_descriptor != 0u) ? boot->media_descriptor : 0xF8u;
    ntfs_put_le16(buf + 0x16, 0u);
    ntfs_put_le32(buf + 0x20, 0u);
    ntfs_put_le64(buf + 0x28, boot->total_sectors);
    ntfs_put_le64(buf + 0x30, boot->mft_lcn);
    ntfs_put_le64(buf + 0x38, boot->mftmirr_lcn);
    buf[0x40] = (uint8_t)boot->clusters_per_mft_record;
    buf[0x41] = 0u;
    buf[0x42] = 0u;
    buf[0x43] = 0u;
    buf[0x44] = (uint8_t)boot->clusters_per_index_block;
    buf[0x45] = 0u;
    buf[0x46] = 0u;
    buf[0x47] = 0u;
    ntfs_put_le64(buf + 0x48, boot->volume_serial_number);
    ntfs_put_le32(buf + 0x50, 0u);
    ntfs_put_le16(buf + 0x1FE, NTFS_BOOT_SIGNATURE);

    ntfs_boot_t check;
    return ntfs_boot_parse(buf, len, 0u, &check);
}

ntfs_err_t ntfs_boot_repair_primary(ntfs_io_t *io, ntfs_boot_t *out) {
    if (io == NULL) {
        return NTFS_ERR_INVAL;
    }
    if (io->read_only) {
        return NTFS_ERR_ROFS;
    }

    uint64_t dev_size = 0;
    uint32_t dev_sec = 512u;
    ntfs_err_t err = ntfs_io_size(io, &dev_size);
    if (err != NTFS_OK) {
        return err;
    }
    err = ntfs_io_sector_size(io, &dev_sec);
    if (err != NTFS_OK) {
        return err;
    }

    uint8_t raw[4096];
    memset(raw, 0, sizeof(raw));
    ntfs_boot_t parsed;
    err = read_backup_boot_sector(io, dev_size, dev_sec, raw, sizeof(raw), &parsed);
    if (err != NTFS_OK) {
        return err;
    }

    err = ntfs_io_pwrite(io, raw, parsed.bytes_per_sector, 0u);
    if (err != NTFS_OK) {
        return err;
    }
    err = ntfs_io_sync(io);
    if (err != NTFS_OK) {
        return err;
    }

    if (out != NULL) {
        *out = parsed;
    }
    return NTFS_OK;
}

ntfs_err_t ntfs_boot_sync_backup(ntfs_io_t *io, const ntfs_boot_t *boot) {
    if (io == NULL || boot == NULL) {
        return NTFS_ERR_INVAL;
    }
    if (io->read_only) {
        return NTFS_ERR_ROFS;
    }
    if (boot->bytes_per_sector < 512u || boot->bytes_per_sector > 4096u) {
        return NTFS_ERR_INVAL;
    }

    uint64_t dev_size = 0;
    ntfs_err_t err = ntfs_io_size(io, &dev_size);
    if (err != NTFS_OK) {
        return err;
    }

    uint8_t raw[4096];
    err = ntfs_io_pread(io, raw, boot->bytes_per_sector, 0u);
    if (err != NTFS_OK) {
        return err;
    }

    ntfs_boot_t check;
    err = ntfs_boot_parse(raw, boot->bytes_per_sector, dev_size, &check);
    if (err != NTFS_OK) {
        return err;
    }

    err = ntfs_io_pwrite(io, raw, check.bytes_per_sector, check.backup_boot_offset);
    if (err != NTFS_OK) {
        return err;
    }
    return ntfs_io_sync(io);
}
