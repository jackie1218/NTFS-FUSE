#include "test_img.h"

#include "ntfs/alloc.h"
#include "ntfs/attr.h"
#include "ntfs/boot.h"
#include "ntfs/endian.h"
#include "ntfs/index.h"
#include "ntfs/mft.h"
#include "ntfs/name.h"
#include "ntfs/ops.h"
#include "ntfs/runlist.h"
#include "ntfs/usa.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

static int8_t encode_bpb_size(uint32_t bytes, uint32_t cluster_size) {
    if (bytes >= cluster_size && (bytes % cluster_size) == 0) {
        uint32_t q = bytes / cluster_size;
        if (q <= 127u) {
            return (int8_t)q;
        }
    }
    /* Negative power-of-two encoding: bytes == 2^(-val) */
    uint32_t shift = 0;
    uint32_t v = bytes;
    while (v > 1u) {
        v >>= 1u;
        shift++;
    }
    return (int8_t)(-(int)shift);
}

void test_img_make_synthetic_boot(uint8_t buf[512], uint32_t sector_size,
                                  uint32_t cluster_size, uint64_t total_sectors,
                                  uint64_t mft_lcn, uint64_t mftmirr_lcn,
                                  uint32_t frs_size, uint32_t indx_size) {
    memset(buf, 0, 512);
    /* Jump instruction */
    buf[0] = 0xEBu;
    buf[1] = 0x52u;
    buf[2] = 0x90u;
    /* OEM ID */
    memcpy(buf + 3, "NTFS    ", 8);
    /* Bytes per sector */
    ntfs_put_le16(buf + 0x0B, (uint16_t)sector_size);
    /* Sectors per cluster */
    uint32_t spc = cluster_size / sector_size;
    if (spc <= 128u) {
        buf[0x0D] = (uint8_t)spc;
    } else {
        uint32_t shift = 0;
        uint32_t v = spc;
        while (v > 1u) {
            v >>= 1u;
            shift++;
        }
        buf[0x0D] = (uint8_t)(256u - shift);
    }
    /* Media descriptor */
    buf[0x15] = 0xF8u;
    /* Sectors per track / heads (informational) */
    ntfs_put_le16(buf + 0x18, 63u);
    ntfs_put_le16(buf + 0x1A, 255u);
    /* Total sectors */
    ntfs_put_le64(buf + 0x28, total_sectors);
    /* MFT & MFTMirr LCN */
    ntfs_put_le64(buf + 0x30, mft_lcn);
    ntfs_put_le64(buf + 0x38, mftmirr_lcn);
    /* Clusters per MFT record & index block */
    buf[0x40] = (uint8_t)encode_bpb_size(frs_size, cluster_size);
    buf[0x44] = (uint8_t)encode_bpb_size(indx_size, cluster_size);
    /* Volume serial number */
    ntfs_put_le64(buf + 0x48, 0x123456789ABCDEF0ULL);
    /* Signature */
    buf[510] = 0x55u;
    buf[511] = 0xAAu;
}

ntfs_err_t test_img_create(const char *path_or_null, uint64_t size_mb,
                           uint32_t cluster_size, uint32_t sector_size,
                           const char *label, test_img_t *out) {
    if (!out) {
        return NTFS_ERR_INVAL;
    }
    memset(out, 0, sizeof(*out));
    if (size_mb == 0) {
        size_mb = 16;
    }
    if (cluster_size == 0) {
        cluster_size = 4096;
    }
    if (sector_size == 0) {
        sector_size = 512;
    }

    int fd = -1;
    if (path_or_null && path_or_null[0] != '\0') {
        snprintf(out->path, sizeof(out->path), "%s", path_or_null);
        out->auto_unlink = false;
        fd = open(out->path, O_RDWR | O_CREAT | O_TRUNC, 0600);
    } else {
        snprintf(out->path, sizeof(out->path), "/tmp/ntfs_test_XXXXXX");
        fd = mkstemp(out->path);
        out->auto_unlink = true;
    }
    if (fd < 0) {
        return -errno;
    }

    uint64_t total_bytes = size_mb * 1024ULL * 1024ULL;
    if (ftruncate(fd, (off_t)total_bytes) != 0) {
        int e = errno;
        close(fd);
        if (out->auto_unlink) {
            unlink(out->path);
        }
        return -e;
    }
    close(fd);

    char cmd[1024];
    const char *vol_label = (label && label[0] != '\0') ? label : "NTFS_TEST";
    int n = snprintf(cmd, sizeof(cmd),
                     "mkntfs -F -f -Q -c %u -s %u -L '%s' '%s' >/dev/null 2>&1",
                     cluster_size, sector_size, vol_label, out->path);
    if (n < 0 || (size_t)n >= sizeof(cmd)) {
        if (out->auto_unlink) {
            unlink(out->path);
        }
        return NTFS_ERR_NAMETOOLONG;
    }

    int rc = system(cmd);
    if (rc == -1 || !WIFEXITED(rc) || WEXITSTATUS(rc) != 0) {
        if (out->auto_unlink) {
            unlink(out->path);
        }
        return NTFS_ERR_IO;
    }

    out->size_bytes = total_bytes;
    out->cluster_size = cluster_size;
    out->sector_size = sector_size;
    return NTFS_OK;
}

void test_img_destroy(test_img_t *img) {
    if (!img) {
        return;
    }
    if (img->auto_unlink && img->path[0] != '\0') {
        unlink(img->path);
        img->path[0] = '\0';
    }
}

ntfs_err_t test_img_raw_pread(const char *path, void *buf, size_t len, uint64_t offset) {
    if (!path || !buf) {
        return NTFS_ERR_INVAL;
    }
    int fd = open(path, O_RDONLY);
    if (fd < 0) {
        return -errno;
    }
    uint8_t *p = (uint8_t *)buf;
    size_t done = 0;
    while (done < len) {
        ssize_t r = pread(fd, p + done, len - done, (off_t)(offset + done));
        if (r < 0) {
            if (errno == EINTR) {
                continue;
            }
            int e = errno;
            close(fd);
            return -e;
        }
        if (r == 0) {
            close(fd);
            return NTFS_ERR_IO;
        }
        done += (size_t)r;
    }
    close(fd);
    return NTFS_OK;
}

ntfs_err_t test_img_raw_pwrite(const char *path, const void *buf, size_t len, uint64_t offset) {
    if (!path || !buf) {
        return NTFS_ERR_INVAL;
    }
    int fd = open(path, O_RDWR);
    if (fd < 0) {
        return -errno;
    }
    const uint8_t *p = (const uint8_t *)buf;
    size_t done = 0;
    while (done < len) {
        ssize_t w = pwrite(fd, p + done, len - done, (off_t)(offset + done));
        if (w < 0) {
            if (errno == EINTR) {
                continue;
            }
            int e = errno;
            close(fd);
            return -e;
        }
        done += (size_t)w;
    }
    (void)fsync(fd);
    close(fd);
    return NTFS_OK;
}

ntfs_err_t test_img_hash_file(const char *path, uint64_t *out_hash) {
    if (!path || !out_hash) {
        return NTFS_ERR_INVAL;
    }
    int fd = open(path, O_RDONLY);
    if (fd < 0) {
        return -errno;
    }
    uint64_t h = 14695981039346656037ULL;
    uint8_t buf[65536];
    for (;;) {
        ssize_t r = read(fd, buf, sizeof(buf));
        if (r < 0) {
            if (errno == EINTR) {
                continue;
            }
            int e = errno;
            close(fd);
            return -e;
        }
        if (r == 0) {
            break;
        }
        for (ssize_t i = 0; i < r; ++i) {
            h ^= (uint64_t)buf[i];
            h *= 1099511628211ULL;
        }
    }
    close(fd);
    *out_hash = h;
    return NTFS_OK;
}

/* ==========================================================================
 * Corruption Injectors
 * ========================================================================== */

static ntfs_err_t open_raw_vol(const char *path, ntfs_volume_t **out_vol) {
    ntfs_mount_opts_t opts;
    ntfs_mount_opts_default(&opts);
    opts.skip_journal = true;
    opts.recover = false;
    opts.allow_dirty_ro = true;
    return ntfs_volume_open(path, &opts, out_vol);
}

static ntfs_err_t mft_disk_offset(ntfs_volume_t *vol, ntfs_mft_no_t mft_no,
                                  uint64_t *out_off) {
    uint64_t byte_in_mft = mft_no * (uint64_t)vol->boot.mft_record_size;
    ntfs_vcn_t vcn = (ntfs_vcn_t)(byte_in_mft >> vol->boot.cluster_shift);
    uint64_t in_cluster = byte_in_mft & ((uint64_t)vol->boot.bytes_per_cluster - 1u);
    ntfs_lcn_t lcn = NTFS_LCN_HOLE;
    uint64_t contig = 0;
    ntfs_err_t err = ntfs_runlist_vcn_to_lcn(&vol->mft_runlist, vcn, &lcn, &contig);
    if (err != NTFS_OK) {
        return err;
    }
    if (lcn == NTFS_LCN_HOLE) {
        return NTFS_ERR_CORRUPT;
    }
    *out_off = ((uint64_t)lcn << vol->boot.cluster_shift) + in_cluster;
    return NTFS_OK;
}

ntfs_err_t test_corrupt_primary_boot(const char *path) {
    uint8_t zeros[512];
    memset(zeros, 0xDE, sizeof(zeros));
    return test_img_raw_pwrite(path, zeros, sizeof(zeros), 0);
}

ntfs_err_t test_corrupt_mftmirr(const char *path) {
    ntfs_io_t *io = NULL;
    ntfs_err_t err = ntfs_io_open_posix(path, NTFS_IO_RDWR, &io);
    if (err != NTFS_OK) {
        return err;
    }
    ntfs_boot_t boot;
    bool used_backup = false;
    err = ntfs_boot_read(io, false, &boot, &used_backup);
    if (err != NTFS_OK) {
        ntfs_io_close(io);
        return err;
    }
    uint64_t mirr_off = boot.mftmirr_lcn * (uint64_t)boot.bytes_per_cluster;
    uint8_t junk[512];
    memset(junk, 0xAA, sizeof(junk));
    err = ntfs_io_pwrite(io, junk, sizeof(junk), mirr_off);
    if (err == NTFS_OK) {
        err = ntfs_io_sync(io);
    }
    ntfs_io_close(io);
    return err;
}

ntfs_err_t test_corrupt_mft_usa(const char *path, ntfs_mft_no_t mft_no) {
    ntfs_volume_t *vol = NULL;
    ntfs_err_t err = open_raw_vol(path, &vol);
    if (err != NTFS_OK) {
        return err;
    }
    uint64_t off = 0;
    err = mft_disk_offset(vol, mft_no, &off);
    uint32_t frs_size = vol->boot.mft_record_size;
    (void)ntfs_volume_close(vol);
    if (err != NTFS_OK) {
        return err;
    }

    uint8_t tail[2];
    uint64_t tail_off = off + (frs_size >= 1024u ? 1022u : 510u);
    err = test_img_raw_pread(path, tail, sizeof(tail), tail_off);
    if (err != NTFS_OK) {
        return err;
    }
    tail[0] ^= 0xFFu;
    tail[1] ^= 0xFFu;
    return test_img_raw_pwrite(path, tail, sizeof(tail), tail_off);
}

ntfs_err_t test_corrupt_crosslink(const char *path, ntfs_mft_no_t mft_a,
                                  ntfs_mft_no_t mft_b) {
    ntfs_volume_t *vol = NULL;
    ntfs_err_t err = open_raw_vol(path, &vol);
    if (err != NTFS_OK) {
        return err;
    }

    uint32_t frs_size = vol->boot.mft_record_size;
    uint8_t *frs_a = (uint8_t *)malloc(frs_size);
    uint8_t *frs_b = (uint8_t *)malloc(frs_size);
    if (!frs_a || !frs_b) {
        free(frs_a);
        free(frs_b);
        (void)ntfs_volume_close(vol);
        return NTFS_ERR_NOMEM;
    }

    err = ntfs_mft_read_record(vol, mft_a, frs_a);
    if (err == NTFS_OK) {
        err = ntfs_mft_read_record(vol, mft_b, frs_b);
    }
    if (err != NTFS_OK) {
        free(frs_a);
        free(frs_b);
        (void)ntfs_volume_close(vol);
        return err;
    }

    ntfs_attr_hdr_t hdr_a, hdr_b;
    size_t off_a = 0, off_b = 0;
    err = ntfs_frs_find_attr(frs_a, frs_size, NTFS_AT_DATA, NULL, 0, &hdr_a, &off_a);
    if (err == NTFS_OK) {
        err = ntfs_frs_find_attr(frs_b, frs_size, NTFS_AT_DATA, NULL, 0, &hdr_b, &off_b);
    }
    if (err != NTFS_OK || !hdr_a.non_resident || !hdr_b.non_resident) {
        free(frs_a);
        free(frs_b);
        (void)ntfs_volume_close(vol);
        return NTFS_ERR_INVAL;
    }

    /* Decode file A's runlist to grab its first LCN, and rewrite file B's runlist to point to it. */
    ntfs_runlist_t rl_a, rl_b;
    ntfs_runlist_init(&rl_a);
    ntfs_runlist_init(&rl_b);
    err = ntfs_runlist_decode(frs_a + off_a + hdr_a.mapping_pairs_offset,
                              hdr_a.length - hdr_a.mapping_pairs_offset,
                              hdr_a.lowest_vcn, vol->boot.total_clusters, &rl_a);
    if (err == NTFS_OK) {
        err = ntfs_runlist_decode(frs_b + off_b + hdr_b.mapping_pairs_offset,
                                  hdr_b.length - hdr_b.mapping_pairs_offset,
                                  hdr_b.lowest_vcn, vol->boot.total_clusters, &rl_b);
    }
    if (err != NTFS_OK || rl_a.count == 0 || rl_b.count == 0 ||
        rl_a.runs[0].lcn == NTFS_LCN_HOLE) {
        ntfs_runlist_free(&rl_a);
        ntfs_runlist_free(&rl_b);
        free(frs_a);
        free(frs_b);
        (void)ntfs_volume_close(vol);
        return NTFS_ERR_INVAL;
    }

    /*
     * Cross-link ONLY VCN 0 (1 cluster) of file B to file A's first LCN, while
     * keeping VCN 1.. of file B pointing to its own original clusters so file B's
     * non-shared clusters retain their original payload ('B' = 0x42).
     */
    ntfs_runlist_t new_rl_b;
    ntfs_runlist_init(&new_rl_b);
    err = ntfs_runlist_append(&new_rl_b, rl_b.runs[0].vcn, rl_a.runs[0].lcn, 1);
    if (err == NTFS_OK && rl_b.runs[0].len > 1) {
        err = ntfs_runlist_append(&new_rl_b,
                                  rl_b.runs[0].vcn + 1,
                                  rl_b.runs[0].lcn + 1,
                                  rl_b.runs[0].len - 1);
    }
    for (size_t i = 1; err == NTFS_OK && i < rl_b.count; ++i) {
        err = ntfs_runlist_append(&new_rl_b, rl_b.runs[i].vcn,
                                  rl_b.runs[i].lcn, rl_b.runs[i].len);
    }

    uint8_t mp_buf[128];
    size_t mp_len = 0;
    if (err == NTFS_OK) {
        err = ntfs_runlist_encode(&new_rl_b, 0, new_rl_b.count, mp_buf, sizeof(mp_buf), &mp_len);
    }
    size_t avail_mp = hdr_b.length - hdr_b.mapping_pairs_offset;
    if (err == NTFS_OK && mp_len > avail_mp) {
        size_t need_mp = NTFS_ALIGN8(mp_len);
        size_t delta = need_mp - avail_mp;
        ntfs_mft_hdr_t mft_hb;
        err = ntfs_mft_parse_hdr(frs_b, frs_size, &mft_hb);
        if (err == NTFS_OK && mft_hb.bytes_in_use + delta <= frs_size) {
            size_t tail_off = off_b + hdr_b.length;
            size_t tail_len = mft_hb.bytes_in_use - tail_off;
            memmove(frs_b + tail_off + delta, frs_b + tail_off, tail_len);
            hdr_b.length += (uint32_t)delta;
            ntfs_put_le32(frs_b + off_b + 4u, hdr_b.length);
            mft_hb.bytes_in_use += (uint32_t)delta;
            err = ntfs_mft_write_hdr(frs_b, frs_size, &mft_hb);
            avail_mp = need_mp;
        } else if (err == NTFS_OK) {
            err = NTFS_ERR_NOSPC;
        }
    }
    if (err == NTFS_OK) {
        memset(frs_b + off_b + hdr_b.mapping_pairs_offset, 0, avail_mp);
        memcpy(frs_b + off_b + hdr_b.mapping_pairs_offset, mp_buf, mp_len);
        err = ntfs_mft_write_record(vol, mft_b, frs_b);
    }

    ntfs_runlist_free(&new_rl_b);

    ntfs_runlist_free(&rl_a);
    ntfs_runlist_free(&rl_b);
    free(frs_a);
    free(frs_b);
    ntfs_err_t cerr = ntfs_volume_close(vol);
    return (err != NTFS_OK) ? err : cerr;
}

ntfs_err_t test_corrupt_dir_i30(const char *path, ntfs_mft_no_t dir_mft_no) {
    ntfs_volume_t *vol = NULL;
    ntfs_err_t err = open_raw_vol(path, &vol);
    if (err != NTFS_OK) {
        return err;
    }

    uint32_t frs_size = vol->boot.mft_record_size;
    uint8_t *frs = (uint8_t *)malloc(frs_size);
    if (!frs) {
        (void)ntfs_volume_close(vol);
        return NTFS_ERR_NOMEM;
    }

    err = ntfs_mft_read_record(vol, dir_mft_no, frs);
    if (err == NTFS_OK) {
        static const uint8_t i30_name[8] = { '$', 0, 'I', 0, '3', 0, '0', 0 };
        ntfs_attr_hdr_t hdr;
        size_t off = 0;
        err = ntfs_frs_find_attr(frs, frs_size, NTFS_AT_INDEX_ROOT, i30_name, 4, &hdr, &off);
        if (err == NTFS_OK && !hdr.non_resident && hdr.value_length >= 32u) {
            /* Corrupt the first entry's indexed_file MFT ref & key length inside $INDEX_ROOT */
            uint8_t *ir = frs + off + hdr.value_offset;
            uint32_t entries_off = ntfs_le32(ir + 16);
            if (16u + entries_off + 16u <= hdr.value_length) {
                /* Corrupt indexed_file to an out-of-bounds MFT number and bad collation */
                ntfs_put_le64(ir + 16u + entries_off, 0x0001000000FFFFFFULL);
                err = ntfs_mft_write_record(vol, dir_mft_no, frs);
            } else {
                err = NTFS_ERR_CORRUPT;
            }
        }
    }

    free(frs);
    ntfs_err_t cerr = ntfs_volume_close(vol);
    return (err != NTFS_OK) ? err : cerr;
}

ntfs_err_t test_corrupt_dir_cycle(const char *path, ntfs_mft_no_t dir_a,
                                  ntfs_mft_no_t dir_b) {
    ntfs_volume_t *vol = NULL;
    ntfs_err_t err = open_raw_vol(path, &vol);
    if (err != NTFS_OK) {
        return err;
    }

    uint32_t frs_size = vol->boot.mft_record_size;
    uint8_t *frs_a = (uint8_t *)malloc(frs_size);
    uint8_t *frs_b = (uint8_t *)malloc(frs_size);
    if (!frs_a || !frs_b) {
        free(frs_a);
        free(frs_b);
        (void)ntfs_volume_close(vol);
        return NTFS_ERR_NOMEM;
    }

    err = ntfs_mft_read_record(vol, dir_a, frs_a);
    if (err == NTFS_OK) {
        err = ntfs_mft_read_record(vol, dir_b, frs_b);
    }
    if (err == NTFS_OK) {
        ntfs_mft_hdr_t ha, hb;
        err = ntfs_mft_parse_hdr(frs_a, frs_size, &ha);
        if (err == NTFS_OK) {
            err = ntfs_mft_parse_hdr(frs_b, frs_size, &hb);
        }
        ntfs_attr_hdr_t fn_hdr;
        size_t fn_off = 0;
        if (err == NTFS_OK) {
            err = ntfs_frs_find_attr(frs_a, frs_size, NTFS_AT_FILE_NAME, NULL, 0, &fn_hdr, &fn_off);
        }
        if (err == NTFS_OK && !fn_hdr.non_resident && fn_hdr.value_length >= 66u) {
            ntfs_file_name_t fn_a;
            err = ntfs_file_name_parse(frs_a + fn_off + fn_hdr.value_offset, fn_hdr.value_length, &fn_a);
            if (err == NTFS_OK) {
                /* Remove dir_a from root (MFT #5) and re-parent dir_a under dir_b! */
                (void)ntfs_dir_delete(vol, NTFS_MFT_ROOT, fn_a.name_utf16le, fn_a.name_len, false);
                ntfs_mft_ref_t ref_b = NTFS_MAKE_MFT_REF(dir_b, hb.sequence_number);
                ntfs_mft_ref_t ref_a = NTFS_MAKE_MFT_REF(dir_a, ha.sequence_number);
                fn_a.parent_dir = ref_b;
                ntfs_put_le64(frs_a + fn_off + fn_hdr.value_offset, ref_b);
                err = ntfs_mft_write_record(vol, dir_a, frs_a);
                if (err == NTFS_OK) {
                    err = ntfs_dir_insert(vol, dir_b, ref_a, &fn_a, false);
                }
            }
        }
    }

    free(frs_a);
    free(frs_b);
    ntfs_err_t cerr = ntfs_volume_close(vol);
    return (err != NTFS_OK) ? err : cerr;
}

ntfs_err_t test_corrupt_orphan_file(const char *path, ntfs_mft_no_t parent_dir,
                                    const char *filename) {
    ntfs_volume_t *vol = NULL;
    ntfs_err_t err = open_raw_vol(path, &vol);
    if (err != NTFS_OK) {
        return err;
    }

    uint8_t name_u16[512];
    size_t name_chars = 0;
    err = ntfs_utf8_to_utf16le(filename, strlen(filename), name_u16, 255, &name_chars);
    if (err == NTFS_OK) {
        /* Delete only from directory $I30 index, leaving the MFT record IN_USE and intact. */
        err = ntfs_dir_delete(vol, parent_dir, name_u16, name_chars, false);
    }
    ntfs_err_t cerr = ntfs_volume_close(vol);
    return (err != NTFS_OK) ? err : cerr;
}

ntfs_err_t test_corrupt_secure(const char *path, ntfs_mft_no_t target_mft_no) {
    ntfs_volume_t *vol = NULL;
    ntfs_err_t err = open_raw_vol(path, &vol);
    if (err != NTFS_OK) {
        return err;
    }

    uint32_t frs_size = vol->boot.mft_record_size;
    uint8_t *frs = (uint8_t *)malloc(frs_size);
    if (!frs) {
        (void)ntfs_volume_close(vol);
        return NTFS_ERR_NOMEM;
    }

    err = ntfs_mft_read_record(vol, target_mft_no, frs);
    if (err == NTFS_OK) {
        ntfs_attr_hdr_t hdr;
        size_t off = 0;
        err = ntfs_frs_find_attr(frs, frs_size, NTFS_AT_STANDARD_INFORMATION, NULL, 0, &hdr, &off);
        if (err == NTFS_OK && !hdr.non_resident && hdr.value_length >= 72u) {
            /* Write an invalid/non-existent security_id at offset 0x34 in $STANDARD_INFORMATION */
            ntfs_put_le32(frs + off + hdr.value_offset + 0x34u, 0x00DEAD99u);
            err = ntfs_mft_write_record(vol, target_mft_no, frs);
        }
    }

    free(frs);
    ntfs_err_t cerr = ntfs_volume_close(vol);
    return (err != NTFS_OK) ? err : cerr;
}

ntfs_err_t test_corrupt_bitmap(const char *path, ntfs_lcn_t free_lcn_to_mark_used,
                               ntfs_lcn_t used_lcn_to_mark_free) {
    ntfs_volume_t *vol = NULL;
    ntfs_err_t err = open_raw_vol(path, &vol);
    if (err != NTFS_OK) {
        return err;
    }

    if (free_lcn_to_mark_used >= 0 && vol->alloc) {
        err = ntfs_bitmap_mark_range(vol->alloc, free_lcn_to_mark_used, 4, true);
    }
    if (err == NTFS_OK && used_lcn_to_mark_free >= 0 && vol->alloc) {
        err = ntfs_bitmap_mark_range(vol->alloc, used_lcn_to_mark_free, 1, false);
    }
    if (err == NTFS_OK && vol->alloc) {
        err = ntfs_alloc_flush(vol->alloc);
    }

    ntfs_err_t cerr = ntfs_volume_close(vol);
    return (err != NTFS_OK) ? err : cerr;
}

ntfs_err_t test_corrupt_mark_dirty(const char *path) {
    ntfs_volume_t *vol = NULL;
    ntfs_err_t err = open_raw_vol(path, &vol);
    if (err != NTFS_OK) {
        return err;
    }
    err = ntfs_volume_mark_dirty(vol, true);
    /* Close IO directly without clean unmount clearing dirty bit */
    if (vol->alloc) {
        (void)ntfs_alloc_flush(vol->alloc);
    }
    if (vol->mft_cache) {
        (void)ntfs_mft_cache_flush_all(vol->mft_cache);
    }
    (void)ntfs_io_sync(vol->io);
    /* Re-mark dirty right before closing so ntfs_volume_close doesn't clear it:
     * Actually ntfs_volume_close clears dirty bit on RW close! So set read_only=true
     * before closing so ntfs_volume_close frees resources without touching disk. */
    vol->opts.read_only = true;
    (void)ntfs_volume_close(vol);
    return err;
}
