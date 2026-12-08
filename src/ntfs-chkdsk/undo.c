#define _POSIX_C_SOURCE 200809L

#include "chkdsk.h"

#include <errno.h>
#include <fcntl.h>
#include <libgen.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#define UNDO_MAGIC_HDR    "NTFSCKUD"
#define UNDO_MAGIC_FTR    "NTFSCKDN"
#define UNDO_VERSION      1u
#define UNDO_HDR_SIZE     48u
#define UNDO_REC_HDR_SIZE 16u
#define UNDO_FTR_SIZE     20u

struct chkdsk_undo {
    int      fd;
    uint64_t record_count;
    bool     finalized;
};

typedef struct undo_io_priv {
    ntfs_io_t     *base;
    chkdsk_undo_t *undo;
} undo_io_priv_t;

uint32_t chkdsk_crc32c(const void *data, size_t len) {
    const uint8_t *p = (const uint8_t *)data;
    uint32_t crc = 0xFFFFFFFFu;
    for (size_t i = 0; i < len; i++) {
        crc ^= (uint32_t)p[i];
        for (int b = 0; b < 8; b++) {
            uint32_t mask = (uint32_t)-(int32_t)(crc & 1u);
            crc = (crc >> 1) ^ (0x82F63B78u & mask);
        }
    }
    return ~crc;
}

static ntfs_err_t write_all_fd(int fd, const void *buf, size_t len) {
    const uint8_t *p = (const uint8_t *)buf;
    size_t off = 0;
    while (off < len) {
        ssize_t n = write(fd, p + off, len - off);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return NTFS_ERR_IO;
        }
        off += (size_t)n;
    }
    return NTFS_OK;
}

static ntfs_err_t pread_all_fd(int fd, void *buf, size_t len, uint64_t offset) {
    uint8_t *p = (uint8_t *)buf;
    size_t off = 0;
    while (off < len) {
        ssize_t n = pread(fd, p + off, len - off, (off_t)(offset + off));
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return NTFS_ERR_IO;
        }
        if (n == 0) {
            return NTFS_ERR_CORRUPT;
        }
        off += (size_t)n;
    }
    return NTFS_OK;
}

static ntfs_err_t pwrite_all_fd(int fd, const void *buf, size_t len, uint64_t offset) {
    const uint8_t *p = (const uint8_t *)buf;
    size_t off = 0;
    while (off < len) {
        ssize_t n = pwrite(fd, p + off, len - off, (off_t)(offset + off));
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return NTFS_ERR_IO;
        }
        off += (size_t)n;
    }
    return NTFS_OK;
}

ntfs_err_t chkdsk_undo_create(const char *undo_path, const char *target_path,
                              const ntfs_boot_t *boot, chkdsk_undo_t **out_undo) {
    if (undo_path == NULL || target_path == NULL || boot == NULL || out_undo == NULL) {
        return NTFS_ERR_INVAL;
    }

    struct stat st_target;
    if (stat(target_path, &st_target) != 0) {
        return NTFS_ERR_IO;
    }

    /* Check undo directory does not reside on the target block device */
    char *path_copy = strdup(undo_path);
    if (path_copy == NULL) {
        return NTFS_ERR_NOMEM;
    }
    char *dir = dirname(path_copy);
    struct stat st_dir;
    if (stat(dir, &st_dir) != 0) {
        free(path_copy);
        return NTFS_ERR_IO;
    }
    free(path_copy);

    if (S_ISBLK(st_target.st_mode) && st_dir.st_dev == st_target.st_rdev) {
        fprintf(stderr, "Error: Undo log '%s' must not reside on the target volume.\n", undo_path);
        return NTFS_ERR_INVAL;
    }

    struct stat st_existing;
    if (stat(undo_path, &st_existing) == 0 &&
        st_existing.st_dev == st_target.st_dev &&
        st_existing.st_ino == st_target.st_ino) {
        fprintf(stderr, "Error: Undo log '%s' cannot be the target image itself.\n", undo_path);
        return NTFS_ERR_INVAL;
    }

    int fd = open(undo_path, O_CREAT | O_TRUNC | O_RDWR, 0600);
    if (fd < 0) {
        fprintf(stderr, "Error: Failed to create undo log '%s': %s\n", undo_path, strerror(errno));
        return NTFS_ERR_IO;
    }

    uint8_t hdr[UNDO_HDR_SIZE];
    memset(hdr, 0, sizeof(hdr));
    memcpy(hdr, UNDO_MAGIC_HDR, 8);
    ntfs_put_le32(hdr + 8, UNDO_VERSION);
    ntfs_put_le32(hdr + 12, (uint32_t)boot->bytes_per_sector);
    ntfs_put_le32(hdr + 16, boot->bytes_per_cluster);
    ntfs_put_le64(hdr + 20, boot->volume_serial_number);
    ntfs_put_le64(hdr + 28, (uint64_t)time(NULL));
    ntfs_put_le64(hdr + 36, 0ULL);
    uint32_t crc = chkdsk_crc32c(hdr, 44);
    ntfs_put_le32(hdr + 44, crc);

    ntfs_err_t err = write_all_fd(fd, hdr, sizeof(hdr));
    if (err != NTFS_OK || fsync(fd) != 0) {
        close(fd);
        return NTFS_ERR_IO;
    }

    chkdsk_undo_t *u = (chkdsk_undo_t *)calloc(1, sizeof(*u));
    if (u == NULL) {
        close(fd);
        return NTFS_ERR_NOMEM;
    }
    u->fd = fd;
    u->record_count = 0;
    u->finalized = false;
    *out_undo = u;
    return NTFS_OK;
}

static ntfs_err_t undo_record_preimage(chkdsk_undo_t *undo, ntfs_io_t *base,
                                       uint64_t offset, size_t len) {
    if (len == 0) {
        return NTFS_OK;
    }
    if (len > UINT32_MAX) {
        return NTFS_ERR_INVAL;
    }

    uint8_t *orig = (uint8_t *)malloc(len);
    if (orig == NULL) {
        return NTFS_ERR_NOMEM;
    }

    ntfs_err_t err = ntfs_io_pread(base, orig, len, offset);
    if (err != NTFS_OK) {
        free(orig);
        return err;
    }

    off_t prev_end = lseek(undo->fd, 0, SEEK_END);
    if (prev_end < 0) {
        free(orig);
        return NTFS_ERR_IO;
    }

    uint8_t rec_hdr[UNDO_REC_HDR_SIZE];
    ntfs_put_le64(rec_hdr + 0, offset);
    ntfs_put_le32(rec_hdr + 8, (uint32_t)len);
    ntfs_put_le32(rec_hdr + 12, chkdsk_crc32c(orig, len));

    err = write_all_fd(undo->fd, rec_hdr, sizeof(rec_hdr));
    if (err == NTFS_OK) {
        err = write_all_fd(undo->fd, orig, len);
    }
    free(orig);

    if (err != NTFS_OK || fdatasync(undo->fd) != 0) {
        if (ftruncate(undo->fd, prev_end) != 0) {
            /* best-effort truncation on write failure */
        }
        (void)lseek(undo->fd, prev_end, SEEK_SET);
        return (err != NTFS_OK) ? err : NTFS_ERR_IO;
    }
    undo->record_count++;
    return NTFS_OK;
}

static ntfs_err_t undo_io_pread(ntfs_io_t *io, void *buf, size_t len, uint64_t offset) {
    undo_io_priv_t *p = (undo_io_priv_t *)io->priv;
    return ntfs_io_pread(p->base, buf, len, offset);
}

static ntfs_err_t undo_io_pwrite(ntfs_io_t *io, const void *buf, size_t len, uint64_t offset) {
    undo_io_priv_t *p = (undo_io_priv_t *)io->priv;
    ntfs_err_t err = undo_record_preimage(p->undo, p->base, offset, len);
    if (err != NTFS_OK) {
        return err;
    }
    return ntfs_io_pwrite(p->base, buf, len, offset);
}

static ntfs_err_t undo_io_sync(ntfs_io_t *io) {
    undo_io_priv_t *p = (undo_io_priv_t *)io->priv;
    if (p->undo != NULL && p->undo->fd >= 0) {
        (void)fsync(p->undo->fd);
    }
    return ntfs_io_sync(p->base);
}

static ntfs_err_t undo_io_discard(ntfs_io_t *io, uint64_t offset, uint64_t len) {
    NTFS_UNUSED(io);
    NTFS_UNUSED(offset);
    NTFS_UNUSED(len);
    /* Do not issue destructive discard while undo logging is active */
    return NTFS_OK;
}

static ntfs_err_t undo_io_get_size(ntfs_io_t *io, uint64_t *out_size) {
    undo_io_priv_t *p = (undo_io_priv_t *)io->priv;
    return ntfs_io_size(p->base, out_size);
}

static ntfs_err_t undo_io_get_sector_size(ntfs_io_t *io, uint32_t *out_sector_size) {
    undo_io_priv_t *p = (undo_io_priv_t *)io->priv;
    return ntfs_io_sector_size(p->base, out_sector_size);
}

static void undo_io_close(ntfs_io_t *io) {
    if (io == NULL) {
        return;
    }
    free(io->priv);
    free(io);
}

static const ntfs_io_ops_t k_undo_io_ops = {
    .pread           = undo_io_pread,
    .pwrite          = undo_io_pwrite,
    .sync            = undo_io_sync,
    .discard         = undo_io_discard,
    .get_size        = undo_io_get_size,
    .get_sector_size = undo_io_get_sector_size,
    .close           = undo_io_close
};

ntfs_err_t chkdsk_undo_wrap_io(ntfs_io_t *base_io, chkdsk_undo_t *undo,
                               ntfs_io_t **out_io) {
    if (base_io == NULL || undo == NULL || out_io == NULL) {
        return NTFS_ERR_INVAL;
    }
    ntfs_io_t *io = (ntfs_io_t *)calloc(1, sizeof(*io));
    undo_io_priv_t *priv = (undo_io_priv_t *)calloc(1, sizeof(*priv));
    if (io == NULL || priv == NULL) {
        free(io);
        free(priv);
        return NTFS_ERR_NOMEM;
    }
    priv->base = base_io;
    priv->undo = undo;
    io->ops = &k_undo_io_ops;
    io->priv = priv;
    io->read_only = base_io->read_only;
    *out_io = io;
    return NTFS_OK;
}

ntfs_err_t chkdsk_undo_finalize(chkdsk_undo_t *undo, int exit_code) {
    if (undo == NULL || undo->fd < 0 || undo->finalized) {
        return NTFS_OK;
    }
    uint8_t ftr[UNDO_FTR_SIZE];
    memcpy(ftr, UNDO_MAGIC_FTR, 8);
    ntfs_put_le64(ftr + 8, undo->record_count);
    ntfs_put_le32(ftr + 16, (uint32_t)exit_code);

    ntfs_err_t err = write_all_fd(undo->fd, ftr, sizeof(ftr));
    if (err == NTFS_OK && fsync(undo->fd) != 0) {
        err = NTFS_ERR_IO;
    }
    undo->finalized = true;
    return err;
}

void chkdsk_undo_destroy(chkdsk_undo_t *undo) {
    if (undo == NULL) {
        return;
    }
    if (undo->fd >= 0) {
        close(undo->fd);
    }
    free(undo);
}

typedef struct undo_rec_index {
    uint64_t log_data_off;
    uint64_t target_off;
    uint32_t length;
    uint32_t crc32c;
} undo_rec_index_t;

int chkdsk_undo_rollback(const char *undo_path, const char *target_path) {
    int ufd = open(undo_path, O_RDONLY);
    if (ufd < 0) {
        fprintf(stderr, "Error: Cannot open undo log '%s': %s\n", undo_path, strerror(errno));
        return CHKDSK_EXIT_COULD_NOT_CHK;
    }

    struct stat st_undo;
    if (fstat(ufd, &st_undo) != 0 || st_undo.st_size < (off_t)UNDO_HDR_SIZE) {
        fprintf(stderr, "Error: Undo log '%s' is truncated or unreadable.\n", undo_path);
        close(ufd);
        return CHKDSK_EXIT_COULD_NOT_CHK;
    }
    uint64_t file_size = (uint64_t)st_undo.st_size;

    uint8_t hdr[UNDO_HDR_SIZE];
    if (pread_all_fd(ufd, hdr, sizeof(hdr), 0) != NTFS_OK) {
        fprintf(stderr, "Error: Failed to read undo log header.\n");
        close(ufd);
        return CHKDSK_EXIT_COULD_NOT_CHK;
    }
    if (memcmp(hdr, UNDO_MAGIC_HDR, 8) != 0) {
        fprintf(stderr, "Error: Invalid undo log magic.\n");
        close(ufd);
        return CHKDSK_EXIT_COULD_NOT_CHK;
    }
    uint32_t ver = ntfs_le32(hdr + 8);
    uint64_t undo_serial = ntfs_le64(hdr + 20);
    uint32_t stored_crc = ntfs_le32(hdr + 44);
    if (ver != UNDO_VERSION || stored_crc != chkdsk_crc32c(hdr, 44)) {
        fprintf(stderr, "Error: Undo log header version or CRC32C mismatch.\n");
        close(ufd);
        return CHKDSK_EXIT_COULD_NOT_CHK;
    }

    /* Refuse rollback if target is currently mounted read-write */
    {
        struct stat st_target;
        if (stat(target_path, &st_target) != 0) {
            fprintf(stderr, "Error: Cannot stat target '%s': %s\n", target_path, strerror(errno));
            close(ufd);
            return CHKDSK_EXIT_COULD_NOT_CHK;
        }
        FILE *mfp = fopen("/proc/self/mounts", "r");
        if (mfp != NULL) {
            char line[1024];
            while (fgets(line, sizeof(line), mfp) != NULL) {
                char dev[512], mnt[512], fstype[64], mopts[256];
                if (sscanf(line, "%511s %511s %63s %255s", dev, mnt, fstype, mopts) < 4) {
                    continue;
                }
                struct stat st_dev;
                if (stat(dev, &st_dev) != 0) {
                    continue;
                }
                bool match = (S_ISBLK(st_target.st_mode) && S_ISBLK(st_dev.st_mode) &&
                              st_target.st_rdev == st_dev.st_rdev) ||
                             (S_ISREG(st_target.st_mode) && S_ISREG(st_dev.st_mode) &&
                              st_target.st_dev == st_dev.st_dev && st_target.st_ino == st_dev.st_ino);
                if (match && (strncmp(mopts, "rw", 2) == 0 || strstr(mopts, ",rw") != NULL)) {
                    fprintf(stderr, "Error: Refusing rollback while target '%s' is mounted read-write at '%s'.\n",
                            target_path, mnt);
                    fclose(mfp);
                    close(ufd);
                    return CHKDSK_EXIT_COULD_NOT_CHK;
                }
            }
            fclose(mfp);
        }
    }

    /* Validate target volume serial & size (read-only) before opening target O_RDWR */
    uint64_t target_size = 0;
    {
        int rfd = open(target_path, O_RDONLY);
        if (rfd < 0) {
            fprintf(stderr, "Error: Cannot open target '%s' for serial verification: %s\n",
                    target_path, strerror(errno));
            close(ufd);
            return CHKDSK_EXIT_COULD_NOT_CHK;
        }
        off_t end_off = lseek(rfd, 0, SEEK_END);
        if (end_off > 0) {
            target_size = (uint64_t)end_off;
        }
        uint8_t sec0[512];
        if (pread_all_fd(rfd, sec0, sizeof(sec0), 0) == NTFS_OK) {
            ntfs_boot_t tboot;
            uint64_t tsz = (target_size > 0) ? target_size : UINT64_MAX;
            if (ntfs_boot_parse(sec0, sizeof(sec0), tsz, &tboot) == NTFS_OK &&
                undo_serial != 0ULL && tboot.volume_serial_number != undo_serial) {
                fprintf(stderr, "Error: Target volume serial (0x%016llx) does not match undo log (0x%016llx).\n",
                        (unsigned long long)tboot.volume_serial_number,
                        (unsigned long long)undo_serial);
                close(rfd);
                close(ufd);
                return CHKDSK_EXIT_COULD_NOT_CHK;
            }
        }
        close(rfd);
    }

    /* Pass 1: Scan records AND verify ALL record CRC32Cs & bounds read-only BEFORE writing to target */
    undo_rec_index_t *recs = NULL;
    size_t rec_count = 0;
    size_t rec_cap = 0;
    uint64_t pos = UNDO_HDR_SIZE;
    uint8_t *buf = NULL;
    size_t buf_cap = 0;
    bool saw_footer = false;

    while (pos < file_size) {
        if (file_size - pos >= UNDO_FTR_SIZE) {
            uint8_t peek[8];
            if (pread_all_fd(ufd, peek, 8, pos) == NTFS_OK &&
                memcmp(peek, UNDO_MAGIC_FTR, 8) == 0) {
                saw_footer = true;
                break;
            }
        }
        if (file_size - pos < UNDO_REC_HDR_SIZE) {
            break;
        }
        uint8_t rh[UNDO_REC_HDR_SIZE];
        if (pread_all_fd(ufd, rh, sizeof(rh), pos) != NTFS_OK) {
            break;
        }
        uint64_t target_off = ntfs_le64(rh + 0);
        uint32_t length = ntfs_le32(rh + 8);
        uint32_t rec_crc = ntfs_le32(rh + 12);

        uint64_t data_off = pos + UNDO_REC_HDR_SIZE;
        uint64_t next_pos = 0;
        if (length == 0 || !ntfs_add_u64(data_off, length, &next_pos) || next_pos > file_size) {
            fprintf(stderr, "Warning: Truncated trailing record in undo log at offset %llu; stopping scan.\n",
                    (unsigned long long)pos);
            break;
        }

        uint64_t target_end = 0;
        if (!ntfs_add_u64(target_off, length, &target_end) ||
            (target_size > 0 && target_end > target_size)) {
            fprintf(stderr, "Error: Undo record %zu target range [%llu..%llu) exceeds target size %llu.\n",
                    rec_count, (unsigned long long)target_off, (unsigned long long)target_end,
                    (unsigned long long)target_size);
            free(buf);
            free(recs);
            close(ufd);
            return CHKDSK_EXIT_COULD_NOT_CHK;
        }

        if (length > buf_cap) {
            uint8_t *nb = (uint8_t *)realloc(buf, length);
            if (nb == NULL) {
                free(buf);
                free(recs);
                close(ufd);
                return CHKDSK_EXIT_COULD_NOT_CHK;
            }
            buf = nb;
            buf_cap = length;
        }
        if (pread_all_fd(ufd, buf, length, data_off) != NTFS_OK ||
            chkdsk_crc32c(buf, length) != rec_crc) {
            fprintf(stderr, "Error: CRC32C mismatch in undo record %zu; aborting before modifying target.\n",
                    rec_count);
            free(buf);
            free(recs);
            close(ufd);
            return CHKDSK_EXIT_COULD_NOT_CHK;
        }

        if (rec_count == rec_cap) {
            size_t new_cap = (rec_cap == 0) ? 256u : rec_cap * 2u;
            undo_rec_index_t *tmp = (undo_rec_index_t *)realloc(recs, new_cap * sizeof(*tmp));
            if (tmp == NULL) {
                free(buf);
                free(recs);
                close(ufd);
                return CHKDSK_EXIT_COULD_NOT_CHK;
            }
            recs = tmp;
            rec_cap = new_cap;
        }
        recs[rec_count].log_data_off = data_off;
        recs[rec_count].target_off = target_off;
        recs[rec_count].length = length;
        recs[rec_count].crc32c = rec_crc;
        rec_count++;
        pos = next_pos;
    }

    if (rec_count == 0 && pos < file_size && !saw_footer) {
        fprintf(stderr, "Error: Undo log contains unparseable data with 0 valid records.\n");
        free(buf);
        free(recs);
        close(ufd);
        return CHKDSK_EXIT_COULD_NOT_CHK;
    }

    int tfd = open(target_path, O_RDWR);
    if (tfd < 0) {
        fprintf(stderr, "Error: Cannot open target '%s' read-write for rollback: %s\n",
                target_path, strerror(errno));
        free(buf);
        free(recs);
        close(ufd);
        return CHKDSK_EXIT_COULD_NOT_CHK;
    }

    /* Pass 2: Replay verified records in reverse order (last-to-first) */
    for (size_t i = rec_count; i > 0; i--) {
        const undo_rec_index_t *r = &recs[i - 1];
        if (pread_all_fd(ufd, buf, r->length, r->log_data_off) != NTFS_OK) {
            fprintf(stderr, "Error: Failed reading undo record %zu.\n", i - 1);
            free(buf);
            free(recs);
            close(tfd);
            close(ufd);
            return CHKDSK_EXIT_COULD_NOT_CHK;
        }
        if (pwrite_all_fd(tfd, buf, r->length, r->target_off) != NTFS_OK) {
            fprintf(stderr, "Error: Failed writing target at offset %llu during rollback.\n",
                    (unsigned long long)r->target_off);
            free(buf);
            free(recs);
            close(tfd);
            close(ufd);
            return CHKDSK_EXIT_COULD_NOT_CHK;
        }
    }

    if (fsync(tfd) != 0) {
        fprintf(stderr, "Error: fsync failed on target after rollback.\n");
        free(buf);
        free(recs);
        close(tfd);
        close(ufd);
        return CHKDSK_EXIT_COULD_NOT_CHK;
    }

    printf("Rollback complete: restored %zu pre-image record(s) to %s.\n", rec_count, target_path);
    free(buf);
    free(recs);
    close(tfd);
    close(ufd);
    return CHKDSK_EXIT_SUCCESS;
}
