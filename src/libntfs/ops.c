#include "ntfs/ops.h"
#include "ntfs/alloc.h"
#include "ntfs/attr.h"
#include "ntfs/cache.h"
#include "ntfs/compress.h"
#include "ntfs/endian.h"
#include "ntfs/extend.h"
#include "ntfs/index.h"
#include "ntfs/journal.h"
#include "ntfs/mft.h"
#include "ntfs/name.h"
#include "ntfs/reparse.h"
#include "ntfs/security.h"
#include "ntfs/volume.h"

#include <stdlib.h>
#include <string.h>
#include <time.h>

#ifndef RENAME_NOREPLACE
#define RENAME_NOREPLACE 1u
#endif
#ifndef RENAME_EXCHANGE
#define RENAME_EXCHANGE  2u
#endif
#ifndef XATTR_CREATE
#define XATTR_CREATE     1
#endif
#ifndef XATTR_REPLACE
#define XATTR_REPLACE    2
#endif
#ifndef FALLOC_FL_KEEP_SIZE
#define FALLOC_FL_KEEP_SIZE  0x01
#endif
#ifndef FALLOC_FL_PUNCH_HOLE
#define FALLOC_FL_PUNCH_HOLE 0x02
#endif

static const uint8_t NTFS_I30_NAME[8] = { '$', 0, 'I', 0, '3', 0, '0', 0 };

static ntfs_time_t ntfs_now(void) {
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    return ntfs_timespec_to_time(ts);
}

static bool is_protected_system_mft(const ntfs_volume_t *vol, ntfs_mft_no_t mft_no) {
    if (mft_no < NTFS_FIRST_USER_MFT && mft_no != NTFS_MFT_ROOT) {
        return true;
    }
    if (mft_no != 0 &&
        (mft_no == vol->extend_objid_mft ||
         mft_no == vol->extend_quota_mft ||
         mft_no == vol->extend_reparse_mft ||
         mft_no == vol->extend_usnjrnl_mft)) {
        return true;
    }
    return false;
}

static ntfs_err_t read_std_info(ntfs_volume_t *vol, ntfs_mft_no_t mft_no,
                                ntfs_std_info_t *out_si, ntfs_mft_hdr_t *out_hdr);
static ntfs_err_t reclaim_inode_unlocked(ntfs_volume_t *vol, ntfs_mft_no_t mft_no);

static bool is_unhydrated_cloud_file(ntfs_volume_t *vol, ntfs_mft_no_t mft_no) {
    ntfs_std_info_t si;
    if (read_std_info(vol, mft_no, &si, NULL) == NTFS_OK &&
        (si.file_attributes & (NTFS_FA_OFFLINE | NTFS_FA_RECALL_ON_DATA_ACCESS)) != 0 &&
        (si.file_attributes & NTFS_FA_REPARSE_POINT) != 0) {
        ntfs_reparse_info_t rp;
        if (ntfs_reparse_read(vol, mft_no, &rp) == NTFS_OK && ntfs_reparse_is_cloud(rp.tag)) {
            return true;
        }
    }
    return false;
}

static ntfs_err_t read_std_info(ntfs_volume_t *vol, ntfs_mft_no_t mft_no,
                                ntfs_std_info_t *out_si, ntfs_mft_hdr_t *out_hdr) {
    uint32_t frs_size = vol->boot.mft_record_size;
    uint8_t *frs = (uint8_t *)malloc(frs_size);
    if (frs == NULL) {
        return NTFS_ERR_NOMEM;
    }
    ntfs_err_t err = ntfs_mft_read_record(vol, mft_no, frs);
    if (err != NTFS_OK) {
        free(frs);
        return err;
    }
    ntfs_mft_hdr_t hdr;
    err = ntfs_mft_parse_hdr(frs, frs_size, &hdr);
    if (err != NTFS_OK) {
        free(frs);
        return err;
    }
    if ((hdr.flags & NTFS_MFT_REC_IN_USE) == 0) {
        free(frs);
        return NTFS_ERR_NOENT;
    }
    if (out_hdr != NULL) {
        *out_hdr = hdr;
    }
    if (out_si != NULL) {
        ntfs_attr_hdr_t ah;
        size_t aoff = 0;
        err = ntfs_frs_find_attr(frs, frs_size, NTFS_AT_STANDARD_INFORMATION,
                                 NULL, 0, &ah, &aoff);
        if (err != NTFS_OK || ah.non_resident != 0) {
            free(frs);
            return (err == NTFS_OK) ? NTFS_ERR_CORRUPT : err;
        }
        err = ntfs_std_info_parse(frs + aoff + ah.value_offset, ah.value_length, out_si);
    }
    free(frs);
    return err;
}

static ntfs_err_t write_std_info(ntfs_volume_t *vol, ntfs_mft_no_t mft_no,
                                 const ntfs_std_info_t *si) {
    uint32_t frs_size = vol->boot.mft_record_size;
    uint8_t *frs = (uint8_t *)malloc(frs_size);
    if (frs == NULL) {
        return NTFS_ERR_NOMEM;
    }
    ntfs_err_t err = ntfs_mft_read_record(vol, mft_no, frs);
    if (err == NTFS_OK) {
        ntfs_attr_hdr_t ah;
        size_t aoff = 0;
        err = ntfs_frs_find_attr(frs, frs_size, NTFS_AT_STANDARD_INFORMATION,
                                 NULL, 0, &ah, &aoff);
        if (err == NTFS_OK && ah.non_resident == 0) {
            uint8_t sbuf[72];
            size_t slen = 0;
            err = ntfs_std_info_serialize(si, sbuf, sizeof(sbuf), &slen);
            if (err == NTFS_OK) {
                if (slen <= ah.value_length) {
                    memcpy(frs + aoff + ah.value_offset, sbuf, slen);
                    err = ntfs_mft_write_record(vol, mft_no, frs);
                } else {
                    err = ntfs_frs_delete_attr_at(frs, frs_size, aoff);
                    if (err == NTFS_OK) {
                        err = ntfs_frs_insert_resident_attr(frs, frs_size,
                                                            NTFS_AT_STANDARD_INFORMATION,
                                                            NULL, 0, 0, sbuf, slen);
                    }
                    if (err == NTFS_OK) {
                        err = ntfs_mft_write_record(vol, mft_no, frs);
                    }
                }
            }
        }
    }
    free(frs);
    return err;
}

static bool dir_is_case_sensitive(ntfs_volume_t *vol, ntfs_mft_no_t dir_mft_no) {
    if (vol->opts.case_mode == NTFS_CASE_ALWAYS) {
        return true;
    }
    if (vol->opts.case_mode == NTFS_CASE_NEVER) {
        return false;
    }
    ntfs_std_info_t si;
    if (read_std_info(vol, dir_mft_no, &si, NULL) != NTFS_OK) {
        return false;
    }
    return (si.dir_flags & NTFS_FILE_CS_FLAG_CASE_SENSITIVE_DIR) != 0;
}

static ntfs_err_t convert_and_validate_name(ntfs_volume_t *vol,
                                            const char *name_utf8,
                                            bool case_sensitive,
                                            uint8_t out_u16[512],
                                            size_t *out_chars) {
    if (name_utf8 == NULL || name_utf8[0] == '\0') {
        return NTFS_ERR_INVAL;
    }
    if ((name_utf8[0] == '.' && name_utf8[1] == '\0') ||
        (name_utf8[0] == '.' && name_utf8[1] == '.' && name_utf8[2] == '\0')) {
        return NTFS_ERR_INVAL;
    }
    size_t u8_len = strlen(name_utf8);
    if (memchr(name_utf8, '/', u8_len) != NULL) {
        return NTFS_ERR_INVAL;
    }
    size_t chars = 0;
    ntfs_err_t err = ntfs_utf8_to_utf16le(name_utf8, u8_len, out_u16,
                                           NTFS_MAX_NAME_CHARS, &chars);
    if (err != NTFS_OK) {
        return err;
    }
    if (chars == 0 || chars > NTFS_MAX_NAME_CHARS) {
        return NTFS_ERR_NAMETOOLONG;
    }
    if (vol->opts.windows_names && !case_sensitive) {
        if (!ntfs_name_is_valid_win32(out_u16, chars)) {
            return NTFS_ERR_INVAL;
        }
    }
    *out_chars = chars;
    return NTFS_OK;
}

/* ==========================================================================
 * Lookup, Getattr, Setattr, Readdir
 * ========================================================================== */

static ntfs_err_t op_getattr_unlocked(ntfs_volume_t *vol, ntfs_mft_no_t mft_no,
                                      ntfs_stat_t *out_st) {
    if (vol == NULL || out_st == NULL) {
        return NTFS_ERR_INVAL;
    }
    memset(out_st, 0, sizeof(*out_st));

    ntfs_std_info_t si;
    ntfs_mft_hdr_t  mhdr;
    ntfs_err_t err = read_std_info(vol, mft_no, &si, &mhdr);
    if (err != NTFS_OK) {
        return err;
    }

    bool is_dir = (mhdr.flags & NTFS_MFT_REC_IS_DIRECTORY) != 0;

    out_st->mft_no    = mft_no;
    out_st->seq_no    = mhdr.sequence_number;
    out_st->dos_attrs = si.file_attributes;
    out_st->atime     = ntfs_time_to_timespec(si.atime);
    out_st->mtime     = ntfs_time_to_timespec(si.mtime);
    out_st->ctime     = ntfs_time_to_timespec(si.ctime);
    out_st->btime     = ntfs_time_to_timespec(si.creation_time);
    out_st->uid       = vol->opts.uid;
    out_st->gid       = vol->opts.gid;
    out_st->nlink     = (nlink_t)mhdr.link_count;
    if (is_dir && out_st->nlink > 0 && out_st->nlink < 2) {
        out_st->nlink = 2;
    }

    mode_t ftype = is_dir ? S_IFDIR : S_IFREG;
    mode_t perms = is_dir
        ? (0777u & ~vol->opts.dmask)
        : ((vol->opts.force_exec ? 0777u : 0666u) & ~vol->opts.fmask);
    if ((si.file_attributes & NTFS_FA_READONLY) != 0) {
        perms &= ~(mode_t)0222u;
    }

    /* Check reparse point */
    ntfs_reparse_info_t rp;
    if ((si.file_attributes & NTFS_FA_REPARSE_POINT) != 0 &&
        ntfs_reparse_read(vol, mft_no, &rp) == NTFS_OK) {
        out_st->reparse_tag = rp.tag;
        switch (rp.tag) {
        case NTFS_REPARSE_TAG_SYMLINK:
        case NTFS_REPARSE_TAG_LX_SYMLINK:
        case NTFS_REPARSE_TAG_MOUNT_POINT:
            ftype = S_IFLNK;
            perms = 0777u;
            out_st->size = rp.target_len;
            break;
        case NTFS_REPARSE_TAG_LX_FIFO:
            ftype = S_IFIFO;
            break;
        case NTFS_REPARSE_TAG_AF_UNIX:
            ftype = S_IFSOCK;
            break;
        case NTFS_REPARSE_TAG_LX_CHR:
            ftype = S_IFCHR;
            break;
        case NTFS_REPARSE_TAG_LX_BLK:
            ftype = S_IFBLK;
            break;
        default:
            break;
        }
    }

    /* Apply WSL POSIX metadata if configured or if char/block device */
    if (vol->opts.permissions == NTFS_PERM_WSL || ftype == S_IFCHR || ftype == S_IFBLK) {
        ntfs_wsl_meta_t wsl;
        if (ntfs_wsl_meta_read(vol, mft_no, &wsl) == NTFS_OK) {
            if (vol->opts.permissions == NTFS_PERM_WSL) {
                if (wsl.has_uid) {
                    out_st->uid = wsl.uid;
                }
                if (wsl.has_gid) {
                    out_st->gid = wsl.gid;
                }
                if (wsl.has_mode) {
                    perms = wsl.mode & 07777u;
                }
            }
            if (wsl.has_dev) {
                out_st->rdev = (dev_t)wsl.rdev;
            }
        }
    }

    if (vol->opts.force_exec && (ftype == S_IFREG || ftype == S_IFDIR)) {
        perms |= 0111u;
    }

    out_st->mode = ftype | perms;

    /* File sizes for regular files */
    if (ftype == S_IFREG) {
        ntfs_attr_handle_t data_attr;
        if (ntfs_attr_open(vol, mft_no, NTFS_AT_DATA, NULL, 0, &data_attr) == NTFS_OK) {
            out_st->size = data_attr.data_size;
            out_st->allocated_bytes = ((data_attr.flags & NTFS_ATTR_FLAG_COMPRESSED) != 0)
                ? data_attr.compressed_size
                : data_attr.allocated_size;
            ntfs_attr_close(&data_attr);
        }
    }

    return NTFS_OK;
}

ntfs_err_t ntfs_op_getattr(ntfs_volume_t *vol, ntfs_mft_no_t mft_no,
                           ntfs_stat_t *out_st) {
    if (vol == NULL || out_st == NULL) {
        return NTFS_ERR_INVAL;
    }
    pthread_rwlock_rdlock(&vol->vol_rwlock);
    ntfs_err_t err = op_getattr_unlocked(vol, mft_no, out_st);
    pthread_rwlock_unlock(&vol->vol_rwlock);
    return err;
}

ntfs_err_t ntfs_op_lookup(ntfs_volume_t *vol, ntfs_mft_no_t dir_mft_no,
                          const char *name_utf8, ntfs_mft_no_t *out_mft_no,
                          ntfs_stat_t *out_st) {
    if (vol == NULL || name_utf8 == NULL || out_mft_no == NULL) {
        return NTFS_ERR_INVAL;
    }
    pthread_rwlock_rdlock(&vol->vol_rwlock);
    if (name_utf8[0] == '.' && name_utf8[1] == '\0') {
        *out_mft_no = dir_mft_no;
        ntfs_err_t err = (out_st != NULL) ? op_getattr_unlocked(vol, dir_mft_no, out_st) : NTFS_OK;
        pthread_rwlock_unlock(&vol->vol_rwlock);
        return err;
    }

    bool cs = dir_is_case_sensitive(vol, dir_mft_no);
    uint8_t name_u16[512];
    size_t name_chars = 0;
    ntfs_err_t err = ntfs_utf8_to_utf16le(name_utf8, strlen(name_utf8),
                                          name_u16, NTFS_MAX_NAME_CHARS, &name_chars);
    if (err != NTFS_OK) {
        pthread_rwlock_unlock(&vol->vol_rwlock);
        return err;
    }

    ntfs_mft_ref_t ref = 0;
    err = ntfs_dir_lookup(vol, dir_mft_no, name_u16, name_chars, cs, &ref, NULL);
    if (err != NTFS_OK) {
        pthread_rwlock_unlock(&vol->vol_rwlock);
        return err;
    }

    ntfs_mft_no_t child = NTFS_MFT_NO(ref);
    if (is_protected_system_mft(vol, child)) {
        pthread_rwlock_unlock(&vol->vol_rwlock);
        return NTFS_ERR_NOENT;
    }
    *out_mft_no = child;
    if (out_st != NULL) {
        err = op_getattr_unlocked(vol, child, out_st);
    }
    pthread_rwlock_unlock(&vol->vol_rwlock);
    return err;
}

bool ntfs_op_dir_is_case_sensitive(ntfs_volume_t *vol, ntfs_mft_no_t dir_mft_no) {
    if (vol == NULL) {
        return false;
    }
    pthread_rwlock_rdlock(&vol->vol_rwlock);
    bool cs = dir_is_case_sensitive(vol, dir_mft_no);
    pthread_rwlock_unlock(&vol->vol_rwlock);
    return cs;
}

static ntfs_err_t op_truncate_unlocked(ntfs_volume_t *vol, ntfs_mft_no_t mft_no,
                                       uint64_t new_size);

ntfs_err_t ntfs_op_setattr(ntfs_volume_t *vol, ntfs_mft_no_t mft_no,
                           const ntfs_setattr_req_t *req, ntfs_stat_t *out_st) {
    if (vol == NULL || req == NULL) {
        return NTFS_ERR_INVAL;
    }
    if (vol->opts.read_only) {
        return NTFS_ERR_ROFS;
    }
    if (is_protected_system_mft(vol, mft_no)) {
        return NTFS_ERR_PERM;
    }

    pthread_rwlock_wrlock(&vol->vol_rwlock);
    ntfs_err_t err = NTFS_OK;
    if ((req->mask & NTFS_SETATTR_SIZE) != 0) {
        err = op_truncate_unlocked(vol, mft_no, req->size);
        if (err != NTFS_OK) {
            pthread_rwlock_unlock(&vol->vol_rwlock);
            return err;
        }
    }

    ntfs_std_info_t si;
    err = read_std_info(vol, mft_no, &si, NULL);
    if (err != NTFS_OK) {
        pthread_rwlock_unlock(&vol->vol_rwlock);
        return err;
    }

    bool si_dirty = false;
    if ((req->mask & NTFS_SETATTR_ATIME) != 0) {
        si.atime = ntfs_timespec_to_time(req->atime);
        si_dirty = true;
    }
    if ((req->mask & NTFS_SETATTR_MTIME) != 0) {
        si.mtime = ntfs_timespec_to_time(req->mtime);
        si_dirty = true;
    }
    if ((req->mask & NTFS_SETATTR_CTIME) != 0) {
        si.ctime = ntfs_timespec_to_time(req->ctime);
        si_dirty = true;
    }
    if ((req->mask & NTFS_SETATTR_DOS_ATTRS) != 0) {
        si.file_attributes = req->dos_attrs;
        si_dirty = true;
    }
    if ((req->mask & NTFS_SETATTR_MODE) != 0 && vol->opts.permissions != NTFS_PERM_WSL) {
        if ((req->mode & 0222u) == 0) {
            si.file_attributes |= NTFS_FA_READONLY;
        } else {
            si.file_attributes &= ~(uint32_t)NTFS_FA_READONLY;
        }
        si_dirty = true;
    }

    if (si_dirty) {
        if ((req->mask & NTFS_SETATTR_CTIME) == 0) {
            si.ctime = ntfs_now();
        }
        err = write_std_info(vol, mft_no, &si);
        if (err != NTFS_OK) {
            pthread_rwlock_unlock(&vol->vol_rwlock);
            return err;
        }
    }

    if (vol->opts.permissions == NTFS_PERM_WSL &&
        (req->mask & (NTFS_SETATTR_MODE | NTFS_SETATTR_UID | NTFS_SETATTR_GID)) != 0) {
        ntfs_wsl_meta_t wsl;
        memset(&wsl, 0, sizeof(wsl));
        (void)ntfs_wsl_meta_read(vol, mft_no, &wsl);
        if ((req->mask & NTFS_SETATTR_UID) != 0) {
            wsl.has_uid = true;
            wsl.uid     = req->uid;
        }
        if ((req->mask & NTFS_SETATTR_GID) != 0) {
            wsl.has_gid = true;
            wsl.gid     = req->gid;
        }
        if ((req->mask & NTFS_SETATTR_MODE) != 0) {
            wsl.has_mode = true;
            wsl.mode     = req->mode;
            if (vol->opts.force_exec) {
                ntfs_stat_t cur_st;
                if (op_getattr_unlocked(vol, mft_no, &cur_st) == NTFS_OK &&
                    (S_ISREG(cur_st.mode) || S_ISDIR(cur_st.mode))) {
                    wsl.mode |= 0111u;
                }
            }
        }
        err = ntfs_wsl_meta_write(vol, mft_no, &wsl);
        if (err != NTFS_OK) {
            pthread_rwlock_unlock(&vol->vol_rwlock);
            return err;
        }
    }

    if (out_st != NULL) {
        err = op_getattr_unlocked(vol, mft_no, out_st);
    }
    pthread_rwlock_unlock(&vol->vol_rwlock);
    return err;
}

typedef struct readdir_wrap {
    ntfs_volume_t  *vol;
    bool            include_stat;
    ntfs_readdir_cb cb;
    void           *ctx;
} readdir_wrap_t;

static bool readdir_enum_bridge(ntfs_mft_ref_t ref, const ntfs_file_name_t *fn,
                                uint64_t cookie, void *ctx) {
    readdir_wrap_t *w = (readdir_wrap_t *)ctx;
    /* Skip pure DOS 8.3 alias entries so POSIX readdir has no duplicates */
    if (fn->name_type == NTFS_FN_DOS) {
        return true;
    }
    char name_utf8[1024];
    size_t u8_len = 0;
    if (ntfs_utf16le_to_utf8(fn->name_utf16le, fn->name_len,
                             name_utf8, sizeof(name_utf8), &u8_len) != NTFS_OK) {
        return true;
    }
    ntfs_mft_no_t mft_no = NTFS_MFT_NO(ref);
    if (is_protected_system_mft(w->vol, mft_no)) {
        return true;
    }
    ntfs_stat_t st;
    const ntfs_stat_t *st_ptr = NULL;
    if (w->include_stat) {
        if (op_getattr_unlocked(w->vol, mft_no, &st) == NTFS_OK) {
            st_ptr = &st;
        }
    }
    return w->cb(name_utf8, mft_no, st_ptr, cookie, w->ctx);
}

ntfs_err_t ntfs_op_readdir(ntfs_volume_t *vol, ntfs_mft_no_t dir_mft_no,
                           uint64_t start_cookie, bool include_stat,
                           ntfs_readdir_cb cb, void *ctx) {
    if (vol == NULL || cb == NULL) {
        return NTFS_ERR_INVAL;
    }
    pthread_rwlock_rdlock(&vol->vol_rwlock);
    readdir_wrap_t w = { vol, include_stat, cb, ctx };
    ntfs_err_t err = ntfs_dir_enum(vol, dir_mft_no, start_cookie, readdir_enum_bridge, &w);
    pthread_rwlock_unlock(&vol->vol_rwlock);
    return err;
}

/* ==========================================================================
 * Create / Mkdir / Mknod / Symlink / Readlink
 * ========================================================================== */

static ntfs_err_t create_common(ntfs_volume_t *vol, ntfs_mft_no_t dir_mft_no,
                                const char *name_utf8, bool is_dir,
                                mode_t mode, dev_t rdev,
                                const uint8_t *reparse_raw, size_t reparse_len,
                                uint32_t reparse_tag,
                                ntfs_mft_no_t *out_mft_no, ntfs_stat_t *out_st) {
    if (vol == NULL || name_utf8 == NULL || out_mft_no == NULL) {
        return NTFS_ERR_INVAL;
    }
    if (vol->opts.read_only) {
        return NTFS_ERR_ROFS;
    }
    if (is_protected_system_mft(vol, dir_mft_no)) {
        return NTFS_ERR_PERM;
    }

    ntfs_std_info_t parent_si;
    ntfs_mft_hdr_t  parent_hdr;
    ntfs_err_t err = read_std_info(vol, dir_mft_no, &parent_si, &parent_hdr);
    if (err != NTFS_OK) {
        return err;
    }
    if ((parent_hdr.flags & NTFS_MFT_REC_IS_DIRECTORY) == 0) {
        return NTFS_ERR_NOTDIR;
    }
    if (parent_hdr.link_count == 0) {
        return NTFS_ERR_NOENT;
    }

    bool cs = dir_is_case_sensitive(vol, dir_mft_no);
    uint8_t name_u16[512];
    size_t name_chars = 0;
    err = convert_and_validate_name(vol, name_utf8, cs, name_u16, &name_chars);
    if (err != NTFS_OK) {
        return err;
    }

    /* Reject duplicates */
    ntfs_mft_ref_t existing = 0;
    if (ntfs_dir_lookup(vol, dir_mft_no, name_u16, name_chars, cs, &existing, NULL) == NTFS_OK) {
        return NTFS_ERR_EXIST;
    }

    uint32_t frs_size = vol->boot.mft_record_size;
    uint8_t *frs = (uint8_t *)malloc(frs_size);
    if (frs == NULL) {
        return NTFS_ERR_NOMEM;
    }

    ntfs_mft_no_t new_no = 0;
    uint16_t new_seq = 1u;
    uint16_t rec_flags = NTFS_MFT_REC_IN_USE | (is_dir ? NTFS_MFT_REC_IS_DIRECTORY : 0u);
    err = ntfs_mft_alloc_record(vol, rec_flags, 0, &new_no, &new_seq, frs);
    if (err != NTFS_OK) {
        free(frs);
        return err;
    }

    ntfs_mft_ref_t new_ref    = NTFS_MAKE_MFT_REF(new_no, new_seq);
    ntfs_mft_ref_t parent_ref = NTFS_MAKE_MFT_REF(dir_mft_no, parent_hdr.sequence_number);
    ntfs_time_t now = ntfs_now();

    /* 1. $STANDARD_INFORMATION */
    ntfs_std_info_t si;
    memset(&si, 0, sizeof(si));
    si.creation_time = now;
    si.mtime         = now;
    si.ctime         = now;
    si.atime         = now;
    si.is_v3         = true;
    si.security_id   = (parent_si.security_id >= NTFS_SEC_ID_FIRST_VALID)
                           ? parent_si.security_id
                           : NTFS_SEC_ID_FIRST_VALID;
    si.file_attributes = is_dir ? 0u : NTFS_FA_ARCHIVE;
    if (reparse_raw != NULL && reparse_len > 0) {
        si.file_attributes |= NTFS_FA_REPARSE_POINT;
    }
    if (!is_dir && vol->opts.compression &&
        (parent_si.file_attributes & NTFS_FA_COMPRESSED) != 0 &&
        vol->boot.bytes_per_cluster <= 4096u) {
        si.file_attributes |= NTFS_FA_COMPRESSED;
    }

    uint8_t si_buf[72];
    size_t si_len = 0;
    err = ntfs_std_info_serialize(&si, si_buf, sizeof(si_buf), &si_len);
    if (err == NTFS_OK) {
        err = ntfs_frs_insert_resident_attr(frs, frs_size, NTFS_AT_STANDARD_INFORMATION,
                                            NULL, 0, 0, si_buf, si_len);
    }

    /* 2. $FILE_NAME */
    ntfs_file_name_t fn;
    memset(&fn, 0, sizeof(fn));
    fn.parent_dir        = parent_ref;
    fn.creation_time     = now;
    fn.mtime             = now;
    fn.ctime             = now;
    fn.atime             = now;
    fn.file_attributes   = si.file_attributes | (is_dir ? NTFS_FA_DUP_FILE_NAME_INDEX : 0u);
    fn.ea_or_reparse_tag = reparse_tag;
    fn.name_len          = (uint8_t)name_chars;
    fn.name_type         = cs ? NTFS_FN_POSIX : NTFS_FN_WIN32_AND_DOS;
    if (!cs && !ntfs_name_is_8dot3(name_u16, name_chars)) {
        fn.name_type = NTFS_FN_WIN32;
    }
    memcpy(fn.name_utf16le, name_u16, name_chars * 2u);

    uint8_t fn_buf[600];
    size_t fn_len = 0;
    if (err == NTFS_OK) {
        err = ntfs_file_name_serialize(&fn, fn_buf, sizeof(fn_buf), &fn_len);
    }
    if (err == NTFS_OK) {
        err = ntfs_frs_insert_resident_attr(frs, frs_size, NTFS_AT_FILE_NAME,
                                            NULL, 0, NTFS_RES_ATTR_INDEXED, fn_buf, fn_len);
    }

    /* Optional 8.3 DOS short name if mount switch 8dot3=on */
    bool has_dos_fn = false;
    ntfs_file_name_t dos_fn;
    if (err == NTFS_OK && !cs && vol->opts.short_names == NTFS_8DOT3_ON &&
        !ntfs_name_is_8dot3(name_u16, name_chars)) {
        uint8_t short_u16[24];
        size_t short_chars = 0;
        for (uint32_t attempt = 1u; attempt <= 20u; ++attempt) {
            if (ntfs_generate_8dot3(&vol->upcase, name_u16, name_chars,
                                    attempt, short_u16, &short_chars) != NTFS_OK) {
                break;
            }
            /* Avoid self-collision with mixed-case 8.3-shaped long names (e.g. MyFile~1.txt) */
            if (ntfs_upcase_cmp_utf16le(&vol->upcase, short_u16, short_chars,
                                        name_u16, name_chars) == 0) {
                continue;
            }
            ntfs_mft_ref_t dummy = 0;
            if (ntfs_dir_lookup(vol, dir_mft_no, short_u16, short_chars, false,
                                &dummy, NULL) == NTFS_ERR_NOENT) {
                dos_fn = fn;
                dos_fn.name_len  = (uint8_t)short_chars;
                dos_fn.name_type = NTFS_FN_DOS;
                memcpy(dos_fn.name_utf16le, short_u16, short_chars * 2u);
                uint8_t dos_buf[128];
                size_t dos_len = 0;
                if (ntfs_file_name_serialize(&dos_fn, dos_buf, sizeof(dos_buf), &dos_len) == NTFS_OK &&
                    ntfs_frs_insert_resident_attr(frs, frs_size, NTFS_AT_FILE_NAME,
                                                  NULL, 0, NTFS_RES_ATTR_INDEXED,
                                                  dos_buf, dos_len) == NTFS_OK) {
                    has_dos_fn = true;
                }
                break;
            }
        }
    }

    /* 3. $DATA (empty resident for files) OR $INDEX_ROOT ($I30 for directories) */
    if (err == NTFS_OK) {
        if (!is_dir) {
            err = ntfs_frs_insert_resident_attr(frs, frs_size, NTFS_AT_DATA,
                                                NULL, 0, 0, NULL, 0);
        } else {
            /* 16B INDEX_ROOT + 16B INDEX_HEADER + 16B INDEX_ENTRY_END = 48 bytes */
            uint8_t ir[48];
            memset(ir, 0, sizeof(ir));
            ntfs_put_le32(ir + 0x00, NTFS_AT_FILE_NAME);
            ntfs_put_le32(ir + 0x04, NTFS_COLLATION_FILENAME);
            uint32_t ibsz = vol->boot.index_block_size;
            uint32_t bpc  = vol->boot.bytes_per_cluster;
            ntfs_put_le32(ir + 0x08, ibsz);
            ir[0x0C] = (uint8_t)((ibsz >= bpc) ? (ibsz / bpc) : (ibsz / 512u));
            /* INDEX_HEADER at 0x10 */
            ntfs_put_le32(ir + 0x10, 0x10u); /* entries_offset */
            ntfs_put_le32(ir + 0x14, 0x20u); /* index_length = 16 + 16 */
            ntfs_put_le32(ir + 0x18, 0x20u); /* allocated_size */
            ir[0x1C] = NTFS_INDEX_SMALL;
            /* INDEX_ENTRY_END at 0x20 */
            ntfs_put_le16(ir + 0x28, 16u);
            ntfs_put_le16(ir + 0x2C, NTFS_IE_END);
            err = ntfs_frs_insert_resident_attr(frs, frs_size, NTFS_AT_INDEX_ROOT,
                                                NTFS_I30_NAME, 4, 0, ir, sizeof(ir));
        }
    }

    /* Set link_count = 1 in MFT header */
    if (err == NTFS_OK) {
        ntfs_mft_hdr_t mh;
        if (ntfs_mft_parse_hdr(frs, frs_size, &mh) == NTFS_OK) {
            mh.link_count = 1u;
            err = ntfs_mft_write_hdr(frs, frs_size, &mh);
        }
    }

    if (err == NTFS_OK) {
        err = ntfs_mft_write_record(vol, new_no, frs);
    }
    free(frs);

    if (err != NTFS_OK) {
        (void)ntfs_mft_free_record(vol, new_no);
        return err;
    }

    /* Set $REPARSE_POINT if requested (also updates $Extend\$Reparse) */
    if (reparse_raw != NULL && reparse_len > 0) {
        err = ntfs_reparse_set(vol, new_no, reparse_raw, reparse_len);
        if (err != NTFS_OK) {
            (void)reclaim_inode_unlocked(vol, new_no);
            return err;
        }
    }

    /* Store WSL POSIX metadata if enabled or for device nodes */
    if (vol->opts.permissions == NTFS_PERM_WSL || S_ISCHR(mode) || S_ISBLK(mode)) {
        ntfs_wsl_meta_t wsl;
        memset(&wsl, 0, sizeof(wsl));
        if (vol->opts.permissions == NTFS_PERM_WSL) {
            wsl.has_uid  = true;
            wsl.uid      = vol->opts.uid;
            wsl.has_gid  = true;
            wsl.gid      = vol->opts.gid;
            wsl.has_mode = true;
            wsl.mode     = mode;
            if (vol->opts.force_exec && (S_ISREG(mode) || S_ISDIR(mode))) {
                wsl.mode |= 0111u;
            }
        }
        if (S_ISCHR(mode) || S_ISBLK(mode)) {
            wsl.has_dev = true;
            wsl.rdev    = (uint64_t)rdev;
        }
        (void)ntfs_wsl_meta_write(vol, new_no, &wsl);
    }

    /* Insert into parent directory $I30 */
    err = ntfs_dir_insert(vol, dir_mft_no, new_ref, &fn, cs);
    if (err != NTFS_OK) {
        (void)reclaim_inode_unlocked(vol, new_no);
        return err;
    }
    if (has_dos_fn) {
        (void)ntfs_dir_insert(vol, dir_mft_no, new_ref, &dos_fn, false);
    }

    /* Update parent directory mtime/ctime */
    parent_si.mtime = now;
    parent_si.ctime = now;
    (void)write_std_info(vol, dir_mft_no, &parent_si);

    *out_mft_no = new_no;
    if (out_st != NULL) {
        return op_getattr_unlocked(vol, new_no, out_st);
    }
    return NTFS_OK;
}

ntfs_err_t ntfs_op_create(ntfs_volume_t *vol, ntfs_mft_no_t dir_mft_no,
                          const char *name_utf8, mode_t mode,
                          ntfs_mft_no_t *out_mft_no, ntfs_stat_t *out_st) {
    if (vol == NULL) {
        return NTFS_ERR_INVAL;
    }
    pthread_rwlock_wrlock(&vol->vol_rwlock);
    ntfs_err_t err = create_common(vol, dir_mft_no, name_utf8, false, S_IFREG | (mode & 07777u),
                                   0, NULL, 0, 0, out_mft_no, out_st);
    pthread_rwlock_unlock(&vol->vol_rwlock);
    return err;
}

ntfs_err_t ntfs_op_mkdir(ntfs_volume_t *vol, ntfs_mft_no_t dir_mft_no,
                         const char *name_utf8, mode_t mode,
                         ntfs_mft_no_t *out_mft_no, ntfs_stat_t *out_st) {
    if (vol == NULL) {
        return NTFS_ERR_INVAL;
    }
    pthread_rwlock_wrlock(&vol->vol_rwlock);
    ntfs_err_t err = create_common(vol, dir_mft_no, name_utf8, true, S_IFDIR | (mode & 07777u),
                                   0, NULL, 0, 0, out_mft_no, out_st);
    pthread_rwlock_unlock(&vol->vol_rwlock);
    return err;
}

ntfs_err_t ntfs_op_mknod(ntfs_volume_t *vol, ntfs_mft_no_t dir_mft_no,
                         const char *name_utf8, mode_t mode, dev_t rdev,
                         ntfs_mft_no_t *out_mft_no, ntfs_stat_t *out_st) {
    if (vol == NULL) {
        return NTFS_ERR_INVAL;
    }
    if (S_ISREG(mode) || (mode & S_IFMT) == 0) {
        return ntfs_op_create(vol, dir_mft_no, name_utf8, mode, out_mft_no, out_st);
    }

    uint32_t tag = 0;
    if (S_ISFIFO(mode)) {
        tag = NTFS_REPARSE_TAG_LX_FIFO;
    } else if (S_ISSOCK(mode)) {
        tag = NTFS_REPARSE_TAG_AF_UNIX;
    } else if (S_ISCHR(mode)) {
        tag = NTFS_REPARSE_TAG_LX_CHR;
    } else if (S_ISBLK(mode)) {
        tag = NTFS_REPARSE_TAG_LX_BLK;
    } else {
        return NTFS_ERR_NOTSUP;
    }

    uint8_t rp_buf[16];
    size_t rp_len = 0;
    ntfs_err_t err = ntfs_reparse_build_lx_special(tag, rp_buf, sizeof(rp_buf), &rp_len);
    if (err != NTFS_OK) {
        return err;
    }
    pthread_rwlock_wrlock(&vol->vol_rwlock);
    err = create_common(vol, dir_mft_no, name_utf8, false, mode, rdev,
                        rp_buf, rp_len, tag, out_mft_no, out_st);
    pthread_rwlock_unlock(&vol->vol_rwlock);
    return err;
}

ntfs_err_t ntfs_op_symlink(ntfs_volume_t *vol, ntfs_mft_no_t dir_mft_no,
                           const char *name_utf8, const char *target_utf8,
                           ntfs_mft_no_t *out_mft_no, ntfs_stat_t *out_st) {
    if (vol == NULL || target_utf8 == NULL) {
        return NTFS_ERR_INVAL;
    }
    size_t tlen = strlen(target_utf8);
    if (tlen == 0 || tlen > 4096u) {
        return NTFS_ERR_NAMETOOLONG;
    }

    uint8_t rp_buf[4128];
    size_t rp_len = 0;
    ntfs_err_t err = ntfs_reparse_build_lx_symlink(target_utf8, tlen,
                                                   rp_buf, sizeof(rp_buf), &rp_len);
    if (err != NTFS_OK) {
        return err;
    }
    pthread_rwlock_wrlock(&vol->vol_rwlock);
    err = create_common(vol, dir_mft_no, name_utf8, false, S_IFLNK | 0777u, 0,
                        rp_buf, rp_len, NTFS_REPARSE_TAG_LX_SYMLINK,
                        out_mft_no, out_st);
    pthread_rwlock_unlock(&vol->vol_rwlock);
    return err;
}

ntfs_err_t ntfs_op_readlink(ntfs_volume_t *vol, ntfs_mft_no_t mft_no,
                            char *out_buf, size_t cap, size_t *out_len) {
    if (vol == NULL || out_buf == NULL || out_len == NULL) {
        return NTFS_ERR_INVAL;
    }
    pthread_rwlock_rdlock(&vol->vol_rwlock);
    ntfs_reparse_info_t rp;
    ntfs_err_t err = ntfs_reparse_read(vol, mft_no, &rp);
    pthread_rwlock_unlock(&vol->vol_rwlock);
    if (err != NTFS_OK) {
        return err;
    }
    if (rp.tag != NTFS_REPARSE_TAG_SYMLINK &&
        rp.tag != NTFS_REPARSE_TAG_LX_SYMLINK &&
        rp.tag != NTFS_REPARSE_TAG_MOUNT_POINT) {
        return NTFS_ERR_INVAL;
    }
    size_t copy_len = (rp.target_len < cap) ? rp.target_len : cap;
    memcpy(out_buf, rp.target_utf8, copy_len);
    if (copy_len < cap) {
        out_buf[copy_len] = '\0';
    }
    *out_len = rp.target_len;
    return NTFS_OK;
}

/* ==========================================================================
 * Unlink / Rmdir / Link / Rename
 * ========================================================================== */

/* Forward declaration for full inode reclamation (base + extension FRSs) */
static ntfs_err_t reclaim_inode_unlocked(ntfs_volume_t *vol, ntfs_mft_no_t mft_no);

static bool frs_is_empty_extension(const uint8_t *frs, uint32_t frs_size) {
    ntfs_attr_iter_t it;
    if (ntfs_attr_iter_init(frs, frs_size, &it) != NTFS_OK) {
        return false;
    }
    ntfs_attr_hdr_t ah;
    size_t aoff = 0;
    return (ntfs_attr_iter_next(&it, &ah, &aoff) != NTFS_OK);
}

/* Collect unique extension FRS numbers referenced by $ATTRIBUTE_LIST.
 * If filter_type != 0, only include extension FRSs with entries of that type. */
static void collect_al_ext_frs(ntfs_volume_t *vol, ntfs_mft_no_t base_mft_no,
                               uint32_t filter_type,
                               ntfs_mft_no_t **out_list, size_t *out_count) {
    *out_list  = NULL;
    *out_count = 0;
    ntfs_attr_handle_t al_attr;
    if (ntfs_attr_open(vol, base_mft_no, NTFS_AT_ATTRIBUTE_LIST, NULL, 0, &al_attr) != NTFS_OK) {
        return;
    }
    if (al_attr.data_size == 0 || al_attr.data_size > 256u * 1024u) {
        ntfs_attr_close(&al_attr);
        return;
    }
    size_t al_len = (size_t)al_attr.data_size;
    uint8_t *al_buf = (uint8_t *)malloc(al_len);
    if (al_buf == NULL) {
        ntfs_attr_close(&al_attr);
        return;
    }
    size_t got = 0;
    if (ntfs_attr_pread(&al_attr, al_buf, al_len, 0, &got) == NTFS_OK) {
        ntfs_mft_no_t *list = NULL;
        size_t count = 0, cap = 0;
        size_t pos = 0;
        while (pos + 26u <= got) {
            uint32_t etype = ntfs_le32(al_buf + pos);
            uint16_t elen  = ntfs_le16(al_buf + pos + 4u);
            if (elen < 26u || pos + elen > got) {
                break;
            }
            if (filter_type == 0 || etype == filter_type) {
                ntfs_mft_no_t ext_no = NTFS_MFT_NO(ntfs_le64(al_buf + pos + 16u));
                if (ext_no != base_mft_no && ext_no != NTFS_MFT_ROOT &&
                    !is_protected_system_mft(vol, ext_no)) {
                    bool dup = false;
                    for (size_t k = 0; k < count; ++k) {
                        if (list[k] == ext_no) {
                            dup = true;
                            break;
                        }
                    }
                    if (!dup) {
                        if (count == cap) {
                            size_t nc = (cap == 0) ? 8u : cap * 2u;
                            ntfs_mft_no_t *np = (ntfs_mft_no_t *)realloc(list, nc * sizeof(*np));
                            if (np != NULL) {
                                list = np;
                                cap  = nc;
                            }
                        }
                        if (count < cap) {
                            list[count++] = ext_no;
                        }
                    }
                }
            }
            pos += elen;
        }
        *out_list  = list;
        *out_count = count;
    }
    free(al_buf);
    ntfs_attr_close(&al_attr);
}

/* Insert an attribute entry into $ATTRIBUTE_LIST in canonical (type, $UpCase name, lowest_vcn) order. */
static ntfs_err_t al_register_attr_unlocked(ntfs_volume_t *vol, ntfs_mft_no_t base_mft_no,
                                            uint32_t type, const uint8_t *name_u16,
                                            uint8_t name_chars, ntfs_vcn_t lowest_vcn,
                                            ntfs_mft_ref_t target_ref, uint16_t inst) {
    ntfs_attr_handle_t al_attr;
    ntfs_err_t err = ntfs_attr_open(vol, base_mft_no, NTFS_AT_ATTRIBUTE_LIST, NULL, 0, &al_attr);
    if (err == NTFS_ERR_NOENT) {
        return NTFS_OK;
    }
    if (err != NTFS_OK) {
        return err;
    }

    size_t old_len = (size_t)al_attr.data_size;
    size_t ent_len = NTFS_ALIGN8(26u + (size_t)name_chars * 2u);
    uint8_t *old_buf = (uint8_t *)malloc(old_len + 1u);
    uint8_t *new_buf = (uint8_t *)calloc(1, old_len + ent_len);
    if (old_buf == NULL || new_buf == NULL) {
        free(old_buf);
        free(new_buf);
        ntfs_attr_close(&al_attr);
        return NTFS_ERR_NOMEM;
    }

    size_t got = 0;
    err = (old_len > 0) ? ntfs_attr_pread(&al_attr, old_buf, old_len, 0, &got) : NTFS_OK;
    if (err == NTFS_OK) {
        size_t pos = 0, ins_pos = got;
        while (pos + 26u <= got) {
            uint32_t   etype = ntfs_le32(old_buf + pos);
            uint16_t   elen  = ntfs_le16(old_buf + pos + 4u);
            uint8_t    enlen = old_buf[pos + 6u];
            uint8_t    enoff = old_buf[pos + 7u];
            ntfs_vcn_t elvcn = ntfs_sle64(old_buf + pos + 8u);
            if (elen < 26u || pos + elen > got) {
                break;
            }
            if (etype > type) {
                ins_pos = pos;
                break;
            }
            if (etype == type) {
                int cmp = 0;
                if (name_chars == 0 && enlen == 0) {
                    cmp = 0;
                } else if (name_chars == 0) {
                    cmp = -1;
                } else if (enlen == 0) {
                    cmp = 1;
                } else if ((size_t)enoff + (size_t)enlen * 2u <= elen) {
                    cmp = ntfs_upcase_cmp_utf16le(&vol->upcase,
                                                  name_u16, name_chars,
                                                  old_buf + pos + enoff, enlen);
                }
                if (cmp < 0 || (cmp == 0 && lowest_vcn < elvcn)) {
                    ins_pos = pos;
                    break;
                }
            }
            pos += elen;
        }

        memcpy(new_buf, old_buf, ins_pos);
        uint8_t *e = new_buf + ins_pos;
        ntfs_put_le32(e + 0x00, type);
        ntfs_put_le16(e + 0x04, (uint16_t)ent_len);
        e[0x06] = name_chars;
        e[0x07] = 26u;
        ntfs_put_sle64(e + 0x08, lowest_vcn);
        ntfs_put_le64(e + 0x10, target_ref);
        ntfs_put_le16(e + 0x18, inst);
        if (name_chars > 0 && name_u16 != NULL) {
            memcpy(e + 26u, name_u16, (size_t)name_chars * 2u);
        }
        memcpy(new_buf + ins_pos + ent_len, old_buf + ins_pos, got - ins_pos);
        size_t wr = 0;
        err = ntfs_attr_pwrite(&al_attr, new_buf, got + ent_len, 0, &wr);
    }

    free(old_buf);
    free(new_buf);
    ntfs_attr_close(&al_attr);
    return err;
}

/* Remove matching entry/entries from $ATTRIBUTE_LIST, writing BEFORE truncating. */
static ntfs_err_t al_remove_attr_unlocked(ntfs_volume_t *vol, ntfs_mft_no_t base_mft_no,
                                          uint32_t type, const uint8_t *name_u16,
                                          uint8_t name_chars, ntfs_mft_no_t target_mft_no,
                                          uint16_t inst, bool match_inst) {
    ntfs_attr_handle_t al_attr;
    ntfs_err_t err = ntfs_attr_open(vol, base_mft_no, NTFS_AT_ATTRIBUTE_LIST, NULL, 0, &al_attr);
    if (err == NTFS_ERR_NOENT) {
        return NTFS_OK;
    }
    if (err != NTFS_OK) {
        return err;
    }

    size_t old_len = (size_t)al_attr.data_size;
    if (old_len == 0) {
        ntfs_attr_close(&al_attr);
        return NTFS_OK;
    }
    uint8_t *old_buf = (uint8_t *)malloc(old_len);
    uint8_t *new_buf = (uint8_t *)malloc(old_len);
    if (old_buf == NULL || new_buf == NULL) {
        free(old_buf);
        free(new_buf);
        ntfs_attr_close(&al_attr);
        return NTFS_ERR_NOMEM;
    }

    size_t got = 0;
    err = ntfs_attr_pread(&al_attr, old_buf, old_len, 0, &got);
    if (err == NTFS_OK) {
        size_t pos = 0, out_pos = 0;
        bool removed = false;
        while (pos + 26u <= got) {
            uint32_t      etype = ntfs_le32(old_buf + pos);
            uint16_t      elen  = ntfs_le16(old_buf + pos + 4u);
            uint8_t       enlen = old_buf[pos + 6u];
            uint8_t       enoff = old_buf[pos + 7u];
            ntfs_mft_no_t emft  = NTFS_MFT_NO(ntfs_le64(old_buf + pos + 16u));
            uint16_t      einst = ntfs_le16(old_buf + pos + 24u);
            if (elen < 26u || pos + elen > got) {
                break;
            }
            bool match = (etype == type && emft == target_mft_no &&
                          (!match_inst || einst == inst) && enlen == name_chars);
            if (match && name_chars > 0) {
                if ((size_t)enoff + (size_t)enlen * 2u > elen ||
                    ntfs_upcase_cmp_utf16le(&vol->upcase, old_buf + pos + enoff, enlen,
                                            name_u16, name_chars) != 0) {
                    match = false;
                }
            }
            if (match) {
                removed = true;
            } else {
                memcpy(new_buf + out_pos, old_buf + pos, elen);
                out_pos += elen;
            }
            pos += elen;
        }
        if (removed) {
            if (out_pos > 0) {
                size_t wr = 0;
                err = ntfs_attr_pwrite(&al_attr, new_buf, out_pos, 0, &wr);
            }
            if (err == NTFS_OK) {
                err = ntfs_attr_truncate(&al_attr, out_pos);
            }
        }
    }

    free(old_buf);
    free(new_buf);
    ntfs_attr_close(&al_attr);
    return err;
}

static void collect_nonres_streams_from_frs(ntfs_volume_t *vol, ntfs_mft_no_t frs_no,
                                            ntfs_runlist_t *out_all, ntfs_vcn_t *vcn_cursor) {
    uint32_t frs_size = vol->boot.mft_record_size;
    uint8_t *frs = (uint8_t *)malloc(frs_size);
    if (frs == NULL) {
        return;
    }
    if (ntfs_mft_read_record(vol, frs_no, frs) == NTFS_OK) {
        ntfs_attr_iter_t it;
        if (ntfs_attr_iter_init(frs, frs_size, &it) == NTFS_OK) {
            ntfs_attr_hdr_t ah;
            size_t aoff = 0;
            while (ntfs_attr_iter_next(&it, &ah, &aoff) == NTFS_OK) {
                if (ah.non_resident != 0) {
                    ntfs_runlist_t rl;
                    ntfs_runlist_init(&rl);
                    size_t mp_off = aoff + ah.mapping_pairs_offset;
                    size_t mp_len = (size_t)ah.length - ah.mapping_pairs_offset;
                    if (ntfs_runlist_decode(frs + mp_off, mp_len, ah.lowest_vcn,
                                            vol->boot.total_clusters, &rl) == NTFS_OK) {
                        for (size_t i = 0; i < rl.count; ++i) {
                            if (rl.runs[i].lcn >= 0 && rl.runs[i].len > 0) {
                                if (ntfs_runlist_append(out_all, *vcn_cursor,
                                                        rl.runs[i].lcn,
                                                        rl.runs[i].len) == NTFS_OK) {
                                    *vcn_cursor += (ntfs_vcn_t)rl.runs[i].len;
                                }
                            }
                        }
                    }
                    ntfs_runlist_free(&rl);
                }
            }
        }
    }
    free(frs);
}

static ntfs_err_t reclaim_inode_unlocked(ntfs_volume_t *vol, ntfs_mft_no_t mft_no) {
    if (mft_no == NTFS_MFT_ROOT || is_protected_system_mft(vol, mft_no)) {
        return NTFS_ERR_PERM;
    }

    /* 1. Delete $OBJECT_ID from $Extend\$ObjId if present */
    ntfs_attr_handle_t oid_attr;
    if (ntfs_attr_open(vol, mft_no, NTFS_AT_OBJECT_ID, NULL, 0, &oid_attr) == NTFS_OK) {
        if (oid_attr.data_size >= 16u) {
            uint8_t oid[16];
            size_t got = 0;
            if (ntfs_attr_pread(&oid_attr, oid, 16u, 0, &got) == NTFS_OK && got == 16u) {
                (void)ntfs_extend_objid_delete(vol, oid);
            }
        }
        ntfs_attr_close(&oid_attr);
    }

    /* 2. Delete $REPARSE_POINT from $Extend\$Reparse if present */
    (void)ntfs_reparse_delete(vol, mft_no);

    /* 3. Collect all unique extension FRS numbers from $ATTRIBUTE_LIST BEFORE freeing anything */
    ntfs_mft_no_t *ext_list = NULL;
    size_t ext_count = 0;
    collect_al_ext_frs(vol, mft_no, 0, &ext_list, &ext_count);

    /* 4. Collect all non-resident cluster runs from extension FRSs + base FRS FIRST */
    ntfs_runlist_t all_runs;
    ntfs_runlist_init(&all_runs);
    ntfs_vcn_t vcn_cursor = 0;
    if (vol->alloc != NULL) {
        for (size_t k = 0; k < ext_count; ++k) {
            collect_nonres_streams_from_frs(vol, ext_list[k], &all_runs, &vcn_cursor);
        }
        collect_nonres_streams_from_frs(vol, mft_no, &all_runs, &vcn_cursor);
    }

    /* 5. Free extension FRSs and base FRS (clearing IN_USE on disk BEFORE releasing clusters) */
    for (size_t k = 0; k < ext_count; ++k) {
        (void)ntfs_mft_free_record(vol, ext_list[k]);
    }
    free(ext_list);

    if (vol->indx_cache != NULL) {
        ntfs_indx_cache_invalidate_dir(vol->indx_cache, mft_no);
    }
    ntfs_err_t err = ntfs_mft_free_record(vol, mft_no);

    /* 6. Release collected clusters in $Bitmap only after FRS IN_USE is cleared */
    if (vol->alloc != NULL && all_runs.count > 0) {
        (void)ntfs_free_clusters(vol->alloc, &all_runs);
    }
    ntfs_runlist_free(&all_runs);
    return err;
}

ntfs_err_t ntfs_op_reclaim_inode(ntfs_volume_t *vol, ntfs_mft_no_t mft_no) {
    if (vol == NULL) {
        return NTFS_ERR_INVAL;
    }
    if (vol->opts.read_only) {
        return NTFS_ERR_ROFS;
    }
    pthread_rwlock_wrlock(&vol->vol_rwlock);
    ntfs_err_t err = reclaim_inode_unlocked(vol, mft_no);
    pthread_rwlock_unlock(&vol->vol_rwlock);
    return err;
}

/* Delete a matching $FILE_NAME from base or extension FRS and strip its $ATTRIBUTE_LIST entry. */
static ntfs_err_t delete_fn_attr_from_inode(ntfs_volume_t *vol, ntfs_mft_no_t base_mft_no,
                                            ntfs_mft_no_t parent_no,
                                            const uint8_t *name_u16, size_t name_chars,
                                            bool case_sensitive) {
    uint32_t frs_size = vol->boot.mft_record_size;
    uint8_t *frs = (uint8_t *)malloc(frs_size);
    if (frs == NULL) {
        return NTFS_ERR_NOMEM;
    }

    ntfs_mft_no_t *ext_list = NULL;
    size_t ext_count = 0;
    collect_al_ext_frs(vol, base_mft_no, NTFS_AT_FILE_NAME, &ext_list, &ext_count);

    ntfs_err_t err = NTFS_OK;
    bool deleted = false;
    ntfs_mft_no_t deleted_frs_no = 0;
    uint16_t deleted_inst = 0;

    for (size_t idx = 0; idx <= ext_count && !deleted; ++idx) {
        ntfs_mft_no_t cur_no = (idx == 0) ? base_mft_no : ext_list[idx - 1u];
        if (ntfs_mft_read_record(vol, cur_no, frs) != NTFS_OK) {
            if (idx == 0) {
                err = NTFS_ERR_IO;
                break;
            }
            continue;
        }
        ntfs_attr_iter_t it;
        if (ntfs_attr_iter_init(frs, frs_size, &it) == NTFS_OK) {
            ntfs_attr_hdr_t ah;
            size_t aoff = 0;
            while (ntfs_attr_iter_next(&it, &ah, &aoff) == NTFS_OK) {
                if (ah.type == NTFS_AT_FILE_NAME && ah.non_resident == 0) {
                    ntfs_file_name_t fn;
                    if (ntfs_file_name_parse(frs + aoff + ah.value_offset,
                                             ah.value_length, &fn) == NTFS_OK &&
                        NTFS_MFT_NO(fn.parent_dir) == parent_no) {
                        int cmp = case_sensitive
                            ? ntfs_cmp_utf16le_exact(fn.name_utf16le, fn.name_len,
                                                     name_u16, name_chars)
                            : ntfs_upcase_cmp_utf16le(&vol->upcase,
                                                      fn.name_utf16le, fn.name_len,
                                                      name_u16, name_chars);
                        if (cmp == 0) {
                            deleted_inst   = ah.instance;
                            deleted_frs_no = cur_no;
                            err = ntfs_frs_delete_attr_at(frs, frs_size, aoff);
                            if (err == NTFS_OK) {
                                if (cur_no != base_mft_no && cur_no >= NTFS_FIRST_USER_MFT &&
                                    frs_is_empty_extension(frs, frs_size)) {
                                    err = ntfs_mft_free_record(vol, cur_no);
                                } else {
                                    err = ntfs_mft_write_record(vol, cur_no, frs);
                                }
                            }
                            deleted = true;
                            break;
                        }
                    }
                }
            }
        }
    }

    free(ext_list);
    free(frs);

    if (err == NTFS_OK && deleted) {
        err = al_remove_attr_unlocked(vol, base_mft_no, NTFS_AT_FILE_NAME, NULL, 0,
                                      deleted_frs_no, deleted_inst, true);
    }
    return err;
}

/* Delete a named $DATA stream from base or extension FRS and strip its $ATTRIBUTE_LIST entry. */
static ntfs_err_t delete_named_data_attr_from_inode(ntfs_volume_t *vol, ntfs_mft_no_t base_mft_no,
                                                    const uint8_t *name_u16, uint8_t name_chars) {
    uint32_t frs_size = vol->boot.mft_record_size;
    uint8_t *frs = (uint8_t *)malloc(frs_size);
    if (frs == NULL) {
        return NTFS_ERR_NOMEM;
    }

    ntfs_mft_no_t *ext_list = NULL;
    size_t ext_count = 0;
    collect_al_ext_frs(vol, base_mft_no, NTFS_AT_DATA, &ext_list, &ext_count);

    ntfs_err_t err = NTFS_ERR_NOENT;
    bool deleted = false;
    ntfs_mft_no_t deleted_frs_no = 0;
    uint16_t deleted_inst = 0;

    for (size_t idx = 0; idx <= ext_count && !deleted; ++idx) {
        ntfs_mft_no_t cur_no = (idx == 0) ? base_mft_no : ext_list[idx - 1u];
        if (ntfs_mft_read_record(vol, cur_no, frs) != NTFS_OK) {
            continue;
        }
        ntfs_attr_hdr_t ah;
        size_t aoff = 0;
        if (ntfs_frs_find_attr(frs, frs_size, NTFS_AT_DATA,
                               name_u16, name_chars, &ah, &aoff) == NTFS_OK) {
            deleted_inst   = ah.instance;
            deleted_frs_no = cur_no;
            err = ntfs_frs_delete_attr_at(frs, frs_size, aoff);
            if (err == NTFS_OK) {
                if (cur_no != base_mft_no && cur_no >= NTFS_FIRST_USER_MFT &&
                    frs_is_empty_extension(frs, frs_size)) {
                    err = ntfs_mft_free_record(vol, cur_no);
                } else {
                    err = ntfs_mft_write_record(vol, cur_no, frs);
                }
            }
            deleted = true;
        }
    }

    free(ext_list);
    free(frs);

    if (err == NTFS_OK && deleted) {
        err = al_remove_attr_unlocked(vol, base_mft_no, NTFS_AT_DATA, name_u16, name_chars,
                                      deleted_frs_no, deleted_inst, true);
    }
    return err;
}

/* Check if target_mft_no has a unique safe WIN32/DOS paired alias in dir_mft_no
 * with no other hard links in that directory. */
static void check_safe_pair_alias(ntfs_volume_t *vol, ntfs_mft_no_t target_mft_no,
                                  ntfs_mft_no_t dir_mft_no, uint8_t primary_name_type,
                                  size_t expect_nonpair_count,
                                  bool *out_has_pair, ntfs_file_name_t *out_pair_fn) {
    *out_has_pair = false;
    if (primary_name_type != NTFS_FN_WIN32 && primary_name_type != NTFS_FN_DOS) {
        return;
    }
    uint8_t pair_type = (primary_name_type == NTFS_FN_DOS) ? NTFS_FN_WIN32 : NTFS_FN_DOS;

    uint32_t frs_size = vol->boot.mft_record_size;
    uint8_t *frs = (uint8_t *)malloc(frs_size);
    if (frs == NULL) {
        return;
    }

    ntfs_mft_no_t *ext_list = NULL;
    size_t ext_count = 0;
    collect_al_ext_frs(vol, target_mft_no, NTFS_AT_FILE_NAME, &ext_list, &ext_count);

    size_t pair_count = 0;
    size_t nonpair_count = 0;
    ntfs_file_name_t found_pair;
    memset(&found_pair, 0, sizeof(found_pair));

    for (size_t idx = 0; idx <= ext_count; ++idx) {
        ntfs_mft_no_t cur_no = (idx == 0) ? target_mft_no : ext_list[idx - 1u];
        if (ntfs_mft_read_record(vol, cur_no, frs) != NTFS_OK) {
            continue;
        }
        ntfs_attr_iter_t it;
        if (ntfs_attr_iter_init(frs, frs_size, &it) == NTFS_OK) {
            ntfs_attr_hdr_t ah;
            size_t aoff = 0;
            while (ntfs_attr_iter_next(&it, &ah, &aoff) == NTFS_OK) {
                if (ah.type == NTFS_AT_FILE_NAME && ah.non_resident == 0) {
                    ntfs_file_name_t fn;
                    if (ntfs_file_name_parse(frs + aoff + ah.value_offset,
                                             ah.value_length, &fn) == NTFS_OK &&
                        NTFS_MFT_NO(fn.parent_dir) == dir_mft_no) {
                        if (fn.name_type == pair_type) {
                            pair_count++;
                            found_pair = fn;
                        } else {
                            nonpair_count++;
                        }
                    }
                }
            }
        }
    }

    free(ext_list);
    free(frs);

    if (pair_count == 1u && nonpair_count == expect_nonpair_count) {
        *out_has_pair = true;
        *out_pair_fn  = found_pair;
    }
}

/* Delete all remaining $FILE_NAME entries of target_mft_no in dir_mft_no from dir_mft_no/$I30. */
static void delete_all_fn_in_dir_from_i30(ntfs_volume_t *vol, ntfs_mft_no_t target_mft_no,
                                          ntfs_mft_no_t dir_mft_no) {
    uint32_t frs_size = vol->boot.mft_record_size;
    uint8_t *frs = (uint8_t *)malloc(frs_size);
    if (frs == NULL) {
        return;
    }

    ntfs_mft_no_t *ext_list = NULL;
    size_t ext_count = 0;
    collect_al_ext_frs(vol, target_mft_no, NTFS_AT_FILE_NAME, &ext_list, &ext_count);

    for (size_t idx = 0; idx <= ext_count; ++idx) {
        ntfs_mft_no_t cur_no = (idx == 0) ? target_mft_no : ext_list[idx - 1u];
        if (ntfs_mft_read_record(vol, cur_no, frs) != NTFS_OK) {
            continue;
        }
        ntfs_attr_iter_t it;
        if (ntfs_attr_iter_init(frs, frs_size, &it) == NTFS_OK) {
            ntfs_attr_hdr_t ah;
            size_t aoff = 0;
            while (ntfs_attr_iter_next(&it, &ah, &aoff) == NTFS_OK) {
                if (ah.type == NTFS_AT_FILE_NAME && ah.non_resident == 0) {
                    ntfs_file_name_t fn;
                    if (ntfs_file_name_parse(frs + aoff + ah.value_offset,
                                             ah.value_length, &fn) == NTFS_OK &&
                        NTFS_MFT_NO(fn.parent_dir) == dir_mft_no) {
                        (void)ntfs_dir_delete(vol, dir_mft_no, fn.name_utf16le,
                                              fn.name_len, fn.name_type == NTFS_FN_POSIX);
                    }
                }
            }
        }
    }

    free(ext_list);
    free(frs);
}

static ntfs_err_t remove_fn_attr_from_frs(ntfs_volume_t *vol, ntfs_mft_no_t mft_no,
                                          ntfs_mft_no_t parent_no,
                                          const uint8_t *name_u16, size_t name_chars,
                                          bool case_sensitive,
                                          uint16_t *out_new_link_count) {
    ntfs_err_t err = delete_fn_attr_from_inode(vol, mft_no, parent_no,
                                               name_u16, name_chars, case_sensitive);
    if (err != NTFS_OK) {
        return err;
    }

    /* Re-read base FRS after any $ATTRIBUTE_LIST update before decrementing link_count */
    uint32_t frs_size = vol->boot.mft_record_size;
    uint8_t *frs = (uint8_t *)malloc(frs_size);
    if (frs == NULL) {
        return NTFS_ERR_NOMEM;
    }
    err = ntfs_mft_read_record(vol, mft_no, frs);
    ntfs_mft_hdr_t mh;
    if (err == NTFS_OK) {
        err = ntfs_mft_parse_hdr(frs, frs_size, &mh);
    }
    if (err == NTFS_OK) {
        if (mh.link_count > 0) {
            mh.link_count--;
        }
        *out_new_link_count = mh.link_count;
        err = ntfs_mft_write_hdr(frs, frs_size, &mh);
    }
    if (err == NTFS_OK) {
        err = ntfs_mft_write_record(vol, mft_no, frs);
    }
    free(frs);
    return err;
}

static ntfs_err_t op_unlink_unlocked(ntfs_volume_t *vol, ntfs_mft_no_t dir_mft_no,
                                     const char *name_utf8, bool defer_reclaim,
                                     ntfs_mft_no_t *out_deferred_mft) {
    if (vol == NULL || name_utf8 == NULL) {
        return NTFS_ERR_INVAL;
    }
    if (out_deferred_mft != NULL) {
        *out_deferred_mft = 0;
    }
    if (vol->opts.read_only) {
        return NTFS_ERR_ROFS;
    }
    if (is_protected_system_mft(vol, dir_mft_no)) {
        return NTFS_ERR_PERM;
    }

    bool cs = dir_is_case_sensitive(vol, dir_mft_no);
    uint8_t name_u16[512];
    size_t name_chars = 0;
    ntfs_err_t err = ntfs_utf8_to_utf16le(name_utf8, strlen(name_utf8),
                                          name_u16, NTFS_MAX_NAME_CHARS, &name_chars);
    if (err != NTFS_OK) {
        return err;
    }

    ntfs_mft_ref_t ref = 0;
    ntfs_file_name_t matched_fn;
    err = ntfs_dir_lookup(vol, dir_mft_no, name_u16, name_chars, cs, &ref, &matched_fn);
    if (err != NTFS_OK) {
        return err;
    }

    ntfs_mft_no_t target = NTFS_MFT_NO(ref);
    if (target == NTFS_MFT_ROOT || is_protected_system_mft(vol, target)) {
        return NTFS_ERR_PERM;
    }
    ntfs_mft_hdr_t mhdr;
    err = read_std_info(vol, target, NULL, &mhdr);
    if (err != NTFS_OK) {
        return err;
    }
    if ((mhdr.flags & NTFS_MFT_REC_IS_DIRECTORY) != 0) {
        return NTFS_ERR_ISDIR;
    }

    err = ntfs_dir_delete(vol, dir_mft_no, name_u16, name_chars, cs);
    if (err != NTFS_OK) {
        return err;
    }

    uint16_t rem_links = 1u;
    err = remove_fn_attr_from_frs(vol, target, dir_mft_no, name_u16, name_chars,
                                  cs, &rem_links);

    if (err == NTFS_OK) {
        if (rem_links == 0) {
            /* Last link removed: scrub any remaining aliases of target in dir_mft_no/$I30 */
            delete_all_fn_in_dir_from_i30(vol, target, dir_mft_no);
        } else {
            /* Symmetrically remove a unique paired Win32/DOS 8.3 alias if no other links in dir */
            bool has_pair = false;
            ntfs_file_name_t pair_fn;
            memset(&pair_fn, 0, sizeof(pair_fn));
            check_safe_pair_alias(vol, target, dir_mft_no, matched_fn.name_type, 0u,
                                  &has_pair, &pair_fn);
            if (has_pair) {
                (void)ntfs_dir_delete(vol, dir_mft_no, pair_fn.name_utf16le,
                                      pair_fn.name_len, false);
                (void)delete_fn_attr_from_inode(vol, target, dir_mft_no,
                                                pair_fn.name_utf16le, pair_fn.name_len, true);
            }
        }
    }

    if (err == NTFS_OK && rem_links == 0) {
        if (defer_reclaim) {
            if (out_deferred_mft != NULL) {
                *out_deferred_mft = target;
            }
        } else {
            err = reclaim_inode_unlocked(vol, target);
        }
    }

    ntfs_std_info_t psi;
    if (read_std_info(vol, dir_mft_no, &psi, NULL) == NTFS_OK) {
        ntfs_time_t now = ntfs_now();
        psi.mtime = now;
        psi.ctime = now;
        (void)write_std_info(vol, dir_mft_no, &psi);
    }
    return err;
}

ntfs_err_t ntfs_op_unlink_ex(ntfs_volume_t *vol, ntfs_mft_no_t dir_mft_no,
                             const char *name_utf8, bool defer_reclaim,
                             ntfs_mft_no_t *out_deferred_mft) {
    if (vol == NULL || name_utf8 == NULL) {
        return NTFS_ERR_INVAL;
    }
    pthread_rwlock_wrlock(&vol->vol_rwlock);
    ntfs_err_t err = op_unlink_unlocked(vol, dir_mft_no, name_utf8,
                                        defer_reclaim, out_deferred_mft);
    pthread_rwlock_unlock(&vol->vol_rwlock);
    return err;
}

ntfs_err_t ntfs_op_unlink(ntfs_volume_t *vol, ntfs_mft_no_t dir_mft_no,
                          const char *name_utf8) {
    return ntfs_op_unlink_ex(vol, dir_mft_no, name_utf8, false, NULL);
}

static ntfs_err_t op_rmdir_unlocked(ntfs_volume_t *vol, ntfs_mft_no_t dir_mft_no,
                                    const char *name_utf8, bool defer_reclaim,
                                    ntfs_mft_no_t *out_deferred_mft) {
    if (vol == NULL || name_utf8 == NULL) {
        return NTFS_ERR_INVAL;
    }
    if (out_deferred_mft != NULL) {
        *out_deferred_mft = 0;
    }
    if (vol->opts.read_only) {
        return NTFS_ERR_ROFS;
    }
    if (is_protected_system_mft(vol, dir_mft_no)) {
        return NTFS_ERR_PERM;
    }

    bool cs = dir_is_case_sensitive(vol, dir_mft_no);
    uint8_t name_u16[512];
    size_t name_chars = 0;
    ntfs_err_t err = ntfs_utf8_to_utf16le(name_utf8, strlen(name_utf8),
                                          name_u16, NTFS_MAX_NAME_CHARS, &name_chars);
    if (err != NTFS_OK) {
        return err;
    }

    ntfs_mft_ref_t ref = 0;
    err = ntfs_dir_lookup(vol, dir_mft_no, name_u16, name_chars, cs, &ref, NULL);
    if (err != NTFS_OK) {
        return err;
    }

    ntfs_mft_no_t target = NTFS_MFT_NO(ref);
    if (target == NTFS_MFT_ROOT || is_protected_system_mft(vol, target)) {
        return NTFS_ERR_PERM;
    }
    ntfs_mft_hdr_t mhdr;
    err = read_std_info(vol, target, NULL, &mhdr);
    if (err != NTFS_OK) {
        return err;
    }
    if ((mhdr.flags & NTFS_MFT_REC_IS_DIRECTORY) == 0) {
        return NTFS_ERR_NOTDIR;
    }

    bool empty = false;
    err = ntfs_dir_is_empty(vol, target, &empty);
    if (err != NTFS_OK) {
        return err;
    }
    if (!empty) {
        return NTFS_ERR_NOTEMPTY;
    }

    err = ntfs_dir_delete(vol, dir_mft_no, name_u16, name_chars, cs);
    if (err != NTFS_OK) {
        return err;
    }

    /* Also delete any remaining DOS 8.3 or Win32 alias of this directory in dir_mft_no */
    delete_all_fn_in_dir_from_i30(vol, target, dir_mft_no);
    if (defer_reclaim) {
        uint32_t frs_size = vol->boot.mft_record_size;
        uint8_t *frs = (uint8_t *)malloc(frs_size);
        if (frs != NULL) {
            if (ntfs_mft_read_record(vol, target, frs) == NTFS_OK) {
                ntfs_mft_hdr_t mh;
                if (ntfs_mft_parse_hdr(frs, frs_size, &mh) == NTFS_OK) {
                    mh.link_count = 0;
                    if (ntfs_mft_write_hdr(frs, frs_size, &mh) == NTFS_OK) {
                        (void)ntfs_mft_write_record(vol, target, frs);
                    }
                }
            }
            free(frs);
        }
    }

    if (defer_reclaim) {
        if (out_deferred_mft != NULL) {
            *out_deferred_mft = target;
        }
    } else {
        err = reclaim_inode_unlocked(vol, target);
    }

    ntfs_std_info_t psi;
    if (read_std_info(vol, dir_mft_no, &psi, NULL) == NTFS_OK) {
        ntfs_time_t now = ntfs_now();
        psi.mtime = now;
        psi.ctime = now;
        (void)write_std_info(vol, dir_mft_no, &psi);
    }
    return err;
}

ntfs_err_t ntfs_op_rmdir_ex(ntfs_volume_t *vol, ntfs_mft_no_t dir_mft_no,
                            const char *name_utf8, bool defer_reclaim,
                            ntfs_mft_no_t *out_deferred_mft) {
    if (vol == NULL || name_utf8 == NULL) {
        return NTFS_ERR_INVAL;
    }
    pthread_rwlock_wrlock(&vol->vol_rwlock);
    ntfs_err_t err = op_rmdir_unlocked(vol, dir_mft_no, name_utf8,
                                       defer_reclaim, out_deferred_mft);
    pthread_rwlock_unlock(&vol->vol_rwlock);
    return err;
}

ntfs_err_t ntfs_op_rmdir(ntfs_volume_t *vol, ntfs_mft_no_t dir_mft_no,
                         const char *name_utf8) {
    return ntfs_op_rmdir_ex(vol, dir_mft_no, name_utf8, false, NULL);
}

static ntfs_err_t op_link_unlocked(ntfs_volume_t *vol, ntfs_mft_no_t target_mft_no,
                                   ntfs_mft_no_t new_dir, const char *new_name,
                                   ntfs_stat_t *out_st) {
    if (vol == NULL || new_name == NULL) {
        return NTFS_ERR_INVAL;
    }
    if (vol->opts.read_only) {
        return NTFS_ERR_ROFS;
    }
    if (is_protected_system_mft(vol, target_mft_no) ||
        is_protected_system_mft(vol, new_dir)) {
        return NTFS_ERR_PERM;
    }

    ntfs_std_info_t tsi;
    ntfs_mft_hdr_t  tmh;
    ntfs_err_t err = read_std_info(vol, target_mft_no, &tsi, &tmh);
    if (err != NTFS_OK) {
        return err;
    }
    if ((tmh.flags & NTFS_MFT_REC_IS_DIRECTORY) != 0) {
        return NTFS_ERR_PERM;
    }
    if (tmh.link_count >= 1023u) {
        return NTFS_ERR_NOSPC;
    }

    ntfs_mft_hdr_t pmh;
    err = read_std_info(vol, new_dir, NULL, &pmh);
    if (err != NTFS_OK) {
        return err;
    }
    if ((pmh.flags & NTFS_MFT_REC_IS_DIRECTORY) == 0) {
        return NTFS_ERR_NOTDIR;
    }
    if (pmh.link_count == 0) {
        return NTFS_ERR_NOENT;
    }

    bool cs = dir_is_case_sensitive(vol, new_dir);
    uint8_t name_u16[512];
    size_t name_chars = 0;
    err = convert_and_validate_name(vol, new_name, cs, name_u16, &name_chars);
    if (err != NTFS_OK) {
        return err;
    }

    ntfs_mft_ref_t existing = 0;
    if (ntfs_dir_lookup(vol, new_dir, name_u16, name_chars, cs, &existing, NULL) == NTFS_OK) {
        return NTFS_ERR_EXIST;
    }

    uint32_t frs_size = vol->boot.mft_record_size;
    uint8_t *frs = (uint8_t *)malloc(frs_size);
    if (frs == NULL) {
        return NTFS_ERR_NOMEM;
    }
    err = ntfs_mft_read_record(vol, target_mft_no, frs);
    if (err != NTFS_OK) {
        free(frs);
        return err;
    }

    ntfs_file_name_t fn;
    memset(&fn, 0, sizeof(fn));
    fn.parent_dir      = NTFS_MAKE_MFT_REF(new_dir, pmh.sequence_number);
    fn.creation_time   = tsi.creation_time;
    fn.mtime           = tsi.mtime;
    fn.ctime           = ntfs_now();
    fn.atime           = tsi.atime;
    fn.file_attributes = tsi.file_attributes;
    fn.name_len        = (uint8_t)name_chars;
    fn.name_type       = cs ? NTFS_FN_POSIX : NTFS_FN_WIN32;
    memcpy(fn.name_utf16le, name_u16, name_chars * 2u);

    /* Preserve reparse_tag or packed_ea_size in new hard link's $FILE_NAME */
    if ((tsi.file_attributes & NTFS_FA_REPARSE_POINT) != 0) {
        ntfs_reparse_info_t rp;
        if (ntfs_reparse_read(vol, target_mft_no, &rp) == NTFS_OK) {
            fn.ea_or_reparse_tag = rp.tag;
        }
    } else {
        ntfs_attr_hdr_t eah;
        size_t eaoff = 0;
        if (ntfs_frs_find_attr(frs, frs_size, NTFS_AT_EA_INFORMATION,
                               NULL, 0, &eah, &eaoff) == NTFS_OK &&
            eah.non_resident == 0) {
            ntfs_ea_info_t eai;
            if (ntfs_ea_info_parse(frs + eaoff + eah.value_offset,
                                   eah.value_length, &eai) == NTFS_OK) {
                fn.ea_or_reparse_tag = eai.packed_ea_size;
            }
        }
    }

    ntfs_attr_handle_t dh;
    if (ntfs_attr_open(vol, target_mft_no, NTFS_AT_DATA, NULL, 0, &dh) == NTFS_OK) {
        fn.allocated_size = dh.allocated_size;
        fn.data_size      = dh.data_size;
        ntfs_attr_close(&dh);
    }

    uint8_t fn_buf[600];
    size_t fn_len = 0;
    uint16_t new_fn_inst = 0;
    bool has_al = false;
    err = ntfs_file_name_serialize(&fn, fn_buf, sizeof(fn_buf), &fn_len);
    if (err == NTFS_OK) {
        ntfs_mft_hdr_t pre_mh;
        if (ntfs_mft_parse_hdr(frs, frs_size, &pre_mh) == NTFS_OK) {
            new_fn_inst = pre_mh.next_attr_instance;
        }
        err = ntfs_frs_insert_resident_attr(frs, frs_size, NTFS_AT_FILE_NAME,
                                            NULL, 0, NTFS_RES_ATTR_INDEXED, fn_buf, fn_len);
        if (err == NTFS_ERR_NOSPC) {
            err = ntfs_mft_spill_to_extension(vol, target_mft_no, frs);
            if (err == NTFS_OK) {
                if (ntfs_mft_parse_hdr(frs, frs_size, &pre_mh) == NTFS_OK) {
                    new_fn_inst = pre_mh.next_attr_instance;
                }
                err = ntfs_frs_insert_resident_attr(frs, frs_size, NTFS_AT_FILE_NAME,
                                                    NULL, 0, NTFS_RES_ATTR_INDEXED,
                                                    fn_buf, fn_len);
            }
        }
    }
    if (err == NTFS_OK) {
        ntfs_attr_hdr_t al_h;
        size_t al_o = 0;
        has_al = (ntfs_frs_find_attr(frs, frs_size, NTFS_AT_ATTRIBUTE_LIST,
                                     NULL, 0, &al_h, &al_o) == NTFS_OK);
        ntfs_mft_hdr_t mh;
        if (ntfs_mft_parse_hdr(frs, frs_size, &mh) == NTFS_OK) {
            mh.link_count++;
            err = ntfs_mft_write_hdr(frs, frs_size, &mh);
        }
    }
    if (err == NTFS_OK) {
        err = ntfs_mft_write_record(vol, target_mft_no, frs);
    }
    free(frs);

    if (err != NTFS_OK) {
        return err;
    }

    ntfs_mft_ref_t target_ref = NTFS_MAKE_MFT_REF(target_mft_no, tmh.sequence_number);
    if (has_al) {
        err = al_register_attr_unlocked(vol, target_mft_no, NTFS_AT_FILE_NAME,
                                        NULL, 0, 0, target_ref, new_fn_inst);
        if (err != NTFS_OK) {
            uint16_t dummy = 0;
            (void)remove_fn_attr_from_frs(vol, target_mft_no, new_dir, name_u16,
                                          name_chars, true, &dummy);
            return err;
        }
    }

    err = ntfs_dir_insert(vol, new_dir, target_ref, &fn, cs);
    if (err != NTFS_OK) {
        uint16_t dummy = 0;
        (void)remove_fn_attr_from_frs(vol, target_mft_no, new_dir, name_u16,
                                      name_chars, true, &dummy);
        return err;
    }

    if (out_st != NULL) {
        return op_getattr_unlocked(vol, target_mft_no, out_st);
    }
    return NTFS_OK;
}

ntfs_err_t ntfs_op_link(ntfs_volume_t *vol, ntfs_mft_no_t target_mft_no,
                        ntfs_mft_no_t new_dir, const char *new_name,
                        ntfs_stat_t *out_st) {
    if (vol == NULL || new_name == NULL) {
        return NTFS_ERR_INVAL;
    }
    pthread_rwlock_wrlock(&vol->vol_rwlock);
    ntfs_err_t err = op_link_unlocked(vol, target_mft_no, new_dir, new_name, out_st);
    pthread_rwlock_unlock(&vol->vol_rwlock);
    return err;
}

static ntfs_err_t op_rename_unlocked(ntfs_volume_t *vol,
                                     ntfs_mft_no_t old_dir, const char *old_name,
                                     ntfs_mft_no_t new_dir, const char *new_name,
                                     uint32_t flags, bool defer_reclaim_dst,
                                     ntfs_mft_no_t *out_deferred_mft) {
    if (vol == NULL || old_name == NULL || new_name == NULL) {
        return NTFS_ERR_INVAL;
    }
    if (out_deferred_mft != NULL) {
        *out_deferred_mft = 0;
    }
    if (vol->opts.read_only) {
        return NTFS_ERR_ROFS;
    }
    if (is_protected_system_mft(vol, old_dir) || is_protected_system_mft(vol, new_dir)) {
        return NTFS_ERR_PERM;
    }
    if ((flags & ~(RENAME_NOREPLACE | RENAME_EXCHANGE)) != 0) {
        return NTFS_ERR_INVAL;
    }
    if ((flags & RENAME_EXCHANGE) != 0) {
        return NTFS_ERR_NOTSUP;
    }

    bool old_cs = dir_is_case_sensitive(vol, old_dir);
    bool new_cs = dir_is_case_sensitive(vol, new_dir);

    uint8_t old_u16[512], new_u16[512];
    size_t old_chars = 0, new_chars = 0;
    ntfs_err_t err = ntfs_utf8_to_utf16le(old_name, strlen(old_name),
                                          old_u16, NTFS_MAX_NAME_CHARS, &old_chars);
    if (err != NTFS_OK) {
        return err;
    }
    err = convert_and_validate_name(vol, new_name, new_cs, new_u16, &new_chars);
    if (err != NTFS_OK) {
        return err;
    }

    ntfs_mft_ref_t old_ref = 0;
    ntfs_file_name_t old_fn;
    err = ntfs_dir_lookup(vol, old_dir, old_u16, old_chars, old_cs, &old_ref, &old_fn);
    if (err != NTFS_OK) {
        return err;
    }
    ntfs_mft_no_t src_no = NTFS_MFT_NO(old_ref);
    if (src_no == NTFS_MFT_ROOT || is_protected_system_mft(vol, src_no)) {
        return NTFS_ERR_PERM;
    }

    ntfs_mft_hdr_t src_hdr;
    err = read_std_info(vol, src_no, NULL, &src_hdr);
    if (err != NTFS_OK) {
        return err;
    }
    bool src_is_dir = (src_hdr.flags & NTFS_MFT_REC_IS_DIRECTORY) != 0;

    /* Prevent moving a directory into itself or a descendant (strict cycle guard) */
    if (src_is_dir && old_dir != new_dir) {
        ntfs_mft_no_t cur = new_dir;
        bool reached_root = false;
        for (uint32_t depth = 0; depth < 256u; ++depth) {
            if (cur == src_no) {
                return NTFS_ERR_INVAL;
            }
            if (cur == NTFS_MFT_ROOT) {
                reached_root = true;
                break;
            }
            uint32_t frs_sz = vol->boot.mft_record_size;
            uint8_t *pfrs = (uint8_t *)malloc(frs_sz);
            if (pfrs == NULL) {
                return NTFS_ERR_NOMEM;
            }
            ntfs_mft_no_t next_parent = NTFS_MFT_ROOT;
            bool found_parent = false;
            if (ntfs_mft_read_record(vol, cur, pfrs) == NTFS_OK) {
                ntfs_attr_iter_t pit;
                if (ntfs_attr_iter_init(pfrs, frs_sz, &pit) == NTFS_OK) {
                    ntfs_attr_hdr_t pah;
                    size_t paoff = 0;
                    while (ntfs_attr_iter_next(&pit, &pah, &paoff) == NTFS_OK) {
                        if (pah.type == NTFS_AT_FILE_NAME && pah.non_resident == 0) {
                            ntfs_file_name_t pfn;
                            if (ntfs_file_name_parse(pfrs + paoff + pah.value_offset,
                                                     pah.value_length, &pfn) == NTFS_OK) {
                                next_parent = NTFS_MFT_NO(pfn.parent_dir);
                                found_parent = true;
                                break;
                            }
                        }
                    }
                }
            }
            free(pfrs);
            if (!found_parent || next_parent == cur) {
                return NTFS_ERR_INVAL;
            }
            cur = next_parent;
        }
        if (!reached_root) {
            return NTFS_ERR_INVAL;
        }
    }

    ntfs_mft_hdr_t new_dir_hdr;
    err = read_std_info(vol, new_dir, NULL, &new_dir_hdr);
    if (err != NTFS_OK) {
        return err;
    }
    if ((new_dir_hdr.flags & NTFS_MFT_REC_IS_DIRECTORY) == 0) {
        return NTFS_ERR_NOTDIR;
    }
    if (new_dir_hdr.link_count == 0) {
        return NTFS_ERR_NOENT;
    }

    /* Check if destination already exists; do NOT free dst until src move succeeds! */
    bool had_dst = false;
    bool dst_is_dir = false;
    ntfs_mft_ref_t dst_ref = 0;
    ntfs_mft_no_t  dst_no  = 0;
    ntfs_file_name_t dst_fn;
    memset(&dst_fn, 0, sizeof(dst_fn));

    if (ntfs_dir_lookup(vol, new_dir, new_u16, new_chars, new_cs, &dst_ref, &dst_fn) == NTFS_OK) {
        dst_no = NTFS_MFT_NO(dst_ref);
        if (dst_no == NTFS_MFT_ROOT || is_protected_system_mft(vol, dst_no)) {
            return NTFS_ERR_PERM;
        }
        if (dst_no == src_no) {
            /* Case-only rename only applies in case-insensitive dirs on the same entry */
            bool is_case_only_same_entry =
                (old_dir == new_dir) && !old_cs &&
                (ntfs_upcase_cmp_utf16le(&vol->upcase, old_u16, old_chars,
                                         new_u16, new_chars) == 0) &&
                (ntfs_cmp_utf16le_exact(old_u16, old_chars, new_u16, new_chars) != 0);
            if (!is_case_only_same_entry) {
                return NTFS_OK;
            }
        } else {
            if ((flags & RENAME_NOREPLACE) != 0) {
                return NTFS_ERR_EXIST;
            }
            ntfs_mft_hdr_t dst_hdr;
            err = read_std_info(vol, dst_no, NULL, &dst_hdr);
            if (err != NTFS_OK) {
                return err;
            }
            dst_is_dir = (dst_hdr.flags & NTFS_MFT_REC_IS_DIRECTORY) != 0;
            if (src_is_dir && !dst_is_dir) {
                return NTFS_ERR_NOTDIR;
            }
            if (!src_is_dir && dst_is_dir) {
                return NTFS_ERR_ISDIR;
            }
            if (dst_is_dir) {
                bool empty = false;
                err = ntfs_dir_is_empty(vol, dst_no, &empty);
                if (err != NTFS_OK) {
                    return err;
                }
                if (!empty) {
                    return NTFS_ERR_NOTEMPTY;
                }
            }
            had_dst = true;
        }
    }

    /* Check if old_fn has a unique safe WIN32/DOS paired alias in old_dir */
    bool had_pair = false;
    ntfs_file_name_t pair_fn;
    memset(&pair_fn, 0, sizeof(pair_fn));
    check_safe_pair_alias(vol, src_no, old_dir, old_fn.name_type, 1u, &had_pair, &pair_fn);

    /* Prepare new $FILE_NAME and insert into src FRS (spilling BEFORE any $I30 mutation) */
    ntfs_file_name_t new_fn = old_fn;
    new_fn.parent_dir = NTFS_MAKE_MFT_REF(new_dir, new_dir_hdr.sequence_number);
    new_fn.name_len   = (uint8_t)new_chars;
    new_fn.name_type  = new_cs ? NTFS_FN_POSIX : NTFS_FN_WIN32;
    new_fn.ctime      = ntfs_now();
    memcpy(new_fn.name_utf16le, new_u16, new_chars * 2u);

    uint8_t fn_buf[600];
    size_t fn_len = 0;
    err = ntfs_file_name_serialize(&new_fn, fn_buf, sizeof(fn_buf), &fn_len);
    if (err != NTFS_OK) {
        return err;
    }

    uint32_t frs_size = vol->boot.mft_record_size;
    uint8_t *frs = (uint8_t *)malloc(frs_size);
    if (frs == NULL) {
        return NTFS_ERR_NOMEM;
    }
    err = ntfs_mft_read_record(vol, src_no, frs);
    uint16_t new_fn_inst = 0;
    bool has_al = false;
    if (err == NTFS_OK) {
        ntfs_mft_hdr_t pre_mh;
        if (ntfs_mft_parse_hdr(frs, frs_size, &pre_mh) == NTFS_OK) {
            new_fn_inst = pre_mh.next_attr_instance;
        }
        err = ntfs_frs_insert_resident_attr(frs, frs_size, NTFS_AT_FILE_NAME,
                                            NULL, 0, NTFS_RES_ATTR_INDEXED,
                                            fn_buf, fn_len);
        if (err == NTFS_ERR_NOSPC) {
            err = ntfs_mft_spill_to_extension(vol, src_no, frs);
            if (err == NTFS_OK) {
                if (ntfs_mft_parse_hdr(frs, frs_size, &pre_mh) == NTFS_OK) {
                    new_fn_inst = pre_mh.next_attr_instance;
                }
                err = ntfs_frs_insert_resident_attr(frs, frs_size, NTFS_AT_FILE_NAME,
                                                    NULL, 0, NTFS_RES_ATTR_INDEXED,
                                                    fn_buf, fn_len);
            }
        }
    }
    if (err == NTFS_OK) {
        ntfs_attr_hdr_t al_h;
        size_t al_o = 0;
        has_al = (ntfs_frs_find_attr(frs, frs_size, NTFS_AT_ATTRIBUTE_LIST,
                                     NULL, 0, &al_h, &al_o) == NTFS_OK);
        err = ntfs_mft_write_record(vol, src_no, frs);
    }
    free(frs);
    if (err != NTFS_OK) {
        return err;
    }

    if (has_al) {
        err = al_register_attr_unlocked(vol, src_no, NTFS_AT_FILE_NAME,
                                        NULL, 0, 0, old_ref, new_fn_inst);
        if (err != NTFS_OK) {
            (void)delete_fn_attr_from_inode(vol, src_no, new_dir, new_u16, new_chars, true);
            return err;
        }
    }

    /* Step 1: Temporarily remove dst from new_dir $I30 (keeping dst FRS & clusters intact) */
    bool dst_removed_from_dir = false;
    if (had_dst) {
        err = ntfs_dir_delete(vol, new_dir, new_u16, new_chars, new_cs);
        if (err != NTFS_OK) {
            (void)delete_fn_attr_from_inode(vol, src_no, new_dir, new_u16, new_chars, true);
            return err;
        }
        dst_removed_from_dir = true;
    }

    /* Step 2: Remove old_name (and paired alias) from old_dir $I30 */
    err = ntfs_dir_delete(vol, old_dir, old_u16, old_chars, old_cs);
    if (err != NTFS_OK) {
        if (dst_removed_from_dir) {
            (void)ntfs_dir_insert(vol, new_dir, dst_ref, &dst_fn, new_cs);
        }
        (void)delete_fn_attr_from_inode(vol, src_no, new_dir, new_u16, new_chars, true);
        return err;
    }
    if (had_pair) {
        (void)ntfs_dir_delete(vol, old_dir, pair_fn.name_utf16le, pair_fn.name_len, false);
    }

    /* Step 3: Insert new_fn into new_dir $I30 */
    err = ntfs_dir_insert(vol, new_dir, old_ref, &new_fn, new_cs);
    if (err != NTFS_OK) {
        /* Full rollback: remove new_fn from src FRS/AL, restore old_dir $I30 and dst $I30 */
        (void)delete_fn_attr_from_inode(vol, src_no, new_dir, new_u16, new_chars, true);
        (void)ntfs_dir_insert(vol, old_dir, old_ref, &old_fn, old_cs);
        if (had_pair) {
            (void)ntfs_dir_insert(vol, old_dir, old_ref, &pair_fn, false);
        }
        if (dst_removed_from_dir) {
            (void)ntfs_dir_insert(vol, new_dir, dst_ref, &dst_fn, new_cs);
        }
        return err;
    }

    /* Step 3b: Remove old $FILE_NAME (and paired alias) from src FRS/extension/AL */
    (void)delete_fn_attr_from_inode(vol, src_no, old_dir,
                                    old_fn.name_utf16le, old_fn.name_len, true);
    if (had_pair) {
        (void)delete_fn_attr_from_inode(vol, src_no, old_dir,
                                        pair_fn.name_utf16le, pair_fn.name_len, true);
    }

    /* Step 4: Now that rename succeeded, finalize replaced dst (decrement link / reclaim or defer) */
    if (had_dst) {
        uint16_t rem_links = 1u;
        ntfs_err_t dst_err = remove_fn_attr_from_frs(vol, dst_no, new_dir,
                                                     new_u16, new_chars, new_cs, &rem_links);
        if (dst_err == NTFS_OK) {
            if (dst_is_dir || rem_links == 0) {
                delete_all_fn_in_dir_from_i30(vol, dst_no, new_dir);
                if (defer_reclaim_dst) {
                    if (out_deferred_mft != NULL) {
                        *out_deferred_mft = dst_no;
                    }
                } else {
                    (void)reclaim_inode_unlocked(vol, dst_no);
                }
            } else {
                bool dst_has_pair = false;
                ntfs_file_name_t dst_pair_fn;
                memset(&dst_pair_fn, 0, sizeof(dst_pair_fn));
                check_safe_pair_alias(vol, dst_no, new_dir, dst_fn.name_type, 0u,
                                      &dst_has_pair, &dst_pair_fn);
                if (dst_has_pair) {
                    (void)ntfs_dir_delete(vol, new_dir, dst_pair_fn.name_utf16le,
                                          dst_pair_fn.name_len, false);
                    (void)delete_fn_attr_from_inode(vol, dst_no, new_dir,
                                                    dst_pair_fn.name_utf16le,
                                                    dst_pair_fn.name_len, true);
                }
            }
        }
    }

    /* Update mtime/ctime on old_dir and new_dir */
    ntfs_time_t now = ntfs_now();
    ntfs_std_info_t dsi;
    if (read_std_info(vol, old_dir, &dsi, NULL) == NTFS_OK) {
        dsi.mtime = now;
        dsi.ctime = now;
        (void)write_std_info(vol, old_dir, &dsi);
    }
    if (new_dir != old_dir && read_std_info(vol, new_dir, &dsi, NULL) == NTFS_OK) {
        dsi.mtime = now;
        dsi.ctime = now;
        (void)write_std_info(vol, new_dir, &dsi);
    }
    return NTFS_OK;
}

ntfs_err_t ntfs_op_rename_ex(ntfs_volume_t *vol,
                             ntfs_mft_no_t old_dir, const char *old_name,
                             ntfs_mft_no_t new_dir, const char *new_name,
                             uint32_t flags, bool defer_reclaim_dst,
                             ntfs_mft_no_t *out_deferred_mft) {
    if (vol == NULL || old_name == NULL || new_name == NULL) {
        return NTFS_ERR_INVAL;
    }
    pthread_rwlock_wrlock(&vol->vol_rwlock);
    ntfs_err_t err = op_rename_unlocked(vol, old_dir, old_name, new_dir, new_name,
                                        flags, defer_reclaim_dst, out_deferred_mft);
    pthread_rwlock_unlock(&vol->vol_rwlock);
    return err;
}

ntfs_err_t ntfs_op_rename(ntfs_volume_t *vol,
                          ntfs_mft_no_t old_dir, const char *old_name,
                          ntfs_mft_no_t new_dir, const char *new_name,
                          uint32_t flags) {
    return ntfs_op_rename_ex(vol, old_dir, old_name, new_dir, new_name,
                             flags, false, NULL);
}

/* ==========================================================================
 * File Data I/O: Read / Write / Truncate / Fallocate / Fsync
 * ========================================================================== */

static void maybe_update_atime(ntfs_volume_t *vol, ntfs_mft_no_t mft_no) {
    if (vol->opts.read_only || vol->opts.lastaccess == NTFS_ATIME_NOATIME) {
        return;
    }
    pthread_rwlock_rdlock(&vol->vol_rwlock);
    ntfs_std_info_t si;
    if (read_std_info(vol, mft_no, &si, NULL) != NTFS_OK) {
        pthread_rwlock_unlock(&vol->vol_rwlock);
        return;
    }
    ntfs_time_t now = ntfs_now();
    bool do_update = false;
    switch (vol->opts.lastaccess) {
    case NTFS_ATIME_STRICTATIME:
        do_update = true;
        break;
    case NTFS_ATIME_WIN:
        /* Windows 1-hour lazy update (3600s = 36,000,000,000 ticks) */
        do_update = (now > si.atime + 3600ULL * NTFS_TICKS_PER_SEC);
        break;
    case NTFS_ATIME_RELATIME:
        do_update = (si.atime < si.mtime || si.atime < si.ctime ||
                     now > si.atime + 86400ULL * NTFS_TICKS_PER_SEC);
        break;
    case NTFS_ATIME_NOATIME:
        break;
    }
    pthread_rwlock_unlock(&vol->vol_rwlock);
    if (do_update) {
        pthread_rwlock_wrlock(&vol->vol_rwlock);
        if (read_std_info(vol, mft_no, &si, NULL) == NTFS_OK) {
            si.atime = now;
            (void)write_std_info(vol, mft_no, &si);
        }
        pthread_rwlock_unlock(&vol->vol_rwlock);
    }
}

ntfs_err_t ntfs_op_read(ntfs_volume_t *vol, ntfs_mft_no_t mft_no,
                        void *buf, size_t len, uint64_t offset,
                        size_t *out_read) {
    if (vol == NULL || buf == NULL || out_read == NULL) {
        return NTFS_ERR_INVAL;
    }
    *out_read = 0;

    pthread_rwlock_rdlock(&vol->vol_rwlock);

    /* Check WOF compressed file */
    bool is_wof = false;
    ntfs_wof_info_t winfo;
    ntfs_err_t err = ntfs_wof_detect(vol, mft_no, &is_wof, &winfo);
    if (err != NTFS_OK) {
        pthread_rwlock_unlock(&vol->vol_rwlock);
        return err;
    }
    if (is_wof) {
        err = ntfs_wof_pread(vol, mft_no, &winfo, buf, len, offset, out_read);
        pthread_rwlock_unlock(&vol->vol_rwlock);
        if (err == NTFS_OK) {
            maybe_update_atime(vol, mft_no);
        }
        return err;
    }

    /* Guard unhydrated cloud placeholder */
    ntfs_std_info_t si;
    if (read_std_info(vol, mft_no, &si, NULL) == NTFS_OK &&
        (si.file_attributes & (NTFS_FA_OFFLINE | NTFS_FA_RECALL_ON_DATA_ACCESS)) != 0 &&
        (si.file_attributes & NTFS_FA_REPARSE_POINT) != 0) {
        ntfs_reparse_info_t rp;
        if (ntfs_reparse_read(vol, mft_no, &rp) == NTFS_OK && ntfs_reparse_is_cloud(rp.tag)) {
            pthread_rwlock_unlock(&vol->vol_rwlock);
            return NTFS_ERR_NODATA;
        }
    }

    ntfs_attr_handle_t data_attr;
    err = ntfs_attr_open(vol, mft_no, NTFS_AT_DATA, NULL, 0, &data_attr);
    if (err != NTFS_OK) {
        pthread_rwlock_unlock(&vol->vol_rwlock);
        return err;
    }

    if (data_attr.non_resident && (data_attr.flags & NTFS_ATTR_FLAG_COMPRESSED) != 0) {
        err = ntfs_lznt1_pread(&data_attr, buf, len, offset, out_read);
    } else {
        err = ntfs_attr_pread(&data_attr, buf, len, offset, out_read);
    }
    ntfs_attr_close(&data_attr);
    pthread_rwlock_unlock(&vol->vol_rwlock);

    if (err == NTFS_OK) {
        maybe_update_atime(vol, mft_no);
    }
    return err;
}

static void sync_file_name_dup_info(ntfs_volume_t *vol, ntfs_mft_no_t mft_no,
                                    uint64_t allocated_size, uint64_t data_size,
                                    const ntfs_std_info_t *si) {
    uint32_t frs_size = vol->boot.mft_record_size;
    uint8_t *frs = (uint8_t *)malloc(frs_size);
    if (frs == NULL) {
        return;
    }
    if (ntfs_mft_read_record(vol, mft_no, frs) != NTFS_OK) {
        free(frs);
        return;
    }
    ntfs_mft_hdr_t mh;
    if (ntfs_mft_parse_hdr(frs, frs_size, &mh) != NTFS_OK) {
        free(frs);
        return;
    }
    ntfs_mft_ref_t self_ref = NTFS_MAKE_MFT_REF(mft_no, mh.sequence_number);
    bool is_dir = (mh.flags & NTFS_MFT_REC_IS_DIRECTORY) != 0;

    bool changed = false;
    ntfs_attr_iter_t it;
    if (ntfs_attr_iter_init(frs, frs_size, &it) == NTFS_OK) {
        ntfs_attr_hdr_t ah;
        size_t aoff = 0;
        while (ntfs_attr_iter_next(&it, &ah, &aoff) == NTFS_OK) {
            if (ah.type == NTFS_AT_FILE_NAME && ah.non_resident == 0) {
                ntfs_file_name_t fn;
                if (ntfs_file_name_parse(frs + aoff + ah.value_offset,
                                         ah.value_length, &fn) == NTFS_OK) {
                    fn.allocated_size  = allocated_size;
                    fn.data_size       = data_size;
                    fn.creation_time   = si->creation_time;
                    fn.mtime           = si->mtime;
                    fn.ctime           = si->ctime;
                    fn.atime           = si->atime;
                    fn.file_attributes = si->file_attributes |
                        (is_dir ? NTFS_FA_DUP_FILE_NAME_INDEX : 0u);

                    uint8_t fn_buf[600];
                    size_t fn_len = 0;
                    if (ntfs_file_name_serialize(&fn, fn_buf, sizeof(fn_buf), &fn_len) == NTFS_OK &&
                        fn_len <= ah.value_length) {
                        memcpy(frs + aoff + ah.value_offset, fn_buf, fn_len);
                        changed = true;
                        ntfs_mft_no_t parent_no = NTFS_MFT_NO(fn.parent_dir);
                        (void)ntfs_dir_update_fn(vol, parent_no, self_ref, &fn);
                    }
                }
            }
        }
    }
    if (changed) {
        (void)ntfs_mft_write_record(vol, mft_no, frs);
    }
    free(frs);
}

static ntfs_err_t op_write_unlocked(ntfs_volume_t *vol, ntfs_mft_no_t mft_no,
                                    const void *buf, size_t len, uint64_t offset,
                                    size_t *out_written) {
    if (vol == NULL || buf == NULL || out_written == NULL) {
        return NTFS_ERR_INVAL;
    }
    *out_written = 0;
    if (vol->opts.read_only) {
        return NTFS_ERR_ROFS;
    }
    if (is_protected_system_mft(vol, mft_no)) {
        return NTFS_ERR_PERM;
    }
    if (is_unhydrated_cloud_file(vol, mft_no)) {
        return NTFS_ERR_NODATA;
    }

    /* Crash-safe WOF decompression-on-write */
    ntfs_err_t err = ntfs_wof_decompress_on_write(vol, mft_no);
    if (err != NTFS_OK) {
        return err;
    }

    ntfs_attr_handle_t data_attr;
    err = ntfs_attr_open(vol, mft_no, NTFS_AT_DATA, NULL, 0, &data_attr);
    if (err != NTFS_OK) {
        return err;
    }

    if (data_attr.non_resident && (data_attr.flags & NTFS_ATTR_FLAG_COMPRESSED) != 0) {
        err = ntfs_lznt1_pwrite(&data_attr, buf, len, offset, out_written);
    } else {
        err = ntfs_attr_pwrite(&data_attr, buf, len, offset, out_written);
    }
    uint64_t new_alloc = data_attr.allocated_size;
    uint64_t new_size  = data_attr.data_size;
    ntfs_attr_close(&data_attr);

    if (err == NTFS_OK) {
        ntfs_std_info_t si;
        if (read_std_info(vol, mft_no, &si, NULL) == NTFS_OK) {
            ntfs_time_t now = ntfs_now();
            si.mtime = now;
            si.ctime = now;
            si.file_attributes |= NTFS_FA_ARCHIVE;
            (void)write_std_info(vol, mft_no, &si);
            sync_file_name_dup_info(vol, mft_no, new_alloc, new_size, &si);
        }
    }
    return err;
}

ntfs_err_t ntfs_op_write(ntfs_volume_t *vol, ntfs_mft_no_t mft_no,
                         const void *buf, size_t len, uint64_t offset,
                         size_t *out_written) {
    if (vol == NULL || buf == NULL || out_written == NULL) {
        return NTFS_ERR_INVAL;
    }
    pthread_rwlock_wrlock(&vol->vol_rwlock);
    ntfs_err_t err = op_write_unlocked(vol, mft_no, buf, len, offset, out_written);
    pthread_rwlock_unlock(&vol->vol_rwlock);
    return err;
}

static ntfs_err_t op_truncate_unlocked(ntfs_volume_t *vol, ntfs_mft_no_t mft_no,
                                       uint64_t new_size) {
    if (vol == NULL) {
        return NTFS_ERR_INVAL;
    }
    if (vol->opts.read_only) {
        return NTFS_ERR_ROFS;
    }
    if (is_protected_system_mft(vol, mft_no)) {
        return NTFS_ERR_PERM;
    }
    if (is_unhydrated_cloud_file(vol, mft_no)) {
        return NTFS_ERR_NODATA;
    }

    ntfs_err_t err = ntfs_wof_decompress_on_write(vol, mft_no);
    if (err != NTFS_OK) {
        return err;
    }

    ntfs_attr_handle_t data_attr;
    err = ntfs_attr_open(vol, mft_no, NTFS_AT_DATA, NULL, 0, &data_attr);
    if (err != NTFS_OK) {
        return err;
    }

    if (data_attr.non_resident && (data_attr.flags & NTFS_ATTR_FLAG_COMPRESSED) != 0) {
        err = ntfs_lznt1_truncate(&data_attr, new_size);
    } else {
        err = ntfs_attr_truncate(&data_attr, new_size);
    }
    uint64_t final_alloc = data_attr.allocated_size;
    uint64_t final_size  = data_attr.data_size;
    ntfs_attr_close(&data_attr);

    if (err == NTFS_OK) {
        ntfs_std_info_t si;
        if (read_std_info(vol, mft_no, &si, NULL) == NTFS_OK) {
            ntfs_time_t now = ntfs_now();
            si.mtime = now;
            si.ctime = now;
            (void)write_std_info(vol, mft_no, &si);
            sync_file_name_dup_info(vol, mft_no, final_alloc, final_size, &si);
        }
    }
    return err;
}

ntfs_err_t ntfs_op_truncate(ntfs_volume_t *vol, ntfs_mft_no_t mft_no,
                            uint64_t new_size) {
    if (vol == NULL) {
        return NTFS_ERR_INVAL;
    }
    pthread_rwlock_wrlock(&vol->vol_rwlock);
    ntfs_err_t err = op_truncate_unlocked(vol, mft_no, new_size);
    pthread_rwlock_unlock(&vol->vol_rwlock);
    return err;
}

static ntfs_err_t op_fallocate_unlocked(ntfs_volume_t *vol, ntfs_mft_no_t mft_no,
                                        int mode, uint64_t offset, uint64_t len) {
    if (vol == NULL) {
        return NTFS_ERR_INVAL;
    }
    if (vol->opts.read_only) {
        return NTFS_ERR_ROFS;
    }
    if (is_protected_system_mft(vol, mft_no)) {
        return NTFS_ERR_PERM;
    }
    if (is_unhydrated_cloud_file(vol, mft_no)) {
        return NTFS_ERR_NODATA;
    }
    if (len == 0) {
        return NTFS_OK;
    }
    uint64_t end_off = 0;
    if (!ntfs_add_u64(offset, len, &end_off)) {
        return NTFS_ERR_OVERFLOW;
    }

    int supported = FALLOC_FL_KEEP_SIZE | FALLOC_FL_PUNCH_HOLE;
    if ((mode & ~supported) != 0) {
        return NTFS_ERR_NOTSUP;
    }

    ntfs_err_t err = ntfs_wof_decompress_on_write(vol, mft_no);
    if (err != NTFS_OK) {
        return err;
    }

    if ((mode & FALLOC_FL_PUNCH_HOLE) != 0) {
        if ((mode & FALLOC_FL_KEEP_SIZE) == 0) {
            return NTFS_ERR_NOTSUP;
        }
        ntfs_attr_handle_t cur_data;
        err = ntfs_attr_open(vol, mft_no, NTFS_AT_DATA, NULL, 0, &cur_data);
        if (err != NTFS_OK) {
            return err;
        }
        uint64_t fsize = cur_data.data_size;
        ntfs_attr_close(&cur_data);
        if (offset >= fsize) {
            return NTFS_OK;
        }
        if (end_off > fsize) {
            end_off = fsize;
        }
        /* Zero-fill the punched range without extending file size */
        const size_t zsz = 65536u;
        uint8_t *zbuf = (uint8_t *)calloc(1, zsz);
        if (zbuf == NULL) {
            return NTFS_ERR_NOMEM;
        }
        uint64_t cur = offset;
        while (cur < end_off) {
            size_t step = (end_off - cur < zsz) ? (size_t)(end_off - cur) : zsz;
            size_t wr = 0;
            err = op_write_unlocked(vol, mft_no, zbuf, step, cur, &wr);
            if (err != NTFS_OK) {
                break;
            }
            cur += step;
        }
        free(zbuf);
        return err;
    }

    ntfs_attr_handle_t data_attr;
    err = ntfs_attr_open(vol, mft_no, NTFS_AT_DATA, NULL, 0, &data_attr);
    if (err != NTFS_OK) {
        return err;
    }
    uint64_t old_size = data_attr.data_size;
    uint64_t old_init = data_attr.initialized_size;
    bool is_comp = data_attr.non_resident && ((data_attr.flags & NTFS_ATTR_FLAG_COMPRESSED) != 0);

    if ((mode & FALLOC_FL_KEEP_SIZE) != 0) {
        /* Preallocate clusters up to end_off while preserving logical data_size */
        if (!is_comp && end_off > data_attr.allocated_size) {
            if (!data_attr.non_resident && end_off <= vol->boot.mft_record_size / 2u) {
                err = NTFS_OK;
            } else {
                err = ntfs_attr_truncate(&data_attr, end_off);
                if (err == NTFS_OK) {
                    if (data_attr.non_resident) {
                        uint64_t new_alloc = data_attr.allocated_size;
                        uint64_t keep_init = (old_init <= old_size) ? old_init : old_size;
                        data_attr.data_size        = old_size;
                        data_attr.initialized_size = keep_init;
                        err = ntfs_attr_persist_nonresident(&data_attr);
                        if (err == NTFS_OK) {
                            ntfs_std_info_t si;
                            if (read_std_info(vol, mft_no, &si, NULL) == NTFS_OK) {
                                si.ctime = ntfs_now();
                                (void)write_std_info(vol, mft_no, &si);
                                sync_file_name_dup_info(vol, mft_no, new_alloc, old_size, &si);
                            }
                        }
                    } else {
                        /* Still resident after truncate: restore old_size to honor KEEP_SIZE */
                        (void)ntfs_attr_truncate(&data_attr, old_size);
                    }
                }
            }
        }
    } else if (end_off > old_size) {
        err = is_comp
            ? ntfs_lznt1_truncate(&data_attr, end_off)
            : ntfs_attr_truncate(&data_attr, end_off);
        if (err == NTFS_OK) {
            ntfs_std_info_t si;
            if (read_std_info(vol, mft_no, &si, NULL) == NTFS_OK) {
                ntfs_time_t now = ntfs_now();
                si.mtime = now;
                si.ctime = now;
                (void)write_std_info(vol, mft_no, &si);
                sync_file_name_dup_info(vol, mft_no, data_attr.allocated_size,
                                        data_attr.data_size, &si);
            }
        }
    }
    ntfs_attr_close(&data_attr);
    return err;
}

ntfs_err_t ntfs_op_fallocate(ntfs_volume_t *vol, ntfs_mft_no_t mft_no,
                             int mode, uint64_t offset, uint64_t len) {
    if (vol == NULL) {
        return NTFS_ERR_INVAL;
    }
    pthread_rwlock_wrlock(&vol->vol_rwlock);
    ntfs_err_t err = op_fallocate_unlocked(vol, mft_no, mode, offset, len);
    pthread_rwlock_unlock(&vol->vol_rwlock);
    return err;
}

ntfs_err_t ntfs_op_fsync(ntfs_volume_t *vol, ntfs_mft_no_t mft_no, bool datasync) {
    if (vol == NULL) {
        return NTFS_ERR_INVAL;
    }
    NTFS_UNUSED(mft_no);
    NTFS_UNUSED(datasync);
    if (vol->opts.read_only) {
        return NTFS_OK;
    }
    pthread_rwlock_wrlock(&vol->vol_rwlock);
    ntfs_err_t err = NTFS_OK;
    /* Flush $Bitmap FIRST so allocated clusters are persisted before MFT/INDX */
    if (vol->alloc != NULL) {
        err = ntfs_alloc_flush(vol->alloc);
    }
    if (err == NTFS_OK && vol->mft_cache != NULL) {
        err = ntfs_mft_cache_flush_all(vol->mft_cache);
    }
    if (err == NTFS_OK && vol->indx_cache != NULL) {
        err = ntfs_indx_cache_flush_all(vol->indx_cache);
    }
    if (err == NTFS_OK && vol->journal != NULL) {
        err = ntfs_journal_flush_to_lsn(vol->journal, 0);
    }
    if (err == NTFS_OK) {
        err = ntfs_io_sync(vol->io);
    }
    pthread_rwlock_unlock(&vol->vol_rwlock);
    return err;
}

/* ==========================================================================
 * Extended Attributes (ADS, system.ntfs_attrib, system.wsl_case_sensitive, $EA)
 * ========================================================================== */

#define NTFS_XATTR_STREAM_PREFIX "user.ntfs.stream."
#define NTFS_XATTR_STREAM_PLEN   17u

static ntfs_err_t op_getxattr_unlocked(ntfs_volume_t *vol, ntfs_mft_no_t mft_no,
                                       const char *name, void *buf, size_t cap,
                                       size_t *out_len) {
    if (vol == NULL || name == NULL || out_len == NULL) {
        return NTFS_ERR_INVAL;
    }
    *out_len = 0;

    if (strcmp(name, "system.ntfs_attrib") == 0) {
        ntfs_std_info_t si;
        ntfs_err_t err = read_std_info(vol, mft_no, &si, NULL);
        if (err != NTFS_OK) {
            return err;
        }
        *out_len = 4u;
        if (cap == 0) {
            return NTFS_OK;
        }
        if (cap < 4u) {
            return NTFS_ERR_RANGE;
        }
        ntfs_put_le32(buf, si.file_attributes);
        return NTFS_OK;
    }

    if (strcmp(name, "system.wsl_case_sensitive") == 0) {
        ntfs_std_info_t si;
        ntfs_mft_hdr_t  mh;
        ntfs_err_t err = read_std_info(vol, mft_no, &si, &mh);
        if (err != NTFS_OK) {
            return err;
        }
        if ((mh.flags & NTFS_MFT_REC_IS_DIRECTORY) == 0) {
            return NTFS_ERR_NODATA;
        }
        *out_len = 1u;
        if (cap == 0) {
            return NTFS_OK;
        }
        if (cap < 1u) {
            return NTFS_ERR_RANGE;
        }
        ((char *)buf)[0] = ((si.dir_flags & NTFS_FILE_CS_FLAG_CASE_SENSITIVE_DIR) != 0)
            ? '1' : '0';
        return NTFS_OK;
    }

    if (vol->opts.streams == NTFS_STREAMS_XATTR &&
        strncmp(name, NTFS_XATTR_STREAM_PREFIX, NTFS_XATTR_STREAM_PLEN) == 0) {
        const char *sname = name + NTFS_XATTR_STREAM_PLEN;
        if (sname[0] == '\0') {
            return NTFS_ERR_INVAL;
        }
        uint8_t sname_u16[512];
        size_t sname_chars = 0;
        ntfs_err_t err = ntfs_utf8_to_utf16le(sname, strlen(sname),
                                              sname_u16, NTFS_MAX_NAME_CHARS, &sname_chars);
        if (err != NTFS_OK) {
            return err;
        }
        ntfs_attr_handle_t ads;
        err = ntfs_attr_open(vol, mft_no, NTFS_AT_DATA, sname_u16, (uint8_t)sname_chars, &ads);
        if (err == NTFS_ERR_NOENT) {
            return NTFS_ERR_NODATA;
        }
        if (err != NTFS_OK) {
            return err;
        }
        *out_len = (size_t)ads.data_size;
        if (cap == 0) {
            ntfs_attr_close(&ads);
            return NTFS_OK;
        }
        if (cap < ads.data_size) {
            ntfs_attr_close(&ads);
            return NTFS_ERR_RANGE;
        }
        size_t got = 0;
        err = ntfs_attr_pread(&ads, buf, (size_t)ads.data_size, 0, &got);
        ntfs_attr_close(&ads);
        if (err == NTFS_OK) {
            *out_len = got;
        }
        return err;
    }

    /* Generic $EA lookup */
    ntfs_attr_handle_t ea;
    ntfs_err_t err = ntfs_attr_open(vol, mft_no, NTFS_AT_EA, NULL, 0, &ea);
    if (err == NTFS_ERR_NOENT) {
        return NTFS_ERR_NODATA;
    }
    if (err != NTFS_OK) {
        return err;
    }
    if (ea.data_size == 0 || ea.data_size > 65536u) {
        ntfs_attr_close(&ea);
        return NTFS_ERR_NODATA;
    }
    uint8_t *ea_buf = (uint8_t *)malloc((size_t)ea.data_size);
    if (ea_buf == NULL) {
        ntfs_attr_close(&ea);
        return NTFS_ERR_NOMEM;
    }
    size_t got = 0;
    err = ntfs_attr_pread(&ea, ea_buf, (size_t)ea.data_size, 0, &got);
    ntfs_attr_close(&ea);
    if (err != NTFS_OK) {
        free(ea_buf);
        return err;
    }

    ntfs_ea_entry_t entry;
    err = ntfs_ea_find(ea_buf, got, name, &entry);
    if (err != NTFS_OK) {
        free(ea_buf);
        return NTFS_ERR_NODATA;
    }
    *out_len = entry.value_len;
    if (cap == 0) {
        free(ea_buf);
        return NTFS_OK;
    }
    if (cap < entry.value_len) {
        free(ea_buf);
        return NTFS_ERR_RANGE;
    }
    memcpy(buf, entry.value, entry.value_len);
    free(ea_buf);
    return NTFS_OK;
}

ntfs_err_t ntfs_op_getxattr(ntfs_volume_t *vol, ntfs_mft_no_t mft_no,
                            const char *name, void *buf, size_t cap,
                            size_t *out_len) {
    if (vol == NULL || name == NULL || out_len == NULL) {
        return NTFS_ERR_INVAL;
    }
    pthread_rwlock_rdlock(&vol->vol_rwlock);
    ntfs_err_t err = op_getxattr_unlocked(vol, mft_no, name, buf, cap, out_len);
    pthread_rwlock_unlock(&vol->vol_rwlock);
    return err;
}

static ntfs_err_t op_setxattr_unlocked(ntfs_volume_t *vol, ntfs_mft_no_t mft_no,
                                       const char *name, const void *val, size_t len,
                                       int flags) {
    if (vol == NULL || name == NULL) {
        return NTFS_ERR_INVAL;
    }
    if (vol->opts.read_only) {
        return NTFS_ERR_ROFS;
    }
    if (is_protected_system_mft(vol, mft_no)) {
        return NTFS_ERR_PERM;
    }
    NTFS_UNUSED(flags);

    if (strcmp(name, "system.ntfs_attrib") == 0) {
        if (len != 4u || val == NULL) {
            return NTFS_ERR_INVAL;
        }
        ntfs_std_info_t si;
        ntfs_err_t err = read_std_info(vol, mft_no, &si, NULL);
        if (err != NTFS_OK) {
            return err;
        }
        /* Preserve structural attributes (reparse/compressed/sparse/encrypted/device) */
        const uint32_t user_mask = NTFS_FA_READONLY | NTFS_FA_HIDDEN | NTFS_FA_SYSTEM |
                                   NTFS_FA_ARCHIVE | NTFS_FA_NORMAL | NTFS_FA_TEMPORARY |
                                   NTFS_FA_OFFLINE | NTFS_FA_NOT_CONTENT_INDEXED |
                                   NTFS_FA_NO_SCRUB_DATA;
        uint32_t req_attrs = ntfs_le32(val);
        si.file_attributes = (si.file_attributes & ~user_mask) | (req_attrs & user_mask);
        si.ctime = ntfs_now();
        return write_std_info(vol, mft_no, &si);
    }

    if (strcmp(name, "system.wsl_case_sensitive") == 0) {
        if (len < 1u || val == NULL) {
            return NTFS_ERR_INVAL;
        }
        ntfs_std_info_t si;
        ntfs_mft_hdr_t  mh;
        ntfs_err_t err = read_std_info(vol, mft_no, &si, &mh);
        if (err != NTFS_OK) {
            return err;
        }
        if ((mh.flags & NTFS_MFT_REC_IS_DIRECTORY) == 0) {
            return NTFS_ERR_NOTDIR;
        }
        bool enable = (((const char *)val)[0] == '1');
        if (enable) {
            bool empty = false;
            err = ntfs_dir_is_empty(vol, mft_no, &empty);
            if (err != NTFS_OK) {
                return err;
            }
            if (!empty) {
                return NTFS_ERR_NOTEMPTY;
            }
            si.dir_flags |= NTFS_FILE_CS_FLAG_CASE_SENSITIVE_DIR;
        } else {
            si.dir_flags &= ~NTFS_FILE_CS_FLAG_CASE_SENSITIVE_DIR;
        }
        si.ctime = ntfs_now();
        return write_std_info(vol, mft_no, &si);
    }

    if (vol->opts.streams == NTFS_STREAMS_XATTR &&
        strncmp(name, NTFS_XATTR_STREAM_PREFIX, NTFS_XATTR_STREAM_PLEN) == 0) {
        const char *sname = name + NTFS_XATTR_STREAM_PLEN;
        if (sname[0] == '\0') {
            return NTFS_ERR_INVAL;
        }
        uint8_t sname_u16[512];
        size_t sname_chars = 0;
        ntfs_err_t err = ntfs_utf8_to_utf16le(sname, strlen(sname),
                                              sname_u16, NTFS_MAX_NAME_CHARS, &sname_chars);
        if (err != NTFS_OK) {
            return err;
        }

        ntfs_attr_handle_t ads;
        bool exists = (ntfs_attr_open(vol, mft_no, NTFS_AT_DATA,
                                      sname_u16, (uint8_t)sname_chars, &ads) == NTFS_OK);
        if (exists && (flags & XATTR_CREATE) != 0) {
            ntfs_attr_close(&ads);
            return NTFS_ERR_EXIST;
        }
        if (!exists && (flags & XATTR_REPLACE) != 0) {
            return NTFS_ERR_NODATA;
        }

        if (!exists) {
            uint32_t frs_size = vol->boot.mft_record_size;
            uint8_t *frs = (uint8_t *)malloc(frs_size);
            if (frs == NULL) {
                return NTFS_ERR_NOMEM;
            }
            err = ntfs_mft_read_record(vol, mft_no, frs);
            if (err == NTFS_OK) {
                err = ntfs_frs_insert_resident_attr(frs, frs_size, NTFS_AT_DATA,
                                                    sname_u16, (uint8_t)sname_chars,
                                                    0, NULL, 0);
                if (err == NTFS_ERR_NOSPC) {
                    err = ntfs_mft_spill_to_extension(vol, mft_no, frs);
                    if (err == NTFS_OK) {
                        err = ntfs_frs_insert_resident_attr(frs, frs_size, NTFS_AT_DATA,
                                                            sname_u16, (uint8_t)sname_chars,
                                                            0, NULL, 0);
                    }
                }
            }
            uint16_t new_inst = 0;
            uint16_t base_seq = 0;
            bool has_al = false;
            if (err == NTFS_OK) {
                ntfs_mft_hdr_t mh;
                if (ntfs_mft_parse_hdr(frs, frs_size, &mh) == NTFS_OK) {
                    base_seq = mh.sequence_number;
                }
                ntfs_attr_hdr_t new_ah;
                size_t new_aoff = 0;
                if (ntfs_frs_find_attr(frs, frs_size, NTFS_AT_DATA,
                                       sname_u16, (uint8_t)sname_chars,
                                       &new_ah, &new_aoff) == NTFS_OK) {
                    new_inst = new_ah.instance;
                }
                ntfs_attr_hdr_t al_h;
                size_t al_o = 0;
                has_al = (ntfs_frs_find_attr(frs, frs_size, NTFS_AT_ATTRIBUTE_LIST,
                                             NULL, 0, &al_h, &al_o) == NTFS_OK);
                err = ntfs_mft_write_record(vol, mft_no, frs);
            }
            free(frs);
            if (err != NTFS_OK) {
                return err;
            }

            /* If file has $ATTRIBUTE_LIST, register the new ADS in $UpCase sorted order */
            if (has_al) {
                err = al_register_attr_unlocked(vol, mft_no, NTFS_AT_DATA,
                                                sname_u16, (uint8_t)sname_chars, 0,
                                                NTFS_MAKE_MFT_REF(mft_no, base_seq),
                                                new_inst);
                if (err != NTFS_OK) {
                    (void)delete_named_data_attr_from_inode(vol, mft_no,
                                                            sname_u16, (uint8_t)sname_chars);
                    return err;
                }
            }

            err = ntfs_attr_open(vol, mft_no, NTFS_AT_DATA,
                                 sname_u16, (uint8_t)sname_chars, &ads);
            if (err != NTFS_OK) {
                return err;
            }
        }

        /* Write new payload BEFORE truncating to len so existing ADS data is preserved on error */
        if (len > 0 && val != NULL) {
            size_t wr = 0;
            err = ntfs_attr_pwrite(&ads, val, len, 0, &wr);
        } else {
            err = NTFS_OK;
        }
        if (err == NTFS_OK && ads.data_size > len) {
            err = ntfs_attr_truncate(&ads, len);
        }
        ntfs_attr_close(&ads);
        if (err != NTFS_OK && !exists) {
            /* Clean up newly created ADS from base/ext FRS and $ATTRIBUTE_LIST on write failure */
            (void)delete_named_data_attr_from_inode(vol, mft_no,
                                                    sname_u16, (uint8_t)sname_chars);
        }
        return err;
    }

    return NTFS_ERR_NOTSUP;
}

ntfs_err_t ntfs_op_setxattr(ntfs_volume_t *vol, ntfs_mft_no_t mft_no,
                            const char *name, const void *val, size_t len,
                            int flags) {
    if (vol == NULL || name == NULL) {
        return NTFS_ERR_INVAL;
    }
    pthread_rwlock_wrlock(&vol->vol_rwlock);
    ntfs_err_t err = op_setxattr_unlocked(vol, mft_no, name, val, len, flags);
    pthread_rwlock_unlock(&vol->vol_rwlock);
    return err;
}

static ntfs_err_t op_listxattr_unlocked(ntfs_volume_t *vol, ntfs_mft_no_t mft_no,
                                        char *buf, size_t cap, size_t *out_len) {
    if (vol == NULL || out_len == NULL) {
        return NTFS_ERR_INVAL;
    }
    *out_len = 0;

    uint32_t frs_size = vol->boot.mft_record_size;
    uint8_t *frs = (uint8_t *)malloc(frs_size);
    if (frs == NULL) {
        return NTFS_ERR_NOMEM;
    }
    ntfs_err_t err = ntfs_mft_read_record(vol, mft_no, frs);
    if (err != NTFS_OK) {
        free(frs);
        return err;
    }

    size_t total = 0;
    bool overflow = false;

    /* Helper macro to emit a NUL-terminated xattr name */
#define EMIT_XATTR(str_ptr, str_len) do { \
        size_t _need = (str_len) + 1u; \
        if (cap > 0) { \
            if (total + _need <= cap) { \
                memcpy(buf + total, (str_ptr), (str_len)); \
                buf[total + (str_len)] = '\0'; \
            } else { \
                overflow = true; \
            } \
        } \
        total += _need; \
    } while (0)

    if (vol->opts.streams == NTFS_STREAMS_XATTR) {
        ntfs_attr_handle_t al_attr;
        if (ntfs_attr_open(vol, mft_no, NTFS_AT_ATTRIBUTE_LIST, NULL, 0, &al_attr) == NTFS_OK &&
            al_attr.data_size > 0 && al_attr.data_size <= 256u * 1024u) {
            size_t al_len = (size_t)al_attr.data_size;
            uint8_t *al_buf = (uint8_t *)malloc(al_len);
            if (al_buf != NULL) {
                size_t got = 0;
                if (ntfs_attr_pread(&al_attr, al_buf, al_len, 0, &got) == NTFS_OK) {
                    size_t pos = 0;
                    while (pos + 26u <= got) {
                        uint32_t etype = ntfs_le32(al_buf + pos);
                        uint16_t elen  = ntfs_le16(al_buf + pos + 4u);
                        uint8_t  enlen = al_buf[pos + 6u];
                        uint8_t  enoff = al_buf[pos + 7u];
                        ntfs_vcn_t lvcn = ntfs_sle64(al_buf + pos + 8u);
                        if (elen < 26u || pos + elen > got) {
                            break;
                        }
                        if (etype == NTFS_AT_DATA && enlen > 0 && lvcn == 0 &&
                            (size_t)enoff + (size_t)enlen * 2u <= elen) {
                            char sname[512];
                            size_t slen = 0;
                            if (ntfs_utf16le_to_utf8(al_buf + pos + enoff, enlen,
                                                     sname, sizeof(sname), &slen) == NTFS_OK) {
                                char full[540];
                                memcpy(full, NTFS_XATTR_STREAM_PREFIX, NTFS_XATTR_STREAM_PLEN);
                                memcpy(full + NTFS_XATTR_STREAM_PLEN, sname, slen + 1u);
                                EMIT_XATTR(full, NTFS_XATTR_STREAM_PLEN + slen);
                            }
                        }
                        pos += elen;
                    }
                }
                free(al_buf);
            }
            ntfs_attr_close(&al_attr);
        } else {
            ntfs_attr_iter_t it;
            if (ntfs_attr_iter_init(frs, frs_size, &it) == NTFS_OK) {
                ntfs_attr_hdr_t ah;
                size_t aoff = 0;
                while (ntfs_attr_iter_next(&it, &ah, &aoff) == NTFS_OK) {
                    if (ah.type == NTFS_AT_DATA && ah.name_length > 0) {
                        char sname[512];
                        size_t slen = 0;
                        if (ntfs_utf16le_to_utf8(frs + aoff + ah.name_offset, ah.name_length,
                                                 sname, sizeof(sname), &slen) == NTFS_OK) {
                            char full[540];
                            memcpy(full, NTFS_XATTR_STREAM_PREFIX, NTFS_XATTR_STREAM_PLEN);
                            memcpy(full + NTFS_XATTR_STREAM_PLEN, sname, slen + 1u);
                            EMIT_XATTR(full, NTFS_XATTR_STREAM_PLEN + slen);
                        }
                    }
                }
            }
        }
    }

#undef EMIT_XATTR

    free(frs);
    *out_len = total;
    if (cap > 0 && overflow) {
        return NTFS_ERR_RANGE;
    }
    return NTFS_OK;
}

ntfs_err_t ntfs_op_listxattr(ntfs_volume_t *vol, ntfs_mft_no_t mft_no,
                             char *buf, size_t cap, size_t *out_len) {
    if (vol == NULL || out_len == NULL) {
        return NTFS_ERR_INVAL;
    }
    pthread_rwlock_rdlock(&vol->vol_rwlock);
    ntfs_err_t err = op_listxattr_unlocked(vol, mft_no, buf, cap, out_len);
    pthread_rwlock_unlock(&vol->vol_rwlock);
    return err;
}

static ntfs_err_t op_removexattr_unlocked(ntfs_volume_t *vol, ntfs_mft_no_t mft_no,
                                          const char *name) {
    if (vol == NULL || name == NULL) {
        return NTFS_ERR_INVAL;
    }
    if (vol->opts.read_only) {
        return NTFS_ERR_ROFS;
    }
    if (is_protected_system_mft(vol, mft_no)) {
        return NTFS_ERR_PERM;
    }

    if (vol->opts.streams == NTFS_STREAMS_XATTR &&
        strncmp(name, NTFS_XATTR_STREAM_PREFIX, NTFS_XATTR_STREAM_PLEN) == 0) {
        const char *sname = name + NTFS_XATTR_STREAM_PLEN;
        if (sname[0] == '\0') {
            return NTFS_ERR_INVAL;
        }
        uint8_t sname_u16[512];
        size_t sname_chars = 0;
        ntfs_err_t err = ntfs_utf8_to_utf16le(sname, strlen(sname),
                                              sname_u16, NTFS_MAX_NAME_CHARS, &sname_chars);
        if (err != NTFS_OK) {
            return err;
        }

        ntfs_attr_handle_t ads;
        err = ntfs_attr_open(vol, mft_no, NTFS_AT_DATA, sname_u16, (uint8_t)sname_chars, &ads);
        if (err == NTFS_ERR_NOENT) {
            return NTFS_ERR_NODATA;
        }
        if (err != NTFS_OK) {
            return err;
        }
        err = ntfs_attr_truncate(&ads, 0);
        ntfs_attr_close(&ads);
        if (err != NTFS_OK) {
            return err;
        }

        return delete_named_data_attr_from_inode(vol, mft_no, sname_u16, (uint8_t)sname_chars);
    }

    return NTFS_ERR_NOTSUP;
}

ntfs_err_t ntfs_op_removexattr(ntfs_volume_t *vol, ntfs_mft_no_t mft_no,
                               const char *name) {
    if (vol == NULL || name == NULL) {
        return NTFS_ERR_INVAL;
    }
    pthread_rwlock_wrlock(&vol->vol_rwlock);
    ntfs_err_t err = op_removexattr_unlocked(vol, mft_no, name);
    pthread_rwlock_unlock(&vol->vol_rwlock);
    return err;
}
