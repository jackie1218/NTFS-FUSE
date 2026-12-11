/*
 * security.c - $Secure ($SDS/$SDH/$SII), Security Descriptors & WSL POSIX EAs
 *
 * Implements docs/spec/ntfs-core.md §3.3.11 & §5.5 and chkdsk-spec.md §3.3.
 */

#include "ntfs/security.h"

#include "ntfs/attr.h"
#include "ntfs/endian.h"
#include "ntfs/index.h"
#include "ntfs/mft.h"
#include "ntfs/volume.h"

#include <stdlib.h>
#include <string.h>
#include <sys/sysmacros.h>

/* Well-known UTF-16LE attribute/index names on $Secure (MFT #9) */
static const uint8_t NTFS_NAME_SDS[8] = { '$', 0, 'S', 0, 'D', 0, 'S', 0 };
static const uint8_t NTFS_NAME_SDH[8] = { '$', 0, 'S', 0, 'D', 0, 'H', 0 };
static const uint8_t NTFS_NAME_SII[8] = { '$', 0, 'S', 0, 'I', 0, 'I', 0 };

/* Windows SECURITY_DESCRIPTOR control flags */
#define NTFS_SE_DACL_PRESENT        0x0004u
#define NTFS_SE_SACL_PRESENT        0x0010u
#define NTFS_SE_DACL_AUTO_INHERITED 0x0400u
#define NTFS_SE_SELF_RELATIVE       0x8000u

/* ==========================================================================
 * Canonical NTFS Rotational Security Descriptor Hash
 * ========================================================================== */

uint32_t ntfs_sd_hash(const uint8_t *sd, uint32_t sd_len) {
    if (!sd || sd_len < 4u) {
        return 0u;
    }
    uint32_t hash  = 0u;
    uint32_t words = sd_len / 4u;
    for (uint32_t i = 0; i < words; ++i) {
        uint32_t w = ntfs_le32(sd + (size_t)i * 4u);
        hash = ((hash << 3) | (hash >> 29)) + w;
    }
    return hash;
}

/* ==========================================================================
 * Self-Relative Windows SECURITY_DESCRIPTOR Validation & Default Builder
 * ========================================================================== */

static bool validate_sid(const uint8_t *buf, size_t off, size_t total) {
    if (off < 20u || !ntfs_range_ok(off, 8u, total)) {
        return false;
    }
    uint8_t rev     = buf[off + 0];
    uint8_t sub_cnt = buf[off + 1];
    if (rev != 1u || sub_cnt > 15u) {
        return false;
    }
    size_t sid_len = 8u + (size_t)sub_cnt * 4u;
    return ntfs_range_ok(off, sid_len, total);
}

static bool validate_acl(const uint8_t *buf, size_t off, size_t total) {
    if (off < 20u || !ntfs_range_ok(off, 8u, total)) {
        return false;
    }
    uint8_t  rev       = buf[off + 0];
    uint16_t acl_size  = ntfs_le16(buf + off + 2);
    uint16_t ace_count = ntfs_le16(buf + off + 4);
    if (rev < 2u || rev > 4u || acl_size < 8u) {
        return false;
    }
    if (!ntfs_range_ok(off, acl_size, total)) {
        return false;
    }

    size_t pos = 8u;
    for (uint16_t i = 0; i < ace_count; ++i) {
        if (pos + 4u > (size_t)acl_size) {
            return false;
        }
        uint16_t ace_size = ntfs_le16(buf + off + pos + 2);
        if (ace_size < 4u || pos + ace_size > (size_t)acl_size) {
            return false;
        }
        pos += ace_size;
    }
    return true;
}

ntfs_err_t ntfs_sd_validate(const uint8_t *sd, size_t sd_len) {
    if (!sd || sd_len < 20u || sd_len > (0x20000u - NTFS_SDS_HDR_SIZE)) {
        return NTFS_ERR_CORRUPT;
    }
    uint8_t  rev       = sd[0x00];
    uint16_t control   = ntfs_le16(sd + 0x02);
    uint32_t off_owner = ntfs_le32(sd + 0x04);
    uint32_t off_group = ntfs_le32(sd + 0x08);
    uint32_t off_sacl  = ntfs_le32(sd + 0x0C);
    uint32_t off_dacl  = ntfs_le32(sd + 0x10);

    if (rev != 1u || (control & NTFS_SE_SELF_RELATIVE) == 0u) {
        return NTFS_ERR_CORRUPT;
    }
    if (off_owner != 0u && !validate_sid(sd, off_owner, sd_len)) {
        return NTFS_ERR_CORRUPT;
    }
    if (off_group != 0u && !validate_sid(sd, off_group, sd_len)) {
        return NTFS_ERR_CORRUPT;
    }
    if ((control & NTFS_SE_SACL_PRESENT) != 0u && off_sacl != 0u) {
        if (!validate_acl(sd, off_sacl, sd_len)) {
            return NTFS_ERR_CORRUPT;
        }
    }
    if ((control & NTFS_SE_DACL_PRESENT) != 0u && off_dacl != 0u) {
        if (!validate_acl(sd, off_dacl, sd_len)) {
            return NTFS_ERR_CORRUPT;
        }
    }
    return NTFS_OK;
}

static size_t write_sid(uint8_t *dst, uint8_t sub_cnt, const uint32_t *subs) {
    dst[0] = 1u; /* Revision */
    dst[1] = sub_cnt;
    /* SECURITY_NT_AUTHORITY = {0, 0, 0, 0, 0, 5} */
    dst[2] = 0; dst[3] = 0; dst[4] = 0; dst[5] = 0; dst[6] = 0; dst[7] = 5u;
    for (uint8_t i = 0; i < sub_cnt; ++i) {
        ntfs_put_le32(dst + 8u + (size_t)i * 4u, subs[i]);
    }
    return 8u + (size_t)sub_cnt * 4u;
}

static size_t write_allow_ace(uint8_t *dst, uint8_t ace_flags, uint32_t mask,
                              uint8_t sub_cnt, const uint32_t *subs) {
    size_t sid_len  = 8u + (size_t)sub_cnt * 4u;
    size_t ace_size = 8u + sid_len;
    dst[0] = 0x00u; /* ACCESS_ALLOWED_ACE_TYPE */
    dst[1] = ace_flags;
    ntfs_put_le16(dst + 2u, (uint16_t)ace_size);
    ntfs_put_le32(dst + 4u, mask);
    (void)write_sid(dst + 8u, sub_cnt, subs);
    return ace_size;
}

ntfs_err_t ntfs_sd_build_default(bool is_dir, uint8_t *out_buf, size_t cap,
                                 size_t *out_len) {
    /*
     * Layout:
     *   0x00 (20B): SECURITY_DESCRIPTOR_RELATIVE header
     *   0x14 (76B): DACL (8B hdr + SYSTEM 20B + Admins 24B + Users 24B)
     *   0x60 (16B): Owner SID (S-1-5-32-544 Administrators)
     *   0x70 (12B): Group SID (S-1-5-18 SYSTEM)
     * Total: 124 bytes.
     */
    const size_t total_len = 124u;
    if (out_len) {
        *out_len = total_len;
    }
    if (!out_buf) {
        return NTFS_OK;
    }
    if (cap < total_len) {
        return NTFS_ERR_RANGE;
    }

    memset(out_buf, 0, total_len);
    out_buf[0x00] = 1u; /* Revision */
    ntfs_put_le16(out_buf + 0x02,
                  (uint16_t)(NTFS_SE_SELF_RELATIVE | NTFS_SE_DACL_PRESENT |
                             NTFS_SE_DACL_AUTO_INHERITED));
    ntfs_put_le32(out_buf + 0x04, 0x60u); /* offset_owner */
    ntfs_put_le32(out_buf + 0x08, 0x70u); /* offset_group */
    ntfs_put_le32(out_buf + 0x0C, 0u);    /* offset_sacl */
    ntfs_put_le32(out_buf + 0x10, 0x14u); /* offset_dacl */

    /* DACL at 0x14 */
    uint8_t *dacl = out_buf + 0x14u;
    dacl[0] = 2u; /* ACL_REVISION */
    ntfs_put_le16(dacl + 2u, 76u); /* acl_size */
    ntfs_put_le16(dacl + 4u, 3u);  /* ace_count */

    uint8_t ace_flags = is_dir ? 0x03u : 0x00u; /* OBJECT_INHERIT | CONTAINER_INHERIT */
    const uint32_t sid_system[1] = { 18u };
    const uint32_t sid_admins[2] = { 32u, 544u };
    const uint32_t sid_users[2]  = { 32u, 545u };

    size_t pos = 8u;
    pos += write_allow_ace(dacl + pos, ace_flags, 0x001F01FFu, 1u, sid_system);
    pos += write_allow_ace(dacl + pos, ace_flags, 0x001F01FFu, 2u, sid_admins);
    pos += write_allow_ace(dacl + pos, ace_flags, 0x001200A9u, 2u, sid_users);
    NTFS_UNUSED(pos);

    /* Owner SID at 0x60: Administrators */
    (void)write_sid(out_buf + 0x60u, 2u, sid_admins);
    /* Group SID at 0x70: SYSTEM */
    (void)write_sid(out_buf + 0x70u, 1u, sid_system);

    return NTFS_OK;
}

/* ==========================================================================
 * $Secure ($SDS / $SDH / $SII) Operations
 * ========================================================================== */

static void parse_sd_hdr(const uint8_t *buf, ntfs_sd_hdr_t *out) {
    out->hash        = ntfs_le32(buf + 0x00);
    out->security_id = ntfs_le32(buf + 0x04);
    out->offset      = ntfs_le64(buf + 0x08);
    out->length      = ntfs_le32(buf + 0x10);
}

static void write_sd_hdr(uint8_t *buf, const ntfs_sd_hdr_t *hdr) {
    ntfs_put_le32(buf + 0x00, hdr->hash);
    ntfs_put_le32(buf + 0x04, hdr->security_id);
    ntfs_put_le64(buf + 0x08, hdr->offset);
    ntfs_put_le32(buf + 0x10, hdr->length);
}

ntfs_err_t ntfs_secure_lookup(ntfs_volume_t *vol, uint32_t security_id,
                              uint8_t *out_sd, size_t cap, size_t *out_len) {
    if (!vol || security_id < NTFS_SEC_ID_FIRST_VALID) {
        return NTFS_ERR_NOENT;
    }

    uint8_t key[4];
    ntfs_put_le32(key, security_id);

    uint8_t sii_data[32];
    size_t  sii_len = 0;
    ntfs_err_t err = ntfs_view_index_lookup(vol, NTFS_MFT_SECURE,
                                            NTFS_NAME_SII, 4u,
                                            NTFS_COLLATION_NTOFS_ULONG,
                                            key, sizeof(key),
                                            sii_data, sizeof(sii_data), &sii_len);
    if (err != NTFS_OK) {
        return err;
    }
    if (sii_len < NTFS_SDS_HDR_SIZE) {
        return NTFS_ERR_CORRUPT;
    }

    ntfs_sd_hdr_t idx_hdr;
    parse_sd_hdr(sii_data, &idx_hdr);
    if (idx_hdr.security_id != security_id ||
        idx_hdr.length < NTFS_SDS_HDR_SIZE + 20u ||
        idx_hdr.length > 0x20000u) {
        return NTFS_ERR_CORRUPT;
    }

    size_t sd_len = idx_hdr.length - NTFS_SDS_HDR_SIZE;
    if (out_len) {
        *out_len = sd_len;
    }

    ntfs_attr_handle_t sds;
    err = ntfs_attr_open(vol, NTFS_MFT_SECURE, NTFS_AT_DATA, NTFS_NAME_SDS, 4u, &sds);
    if (err != NTFS_OK) {
        return err;
    }

    uint8_t *entry_buf = (uint8_t *)malloc(idx_hdr.length);
    if (!entry_buf) {
        ntfs_attr_close(&sds);
        return NTFS_ERR_NOMEM;
    }

    bool ok = false;
    for (int attempt = 0; attempt < 2 && !ok; ++attempt) {
        uint64_t read_off = idx_hdr.offset;
        if (attempt == 1) {
            if (!ntfs_add_u64(idx_hdr.offset, NTFS_SDS_CHUNK_SIZE, &read_off)) {
                break;
            }
        }
        size_t nread = 0;
        if (ntfs_attr_pread(&sds, entry_buf, idx_hdr.length, read_off, &nread) == NTFS_OK &&
            nread == idx_hdr.length) {
            ntfs_sd_hdr_t disk_hdr;
            parse_sd_hdr(entry_buf, &disk_hdr);
            if (disk_hdr.security_id == security_id &&
                disk_hdr.hash == idx_hdr.hash &&
                disk_hdr.length == idx_hdr.length &&
                ntfs_sd_hash(entry_buf + NTFS_SDS_HDR_SIZE, (uint32_t)sd_len) == idx_hdr.hash) {
                ok = true;
            }
        }
    }

    ntfs_attr_close(&sds);
    if (!ok) {
        free(entry_buf);
        return NTFS_ERR_CORRUPT;
    }

    if (out_sd) {
        if (cap < sd_len) {
            free(entry_buf);
            return NTFS_ERR_RANGE;
        }
        memcpy(out_sd, entry_buf + NTFS_SDS_HDR_SIZE, sd_len);
    }

    free(entry_buf);
    return NTFS_OK;
}

ntfs_err_t ntfs_secure_insert(ntfs_volume_t *vol, const uint8_t *sd, size_t sd_len,
                              uint32_t *out_security_id) {
    if (!vol || !sd || !out_security_id) {
        return NTFS_ERR_INVAL;
    }
    if (vol->opts.read_only) {
        return NTFS_ERR_ROFS;
    }

    ntfs_err_t err = ntfs_sd_validate(sd, sd_len);
    if (err != NTFS_OK) {
        return err;
    }

    uint32_t hash = ntfs_sd_hash(sd, (uint32_t)sd_len);

    pthread_mutex_lock(&vol->secure_lock);

    ntfs_attr_handle_t sds;
    err = ntfs_attr_open(vol, NTFS_MFT_SECURE, NTFS_AT_DATA, NTFS_NAME_SDS, 4u, &sds);
    if (err != NTFS_OK) {
        pthread_mutex_unlock(&vol->secure_lock);
        return err;
    }

    /* Scan existing master 256 KiB halves in $SDS for deduplication, max_sec_id, and append offset */
    uint8_t *chunk = (uint8_t *)malloc(NTFS_SDS_CHUNK_SIZE);
    if (!chunk) {
        ntfs_attr_close(&sds);
        pthread_mutex_unlock(&vol->secure_lock);
        return NTFS_ERR_NOMEM;
    }

    uint32_t max_sec_id = NTFS_SEC_ID_FIRST_VALID - 1u;
    uint64_t append_off = 0u;
    uint64_t total_size = sds.data_size;

    for (uint64_t base = 0; base < total_size; base += NTFS_SDS_MIRROR_STRIDE) {
        size_t to_read = NTFS_SDS_CHUNK_SIZE;
        if (base + to_read > total_size) {
            to_read = (size_t)(total_size - base);
        }
        size_t nread = 0;
        err = ntfs_attr_pread(&sds, chunk, to_read, base, &nread);
        if (err != NTFS_OK) {
            free(chunk);
            ntfs_attr_close(&sds);
            pthread_mutex_unlock(&vol->secure_lock);
            return err;
        }

        size_t pos = 0;
        while (pos + NTFS_SDS_HDR_SIZE <= nread) {
            ntfs_sd_hdr_t h;
            parse_sd_hdr(chunk + pos, &h);
            if (h.length == 0u && h.hash == 0u && h.security_id == 0u) {
                append_off = base + pos;
                break;
            }
            if (h.length < NTFS_SDS_HDR_SIZE || h.length > 0x20000u || pos + h.length > nread) {
                append_off = base + pos;
                break;
            }
            /* Skip valid Windows tombstone/filler entries (sec_id < FIRST_VALID, e.g. 0) */
            if (h.security_id < NTFS_SEC_ID_FIRST_VALID) {
                pos = NTFS_ALIGN16(pos + h.length);
                append_off = base + pos;
                continue;
            }
            if (h.security_id > max_sec_id) {
                max_sec_id = h.security_id;
            }
            if (h.hash == hash && h.length == NTFS_SDS_HDR_SIZE + sd_len) {
                if (memcmp(chunk + pos + NTFS_SDS_HDR_SIZE, sd, sd_len) == 0) {
                    /* Verify matched security_id is actually indexed in $SII (repair if orphaned) */
                    uint8_t check_key[4];
                    ntfs_put_le32(check_key, h.security_id);
                    ntfs_err_t sii_chk = ntfs_view_index_lookup(
                        vol, NTFS_MFT_SECURE, NTFS_NAME_SII, 4u,
                        NTFS_COLLATION_NTOFS_ULONG,
                        check_key, sizeof(check_key), NULL, 0u, NULL);
                    if (sii_chk != NTFS_OK) {
                        uint8_t rep_sii[20];
                        write_sd_hdr(rep_sii, &h);
                        sii_chk = ntfs_view_index_insert(
                            vol, NTFS_MFT_SECURE, NTFS_NAME_SII, 4u,
                            NTFS_COLLATION_NTOFS_ULONG,
                            check_key, sizeof(check_key), rep_sii, sizeof(rep_sii));
                        if (sii_chk == NTFS_OK || sii_chk == NTFS_ERR_EXIST) {
                            uint8_t rep_sdh_k[8];
                            uint8_t rep_sdh_v[20];
                            ntfs_put_le32(rep_sdh_k + 0, h.hash);
                            ntfs_put_le32(rep_sdh_k + 4, h.security_id);
                            write_sd_hdr(rep_sdh_v, &h);
                            ntfs_err_t sdh_chk = ntfs_view_index_insert(
                                vol, NTFS_MFT_SECURE, NTFS_NAME_SDH, 4u,
                                NTFS_COLLATION_NTOFS_SECURITY_HASH,
                                rep_sdh_k, sizeof(rep_sdh_k), rep_sdh_v, sizeof(rep_sdh_v));
                            if (sdh_chk != NTFS_OK && sdh_chk != NTFS_ERR_EXIST) {
                                sii_chk = sdh_chk;
                            } else {
                                sii_chk = NTFS_OK;
                            }
                        }
                    }
                    if (sii_chk == NTFS_OK) {
                        *out_security_id = h.security_id;
                        free(chunk);
                        ntfs_attr_close(&sds);
                        pthread_mutex_unlock(&vol->secure_lock);
                        return NTFS_OK;
                    }
                }
            }
            pos = NTFS_ALIGN16(pos + h.length);
            append_off = base + pos;
        }
    }
    free(chunk);

    /* Allocate new security_id and compute aligned append offset within a 256 KiB master half */
    if (max_sec_id == UINT32_MAX) {
        ntfs_attr_close(&sds);
        pthread_mutex_unlock(&vol->secure_lock);
        return NTFS_ERR_NOSPC;
    }
    uint32_t new_sec_id  = max_sec_id + 1u;
    uint32_t entry_len   = (uint32_t)(NTFS_SDS_HDR_SIZE + sd_len);
    size_t   aligned_len = NTFS_ALIGN16(entry_len);
    uint64_t in_chunk    = append_off % NTFS_SDS_MIRROR_STRIDE;
    if (in_chunk >= NTFS_SDS_CHUNK_SIZE ||
        in_chunk + aligned_len + NTFS_SDS_HDR_SIZE > NTFS_SDS_CHUNK_SIZE) {
        append_off = ((append_off / NTFS_SDS_MIRROR_STRIDE) + 1u) * NTFS_SDS_MIRROR_STRIDE;
    }

    uint8_t *rec = (uint8_t *)calloc(1u, aligned_len);
    if (!rec) {
        ntfs_attr_close(&sds);
        pthread_mutex_unlock(&vol->secure_lock);
        return NTFS_ERR_NOMEM;
    }

    ntfs_sd_hdr_t new_hdr;
    new_hdr.hash        = hash;
    new_hdr.security_id = new_sec_id;
    new_hdr.offset      = append_off;
    new_hdr.length      = entry_len;
    write_sd_hdr(rec, &new_hdr);
    memcpy(rec + NTFS_SDS_HDR_SIZE, sd, sd_len);

    /* Write master copy and mirror copy (+256 KiB); zero master if mirror write fails */
    size_t nw = 0;
    err = ntfs_attr_pwrite(&sds, rec, aligned_len, append_off, &nw);
    if (err == NTFS_OK) {
        err = ntfs_attr_pwrite(&sds, rec, aligned_len,
                               append_off + NTFS_SDS_CHUNK_SIZE, &nw);
        if (err != NTFS_OK) {
            memset(rec, 0, aligned_len);
            (void)ntfs_attr_pwrite(&sds, rec, aligned_len, append_off, &nw);
        }
    }
    free(rec);
    ntfs_attr_close(&sds);
    if (err != NTFS_OK) {
        pthread_mutex_unlock(&vol->secure_lock);
        return err;
    }

    /* Insert into $SII (key = le32 security_id, data = 20B header) */
    uint8_t sii_key[4];
    uint8_t sii_val[20];
    ntfs_put_le32(sii_key, new_sec_id);
    write_sd_hdr(sii_val, &new_hdr);
    err = ntfs_view_index_insert(vol, NTFS_MFT_SECURE, NTFS_NAME_SII, 4u,
                                 NTFS_COLLATION_NTOFS_ULONG,
                                 sii_key, sizeof(sii_key),
                                 sii_val, sizeof(sii_val));
    if (err != NTFS_OK && err != NTFS_ERR_EXIST) {
        /* Roll back master + mirror $SDS entry so dedup never returns an unindexed ID */
        ntfs_attr_handle_t sds_rb;
        if (ntfs_attr_open(vol, NTFS_MFT_SECURE, NTFS_AT_DATA, NTFS_NAME_SDS, 4u, &sds_rb) == NTFS_OK) {
            uint8_t *zeros = (uint8_t *)calloc(1u, aligned_len);
            if (zeros) {
                (void)ntfs_attr_pwrite(&sds_rb, zeros, aligned_len, append_off, &nw);
                (void)ntfs_attr_pwrite(&sds_rb, zeros, aligned_len,
                                       append_off + NTFS_SDS_CHUNK_SIZE, &nw);
                free(zeros);
            }
            ntfs_attr_close(&sds_rb);
        }
        pthread_mutex_unlock(&vol->secure_lock);
        return err;
    }

    /* Insert into $SDH (key = (hash, sec_id), data = 20B SECURITY_DESCRIPTOR_HEADER) */
    uint8_t sdh_key[8];
    uint8_t sdh_val[20];
    ntfs_put_le32(sdh_key + 0, hash);
    ntfs_put_le32(sdh_key + 4, new_sec_id);
    write_sd_hdr(sdh_val, &new_hdr);
    err = ntfs_view_index_insert(vol, NTFS_MFT_SECURE, NTFS_NAME_SDH, 4u,
                                 NTFS_COLLATION_NTOFS_SECURITY_HASH,
                                 sdh_key, sizeof(sdh_key),
                                 sdh_val, sizeof(sdh_val));
    if (err != NTFS_OK && err != NTFS_ERR_EXIST) {
        /* Roll back $SII entry and master + mirror $SDS entry */
        (void)ntfs_view_index_delete(vol, NTFS_MFT_SECURE, NTFS_NAME_SII, 4u,
                                     NTFS_COLLATION_NTOFS_ULONG,
                                     sii_key, sizeof(sii_key));
        ntfs_attr_handle_t sds_rb;
        if (ntfs_attr_open(vol, NTFS_MFT_SECURE, NTFS_AT_DATA, NTFS_NAME_SDS, 4u, &sds_rb) == NTFS_OK) {
            uint8_t *zeros = (uint8_t *)calloc(1u, aligned_len);
            if (zeros) {
                (void)ntfs_attr_pwrite(&sds_rb, zeros, aligned_len, append_off, &nw);
                (void)ntfs_attr_pwrite(&sds_rb, zeros, aligned_len,
                                       append_off + NTFS_SDS_CHUNK_SIZE, &nw);
                free(zeros);
            }
            ntfs_attr_close(&sds_rb);
        }
        pthread_mutex_unlock(&vol->secure_lock);
        return err;
    }

    *out_security_id = new_sec_id;
    pthread_mutex_unlock(&vol->secure_lock);
    return NTFS_OK;
}

/* ==========================================================================
 * WSL POSIX Metadata EAs ($LXUID, $LXGID, $LXMOD, $LXDEV)
 * ========================================================================== */

ntfs_err_t ntfs_wsl_meta_read(ntfs_volume_t *vol, ntfs_mft_no_t mft_no,
                              ntfs_wsl_meta_t *out) {
    if (!vol || !out) {
        return NTFS_ERR_INVAL;
    }
    memset(out, 0, sizeof(*out));

    ntfs_attr_handle_t ea;
    ntfs_err_t err = ntfs_attr_open(vol, mft_no, NTFS_AT_EA, NULL, 0, &ea);
    if (err == NTFS_ERR_NOENT) {
        return NTFS_OK;
    }
    if (err != NTFS_OK) {
        return err;
    }

    size_t ea_size = (size_t)ea.data_size;
    if (ea_size == 0 || ea_size > 65536u) {
        ntfs_attr_close(&ea);
        return (ea_size == 0) ? NTFS_OK : NTFS_ERR_CORRUPT;
    }

    uint8_t *buf = (uint8_t *)malloc(ea_size);
    if (!buf) {
        ntfs_attr_close(&ea);
        return NTFS_ERR_NOMEM;
    }

    size_t nread = 0;
    err = ntfs_attr_pread(&ea, buf, ea_size, 0, &nread);
    ntfs_attr_close(&ea);
    if (err != NTFS_OK) {
        free(buf);
        return err;
    }

    ntfs_ea_entry_t ent;
    if (ntfs_ea_find(buf, nread, "$LXUID", &ent) == NTFS_OK && ent.value_len == 4u) {
        out->has_uid = true;
        out->uid     = (uid_t)ntfs_le32(ent.value);
    }
    if (ntfs_ea_find(buf, nread, "$LXGID", &ent) == NTFS_OK && ent.value_len == 4u) {
        out->has_gid = true;
        out->gid     = (gid_t)ntfs_le32(ent.value);
    }
    if (ntfs_ea_find(buf, nread, "$LXMOD", &ent) == NTFS_OK && ent.value_len == 4u) {
        out->has_mode = true;
        out->mode     = (mode_t)ntfs_le32(ent.value);
    }
    if (ntfs_ea_find(buf, nread, "$LXDEV", &ent) == NTFS_OK && ent.value_len == 8u) {
        uint32_t maj = ntfs_le32(ent.value + 0);
        uint32_t min = ntfs_le32(ent.value + 4);
        out->has_dev = true;
        out->rdev    = (uint64_t)makedev(maj, min);
    }

    free(buf);
    return NTFS_OK;
}

static bool ascii_ieq(const char *a, const char *b, size_t n) {
    for (size_t i = 0; i < n; ++i) {
        unsigned char ca = (unsigned char)a[i];
        unsigned char cb = (unsigned char)b[i];
        if (ca >= 'a' && ca <= 'z') {
            ca = (unsigned char)(ca - ('a' - 'A'));
        }
        if (cb >= 'a' && cb <= 'z') {
            cb = (unsigned char)(cb - ('a' - 'A'));
        }
        if (ca != cb) {
            return false;
        }
    }
    return true;
}

static bool is_wsl_ea_name(const char *name, uint8_t name_len) {
    if (name_len != 6u) {
        return false;
    }
    return ascii_ieq(name, "$LXUID", 6u) ||
           ascii_ieq(name, "$LXGID", 6u) ||
           ascii_ieq(name, "$LXMOD", 6u) ||
           ascii_ieq(name, "$LXDEV", 6u);
}

static ntfs_err_t append_ea_entry(uint8_t **buf, size_t *len, size_t *cap,
                                  uint8_t flags, const char *name, uint8_t name_len,
                                  const uint8_t *val, uint16_t val_len,
                                  uint16_t *packed_sz, uint16_t *need_cnt) {
    size_t raw_sz = 8u + (size_t)name_len + 1u + (size_t)val_len;
    size_t ent_sz = NTFS_ALIGN4(raw_sz);
    if (*len + ent_sz > 65536u) {
        return NTFS_ERR_NOSPC;
    }
    if (*buf == NULL || *len + ent_sz > *cap) {
        size_t ncap = (*cap == 0) ? 256u : (*cap * 2u);
        while (ncap < *len + ent_sz) {
            ncap *= 2u;
        }
        uint8_t *nb = (uint8_t *)realloc(*buf, ncap);
        if (!nb) {
            return NTFS_ERR_NOMEM;
        }
        *buf = nb;
        *cap = ncap;
    }

    uint8_t *p = *buf + *len;
    memset(p, 0, ent_sz);
    ntfs_put_le32(p + 0x00, (uint32_t)ent_sz);
    p[0x04] = flags;
    p[0x05] = name_len;
    ntfs_put_le16(p + 0x06, val_len);
    memcpy(p + 0x08, name, name_len);
    p[0x08 + name_len] = 0;
    if (val_len > 0) {
        memcpy(p + 0x08 + name_len + 1u, val, val_len);
    }

    *len += ent_sz;
    /* OS/2 packed EA size: 5 + name_len + val_len */
    size_t p_add = 5u + (size_t)name_len + (size_t)val_len;
    if ((size_t)(*packed_sz) + p_add <= UINT16_MAX) {
        *packed_sz = (uint16_t)(*packed_sz + p_add);
    }
    if ((flags & 0x80u) != 0u) {
        (*need_cnt)++;
    }
    return NTFS_OK;
}

/* Write updated $ATTRIBUTE_LIST bytes via ntfs_attr_pwrite (handles resident->non-resident auto-promotion). */
static ntfs_err_t sec_al_write_bytes(ntfs_volume_t *vol, ntfs_mft_no_t mft_no,
                                     const uint8_t *buf, size_t len) {
    ntfs_attr_handle_t al_h;
    ntfs_err_t err = ntfs_attr_open(vol, mft_no, NTFS_AT_ATTRIBUTE_LIST, NULL, 0, &al_h);
    if (err != NTFS_OK) {
        return err;
    }
    if (len > 0) {
        size_t nw = 0;
        err = ntfs_attr_pwrite(&al_h, buf, len, 0, &nw);
    }
    if (err == NTFS_OK && al_h.data_size > len) {
        err = ntfs_attr_truncate(&al_h, len);
    }
    ntfs_attr_close(&al_h);
    return err;
}

/* Splice live base-FRS $ATTRIBUTE_LIST record into orig_frs before rollback write. */
static bool sec_splice_live_al(uint8_t *orig_frs, const uint8_t *live_frs, size_t frs_size) {
    ntfs_attr_hdr_t lhdr, ohdr;
    size_t loff = 0, ooff = 0;
    if (ntfs_frs_find_attr(live_frs, frs_size, NTFS_AT_ATTRIBUTE_LIST, NULL, 0,
                           &lhdr, &loff) != NTFS_OK ||
        ntfs_frs_find_attr(orig_frs, frs_size, NTFS_AT_ATTRIBUTE_LIST, NULL, 0,
                           &ohdr, &ooff) != NTFS_OK) {
        return false;
    }
    if (!ntfs_range_ok(loff, lhdr.length, frs_size)) {
        return false;
    }
    ntfs_mft_hdr_t mhdr;
    if (ntfs_mft_parse_hdr(orig_frs, frs_size, &mhdr) != NTFS_OK) {
        return false;
    }
    if ((size_t)mhdr.bytes_in_use - (size_t)ohdr.length + (size_t)lhdr.length >
        (size_t)mhdr.bytes_allocated) {
        return false;
    }
    if (ntfs_frs_delete_attr_at(orig_frs, frs_size, ooff) != NTFS_OK ||
        ntfs_mft_parse_hdr(orig_frs, frs_size, &mhdr) != NTFS_OK) {
        return false;
    }
    size_t ins_off = mhdr.attrs_offset;
    ntfs_attr_iter_t it;
    if (ntfs_attr_iter_init(orig_frs, frs_size, &it) == NTFS_OK) {
        ntfs_attr_hdr_t ah;
        size_t aoff = 0;
        while (ntfs_attr_iter_next(&it, &ah, &aoff) == NTFS_OK) {
            if (ah.type > NTFS_AT_ATTRIBUTE_LIST) {
                ins_off = aoff;
                break;
            }
            ins_off = aoff + ah.length;
        }
    }
    memmove(orig_frs + ins_off + lhdr.length, orig_frs + ins_off,
            (size_t)mhdr.bytes_in_use - ins_off);
    memcpy(orig_frs + ins_off, live_frs + loff, lhdr.length);
    ntfs_put_le16(orig_frs + ins_off + 0x0E, ohdr.instance);
    mhdr.bytes_in_use += lhdr.length;
    return ntfs_mft_write_hdr(orig_frs, frs_size, &mhdr) == NTFS_OK;
}

/* Rebuild a non-resident $ATTRIBUTE_LIST for orig_al in fresh clusters and splice into orig_frs. */
static bool sec_rebuild_nr_al_into_orig(ntfs_volume_t *vol, ntfs_mft_no_t mft_no,
                                        uint8_t *orig_frs, size_t frs_size,
                                        const uint8_t *orig_al, size_t orig_al_len) {
    if (!vol->alloc || !orig_al || orig_al_len == 0u) {
        return false;
    }
    ntfs_attr_hdr_t ohdr;
    size_t ooff = 0;
    if (ntfs_frs_find_attr(orig_frs, frs_size, NTFS_AT_ATTRIBUTE_LIST, NULL, 0,
                           &ohdr, &ooff) != NTFS_OK) {
        return false;
    }
    uint16_t orig_inst = ohdr.instance;
    uint32_t bpc = vol->boot.bytes_per_cluster;
    uint64_t clusters = (orig_al_len + (size_t)bpc - 1u) / (size_t)bpc;
    uint64_t alloc_bytes = clusters * (uint64_t)bpc;

    ntfs_runlist_t fresh_rl;
    ntfs_runlist_init(&fresh_rl);
    if (ntfs_alloc_clusters(vol->alloc, clusters, 0, 0, NTFS_ALLOC_DATA, &fresh_rl) != NTFS_OK) {
        ntfs_runlist_free(&fresh_rl);
        return false;
    }

    uint8_t *wbuf = (uint8_t *)calloc(1u, (size_t)alloc_bytes);
    if (!wbuf) {
        (void)ntfs_free_clusters(vol->alloc, &fresh_rl);
        ntfs_runlist_free(&fresh_rl);
        return false;
    }
    memcpy(wbuf, orig_al, orig_al_len);
    ntfs_err_t err = NTFS_OK;
    uint64_t off_in_buf = 0;
    for (size_t r = 0; err == NTFS_OK && r < fresh_rl.count && off_in_buf < alloc_bytes; ++r) {
        uint64_t run_bytes = fresh_rl.runs[r].len * (uint64_t)bpc;
        if (run_bytes > alloc_bytes - off_in_buf) {
            run_bytes = alloc_bytes - off_in_buf;
        }
        if (fresh_rl.runs[r].lcn < 0) {
            err = NTFS_ERR_CORRUPT;
            break;
        }
        err = ntfs_io_pwrite(vol->io, wbuf + off_in_buf, (size_t)run_bytes,
                             (uint64_t)fresh_rl.runs[r].lcn * (uint64_t)bpc);
        off_in_buf += run_bytes;
    }
    free(wbuf);
    if (err != NTFS_OK || off_in_buf < alloc_bytes) {
        (void)ntfs_free_clusters(vol->alloc, &fresh_rl);
        ntfs_runlist_free(&fresh_rl);
        return false;
    }

    size_t mp_len = 0;
    if (ntfs_runlist_encode(&fresh_rl, 0, fresh_rl.count, NULL, 0, &mp_len) != NTFS_OK) {
        (void)ntfs_free_clusters(vol->alloc, &fresh_rl);
        ntfs_runlist_free(&fresh_rl);
        return false;
    }
    uint8_t *mp_buf = (uint8_t *)malloc(mp_len);
    if (!mp_buf || ntfs_runlist_encode(&fresh_rl, 0, fresh_rl.count, mp_buf, mp_len, &mp_len) != NTFS_OK) {
        free(mp_buf);
        (void)ntfs_free_clusters(vol->alloc, &fresh_rl);
        ntfs_runlist_free(&fresh_rl);
        return false;
    }

    size_t al_rec_len = NTFS_ALIGN8(0x40u + mp_len);
    ntfs_mft_hdr_t mhdr;
    if (ntfs_mft_parse_hdr(orig_frs, frs_size, &mhdr) != NTFS_OK ||
        (size_t)mhdr.bytes_in_use - (size_t)ohdr.length + al_rec_len > (size_t)mhdr.bytes_allocated) {
        free(mp_buf);
        (void)ntfs_free_clusters(vol->alloc, &fresh_rl);
        ntfs_runlist_free(&fresh_rl);
        return false;
    }

    uint8_t *al_rec = (uint8_t *)calloc(1u, al_rec_len);
    if (!al_rec) {
        free(mp_buf);
        (void)ntfs_free_clusters(vol->alloc, &fresh_rl);
        ntfs_runlist_free(&fresh_rl);
        return false;
    }
    ntfs_put_le32(al_rec + 0x00, NTFS_AT_ATTRIBUTE_LIST);
    ntfs_put_le32(al_rec + 0x04, (uint32_t)al_rec_len);
    al_rec[0x08] = 1u;
    al_rec[0x09] = 0u;
    ntfs_put_le16(al_rec + 0x0A, 0x40u);
    ntfs_put_le16(al_rec + 0x0C, 0u);
    ntfs_put_le16(al_rec + 0x0E, orig_inst);
    ntfs_put_sle64(al_rec + 0x10, 0);
    ntfs_put_sle64(al_rec + 0x18, (ntfs_vcn_t)(clusters - 1u));
    ntfs_put_le16(al_rec + 0x20, 0x40u);
    ntfs_put_le16(al_rec + 0x22, 0u);
    ntfs_put_le64(al_rec + 0x28, alloc_bytes);
    ntfs_put_le64(al_rec + 0x30, (uint64_t)orig_al_len);
    ntfs_put_le64(al_rec + 0x38, (uint64_t)orig_al_len);
    memcpy(al_rec + 0x40u, mp_buf, mp_len);
    free(mp_buf);

    uint8_t *cand_frs = (uint8_t *)malloc(frs_size);
    if (!cand_frs) {
        free(al_rec);
        (void)ntfs_free_clusters(vol->alloc, &fresh_rl);
        ntfs_runlist_free(&fresh_rl);
        return false;
    }
    memcpy(cand_frs, orig_frs, frs_size);
    bool ok = false;
    if (ntfs_frs_delete_attr_at(cand_frs, frs_size, ooff) == NTFS_OK &&
        ntfs_mft_parse_hdr(cand_frs, frs_size, &mhdr) == NTFS_OK) {
        size_t ins_off = mhdr.attrs_offset;
        ntfs_attr_iter_t it;
        if (ntfs_attr_iter_init(cand_frs, frs_size, &it) == NTFS_OK) {
            ntfs_attr_hdr_t ah;
            size_t aoff = 0;
            while (ntfs_attr_iter_next(&it, &ah, &aoff) == NTFS_OK) {
                if (ah.type > NTFS_AT_ATTRIBUTE_LIST) {
                    ins_off = aoff;
                    break;
                }
                ins_off = aoff + ah.length;
            }
        }
        memmove(cand_frs + ins_off + al_rec_len, cand_frs + ins_off,
                (size_t)mhdr.bytes_in_use - ins_off);
        memcpy(cand_frs + ins_off, al_rec, al_rec_len);
        mhdr.bytes_in_use += (uint32_t)al_rec_len;
        if (ntfs_mft_write_hdr(cand_frs, frs_size, &mhdr) == NTFS_OK &&
            ntfs_mft_write_record(vol, mft_no, cand_frs) == NTFS_OK) {
            memcpy(orig_frs, cand_frs, frs_size);
            ok = true;
        }
    }
    free(cand_frs);
    free(al_rec);
    if (!ok) {
        (void)ntfs_free_clusters(vol->alloc, &fresh_rl);
    }
    ntfs_runlist_free(&fresh_rl);
    return ok;
}

/* Deferred post-commit cleanup of old unnamed $EA_INFORMATION / $EA in extension FRSs. */
static void sec_clean_ext_ea(ntfs_volume_t *vol, size_t frs_size,
                             const ntfs_mft_no_t *ext_nos, size_t ext_cnt) {
    if (!ext_nos || ext_cnt == 0u) {
        return;
    }
    uint8_t *efrs = (uint8_t *)malloc(frs_size);
    if (!efrs) {
        return;
    }
    for (size_t i = 0; i < ext_cnt; ++i) {
        ntfs_mft_no_t eno = ext_nos[i];
        if (ntfs_mft_read_record(vol, eno, efrs) != NTFS_OK) {
            continue;
        }
        ntfs_attr_hdr_t eah;
        size_t eaoff = 0;
        bool emod = false;
        while (ntfs_frs_find_attr(efrs, frs_size, NTFS_AT_EA_INFORMATION, NULL, 0,
                                  &eah, &eaoff) == NTFS_OK) {
            (void)ntfs_frs_delete_attr_at(efrs, frs_size, eaoff);
            emod = true;
        }
        while (ntfs_frs_find_attr(efrs, frs_size, NTFS_AT_EA, NULL, 0,
                                  &eah, &eaoff) == NTFS_OK) {
            (void)ntfs_frs_delete_attr_at(efrs, frs_size, eaoff);
            emod = true;
        }
        if (emod) {
            ntfs_attr_iter_t eit;
            bool has_any = (ntfs_attr_iter_init(efrs, frs_size, &eit) == NTFS_OK &&
                            ntfs_attr_iter_next(&eit, &eah, &eaoff) == NTFS_OK);
            if (!has_any && eno >= NTFS_FIRST_USER_MFT) {
                (void)ntfs_mft_free_record(vol, eno);
            } else {
                (void)ntfs_mft_write_record(vol, eno, efrs);
            }
        }
    }
    free(efrs);
}

static void sec_sync_parent_i30_ea_size(ntfs_volume_t *vol, ntfs_mft_no_t mft_no,
                                        const uint8_t *frs, size_t frs_size,
                                        ntfs_mft_ref_t file_ref) {
    ntfs_attr_iter_t it;
    ntfs_attr_hdr_t ah;
    size_t aoff = 0;
    if (ntfs_attr_iter_init(frs, frs_size, &it) == NTFS_OK) {
        while (ntfs_attr_iter_next(&it, &ah, &aoff) == NTFS_OK) {
            if (ah.type != NTFS_AT_FILE_NAME || ah.non_resident != 0u) {
                continue;
            }
            size_t voff = aoff + ah.value_offset;
            if (!ntfs_range_ok(voff, ah.value_length, frs_size)) {
                continue;
            }
            ntfs_file_name_t fn;
            if (ntfs_file_name_parse(frs + voff, ah.value_length, &fn) != NTFS_OK) {
                continue;
            }
            if ((fn.file_attributes & NTFS_FA_REPARSE_POINT) == 0u) {
                ntfs_mft_no_t parent_no = NTFS_MFT_NO(fn.parent_dir);
                if (parent_no != mft_no) {
                    (void)ntfs_dir_update_fn(vol, parent_no, file_ref, &fn);
                }
            }
        }
    }
}

ntfs_err_t ntfs_wsl_meta_write(ntfs_volume_t *vol, ntfs_mft_no_t mft_no,
                               const ntfs_wsl_meta_t *meta) {
    if (!vol || !meta) {
        return NTFS_ERR_INVAL;
    }
    if (vol->opts.read_only) {
        return NTFS_ERR_ROFS;
    }

    uint8_t *new_ea  = NULL;
    size_t   new_len = 0;
    size_t   new_cap = 0;
    uint16_t packed_sz = 0;
    uint16_t need_cnt  = 0;

    /* Preserve any existing non-$LX* EAs (propagate read/open/alloc errors instead of wiping) */
    ntfs_attr_handle_t old_ea;
    ntfs_err_t oerr = ntfs_attr_open(vol, mft_no, NTFS_AT_EA, NULL, 0, &old_ea);
    if (oerr != NTFS_OK && oerr != NTFS_ERR_NOENT) {
        return oerr;
    }
    if (oerr == NTFS_OK) {
        if (old_ea.data_size > 65536u) {
            ntfs_attr_close(&old_ea);
            return NTFS_ERR_CORRUPT;
        }
        size_t old_size = (size_t)old_ea.data_size;
        if (old_size > 0) {
            uint8_t *obuf = (uint8_t *)malloc(old_size);
            if (!obuf) {
                ntfs_attr_close(&old_ea);
                return NTFS_ERR_NOMEM;
            }
            size_t nr = 0;
            ntfs_err_t rerr = ntfs_attr_pread(&old_ea, obuf, old_size, 0, &nr);
            if (rerr != NTFS_OK) {
                free(obuf);
                ntfs_attr_close(&old_ea);
                return rerr;
            }
            size_t pos = 0;
            while (pos + 8u <= nr) {
                uint32_t next_off = ntfs_le32(obuf + pos);
                uint8_t  flags    = obuf[pos + 4u];
                uint8_t  nlen     = obuf[pos + 5u];
                uint16_t vlen     = ntfs_le16(obuf + pos + 6u);
                size_t   min_sz   = 8u + (size_t)nlen + 1u + (size_t)vlen;
                if (pos + min_sz > nr) {
                    break;
                }
                if (!is_wsl_ea_name((const char *)(obuf + pos + 8u), nlen)) {
                    ntfs_err_t aerr = append_ea_entry(
                        &new_ea, &new_len, &new_cap, flags,
                        (const char *)(obuf + pos + 8u), nlen,
                        obuf + pos + 8u + nlen + 1u, vlen,
                        &packed_sz, &need_cnt);
                    if (aerr != NTFS_OK) {
                        free(obuf);
                        free(new_ea);
                        ntfs_attr_close(&old_ea);
                        return aerr;
                    }
                }
                if (next_off == 0u) {
                    break;
                }
                if (next_off < min_sz || pos + next_off > nr) {
                    break;
                }
                pos += next_off;
            }
            free(obuf);
        }
        ntfs_attr_close(&old_ea);
    }

    /* Append requested $LX* EAs */
    ntfs_err_t err = NTFS_OK;
    if (meta->has_uid) {
        uint8_t v[4];
        ntfs_put_le32(v, (uint32_t)meta->uid);
        err = append_ea_entry(&new_ea, &new_len, &new_cap, 0u, "$LXUID", 6u,
                              v, 4u, &packed_sz, &need_cnt);
    }
    if (err == NTFS_OK && meta->has_gid) {
        uint8_t v[4];
        ntfs_put_le32(v, (uint32_t)meta->gid);
        err = append_ea_entry(&new_ea, &new_len, &new_cap, 0u, "$LXGID", 6u,
                              v, 4u, &packed_sz, &need_cnt);
    }
    if (err == NTFS_OK && meta->has_mode) {
        uint8_t v[4];
        ntfs_put_le32(v, (uint32_t)meta->mode);
        err = append_ea_entry(&new_ea, &new_len, &new_cap, 0u, "$LXMOD", 6u,
                              v, 4u, &packed_sz, &need_cnt);
    }
    if (err == NTFS_OK && meta->has_dev) {
        uint8_t v[8];
        ntfs_put_le32(v + 0, (uint32_t)major((dev_t)meta->rdev));
        ntfs_put_le32(v + 4, (uint32_t)minor((dev_t)meta->rdev));
        err = append_ea_entry(&new_ea, &new_len, &new_cap, 0u, "$LXDEV", 6u,
                              v, 8u, &packed_sz, &need_cnt);
    }
    if (err != NTFS_OK) {
        free(new_ea);
        return err;
    }

    size_t frs_size = vol->boot.mft_record_size;
    uint8_t *frs = (uint8_t *)malloc(frs_size);
    uint8_t *orig_frs = (uint8_t *)malloc(frs_size);
    if (!frs || !orig_frs) {
        free(frs);
        free(orig_frs);
        free(new_ea);
        return NTFS_ERR_NOMEM;
    }

    err = ntfs_mft_read_record(vol, mft_no, frs);
    if (err != NTFS_OK) {
        free(orig_frs);
        free(frs);
        free(new_ea);
        return err;
    }

    ntfs_mft_hdr_t mhdr;
    ntfs_mft_ref_t file_ref = NTFS_MAKE_MFT_REF(mft_no, 0);
    if (ntfs_mft_parse_hdr(frs, frs_size, &mhdr) == NTFS_OK) {
        file_ref = NTFS_MAKE_MFT_REF(mft_no, mhdr.sequence_number);
    }

    /* Collect old non-resident $EA runlist (across base or extension FRSs); defer free until commit */
    ntfs_runlist_t old_ea_rl;
    ntfs_runlist_init(&old_ea_rl);
    bool has_old_nr_ea = false;
    {
        ntfs_attr_handle_t old_nr;
        if (ntfs_attr_open(vol, mft_no, NTFS_AT_EA, NULL, 0, &old_nr) == NTFS_OK) {
            if (old_nr.non_resident && ntfs_runlist_merge(&old_ea_rl, &old_nr.runlist) == NTFS_OK) {
                has_old_nr_ea = true;
            }
            ntfs_attr_close(&old_nr);
        }
    }

    /* Pre-spill on unmodified base FRS before deleting anything so rollback snapshot is always valid */
    if (new_len > 0) {
        const size_t min_need = 32u + 80u + 64u; /* 32B $EA_INFO + 80B non-res $EA hdr + 64B AL growth */
        const size_t res_need = (new_len <= frs_size) ? (32u + NTFS_ALIGN8(24u + new_len) + 64u) : 0u;
        for (int sp = 0; sp < 4; ++sp) {
            ntfs_mft_hdr_t chdr;
            if (ntfs_mft_parse_hdr(frs, frs_size, &chdr) != NTFS_OK) {
                err = NTFS_ERR_CORRUPT;
                break;
            }
            size_t base_ea_bytes = 0;
            ntfs_attr_iter_t it;
            if (ntfs_attr_iter_init(frs, frs_size, &it) == NTFS_OK) {
                ntfs_attr_hdr_t ah_s;
                size_t aoff_s = 0;
                while (ntfs_attr_iter_next(&it, &ah_s, &aoff_s) == NTFS_OK) {
                    if ((ah_s.type == NTFS_AT_EA_INFORMATION || ah_s.type == NTFS_AT_EA) &&
                        ah_s.name_length == 0u) {
                        base_ea_bytes += ah_s.length;
                    }
                }
            }
            size_t raw_free = (chdr.bytes_allocated > chdr.bytes_in_use)
                                  ? (size_t)(chdr.bytes_allocated - chdr.bytes_in_use)
                                  : 0u;
            size_t free_after_del = raw_free + base_ea_bytes;
            ntfs_attr_hdr_t al_chk_h;
            size_t al_chk_o = 0;
            bool nr_al_tight = (raw_free < 24u &&
                                ntfs_frs_find_attr(frs, frs_size, NTFS_AT_ATTRIBUTE_LIST, NULL, 0,
                                                   &al_chk_h, &al_chk_o) == NTFS_OK &&
                                al_chk_h.non_resident != 0u);
            bool want_spill = (free_after_del < min_need) || nr_al_tight ||
                              (res_need > 0u && res_need <= frs_size / 2u &&
                               free_after_del < res_need);
            if (!want_spill) {
                break;
            }
            ntfs_err_t serr = ntfs_mft_spill_to_extension(vol, mft_no, frs);
            if (serr != NTFS_OK) {
                if (free_after_del < min_need || nr_al_tight) {
                    err = serr;
                }
                break;
            }
        }
        if (err != NTFS_OK) {
            ntfs_runlist_free(&old_ea_rl);
            free(orig_frs);
            free(frs);
            free(new_ea);
            return err;
        }
    }

    /* Snapshot post-spill base FRS & $ATTRIBUTE_LIST (and record ext FRSs to clean after commit) */
    memcpy(orig_frs, frs, frs_size);

    bool     has_al      = false;
    bool     orig_al_nr  = false;
    uint8_t *orig_al     = NULL;
    size_t   orig_al_len = 0;
    ntfs_mft_no_t *old_ext_nos = NULL;
    size_t         old_ext_cnt = 0;
    size_t         old_ext_cap = 0;

    ntfs_attr_hdr_t ah;
    size_t aoff = 0;
    if (ntfs_frs_find_attr(frs, frs_size, NTFS_AT_ATTRIBUTE_LIST, NULL, 0, &ah, &aoff) == NTFS_OK) {
        has_al     = true;
        orig_al_nr = (ah.non_resident != 0u);
        ntfs_attr_handle_t al_h;
        err = ntfs_attr_open(vol, mft_no, NTFS_AT_ATTRIBUTE_LIST, NULL, 0, &al_h);
        if (err == NTFS_OK) {
            if (al_h.data_size > 262144u) {
                err = NTFS_ERR_CORRUPT;
            } else if (al_h.data_size > 0u) {
                orig_al = (uint8_t *)malloc((size_t)al_h.data_size);
                if (!orig_al) {
                    err = NTFS_ERR_NOMEM;
                } else {
                    size_t got = 0;
                    err = ntfs_attr_pread(&al_h, orig_al, (size_t)al_h.data_size, 0, &got);
                    if (err == NTFS_OK) {
                        orig_al_len = got;
                    }
                }
            }
            ntfs_attr_close(&al_h);
        }
        if (err != NTFS_OK) {
            free(orig_al);
            ntfs_runlist_free(&old_ea_rl);
            free(orig_frs);
            free(frs);
            free(new_ea);
            return err;
        }
        /* Record extension FRSs holding old $EA_INFORMATION / $EA (defer mutation until commit) */
        size_t pos = 0;
        while (orig_al && pos + 26u <= orig_al_len) {
            uint32_t etype = ntfs_le32(orig_al + pos + 0x00);
            uint16_t elen  = ntfs_le16(orig_al + pos + 0x04);
            uint8_t  enlen = orig_al[pos + 0x06];
            ntfs_mft_ref_t eref = ntfs_le64(orig_al + pos + 0x10);
            if (elen < 26u || (elen & 7u) != 0u || pos + elen > orig_al_len) {
                break;
            }
            if ((etype == NTFS_AT_EA_INFORMATION || etype == NTFS_AT_EA) && enlen == 0u) {
                ntfs_mft_no_t eno = NTFS_MFT_NO(eref);
                if (eno != mft_no) {
                    bool dup = false;
                    for (size_t j = 0; j < old_ext_cnt; ++j) {
                        if (old_ext_nos[j] == eno) {
                            dup = true;
                            break;
                        }
                    }
                    if (!dup) {
                        if (old_ext_cnt == old_ext_cap) {
                            size_t ncap = (old_ext_cap == 0u) ? 4u : (old_ext_cap * 2u);
                            ntfs_mft_no_t *nb = (ntfs_mft_no_t *)realloc(
                                old_ext_nos, ncap * sizeof(ntfs_mft_no_t));
                            if (nb) {
                                old_ext_nos = nb;
                                old_ext_cap = ncap;
                            }
                        }
                        if (old_ext_cnt < old_ext_cap) {
                            old_ext_nos[old_ext_cnt++] = eno;
                        }
                    }
                }
            }
            pos += elen;
        }
    }

    /* Mutate in-memory base FRS: delete old $EA_INFORMATION / $EA and update $FILE_NAME */
    while (ntfs_frs_find_attr(frs, frs_size, NTFS_AT_EA_INFORMATION, NULL, 0, &ah, &aoff) == NTFS_OK) {
        (void)ntfs_frs_delete_attr_at(frs, frs_size, aoff);
    }
    while (ntfs_frs_find_attr(frs, frs_size, NTFS_AT_EA, NULL, 0, &ah, &aoff) == NTFS_OK) {
        (void)ntfs_frs_delete_attr_at(frs, frs_size, aoff);
    }

    {
        ntfs_attr_iter_t it;
        if (ntfs_attr_iter_init(frs, frs_size, &it) == NTFS_OK) {
            while (ntfs_attr_iter_next(&it, &ah, &aoff) == NTFS_OK) {
                if (ah.type != NTFS_AT_FILE_NAME || ah.non_resident != 0u) {
                    continue;
                }
                size_t voff = aoff + ah.value_offset;
                if (!ntfs_range_ok(voff, ah.value_length, frs_size)) {
                    continue;
                }
                ntfs_file_name_t fn;
                if (ntfs_file_name_parse(frs + voff, ah.value_length, &fn) != NTFS_OK) {
                    continue;
                }
                if ((fn.file_attributes & NTFS_FA_REPARSE_POINT) == 0u) {
                    fn.ea_or_reparse_tag = (new_len > 0) ? (uint32_t)packed_sz : 0u;
                    size_t out_l = 0;
                    (void)ntfs_file_name_serialize(&fn, frs + voff, ah.value_length, &out_l);
                }
            }
        }
    }

    bool     need_pwrite = false;
    uint16_t eai_inst    = 0;
    uint16_t ea_inst     = 0;
    if (new_len > 0) {
        uint8_t ea_info[8];
        ntfs_put_le16(ea_info + 0x00, packed_sz);
        ntfs_put_le16(ea_info + 0x02, need_cnt);
        ntfs_put_le32(ea_info + 0x04, (uint32_t)new_len);

        err = ntfs_frs_insert_resident_attr(frs, frs_size, NTFS_AT_EA_INFORMATION,
                                            NULL, 0, 0u, ea_info, sizeof(ea_info));
        if (err == NTFS_OK) {
            ntfs_attr_hdr_t eai_h;
            size_t eai_off = 0;
            if (ntfs_frs_find_attr(frs, frs_size, NTFS_AT_EA_INFORMATION, NULL, 0,
                                   &eai_h, &eai_off) == NTFS_OK) {
                eai_inst = eai_h.instance;
            }
            if (new_len <= frs_size) {
                err = ntfs_frs_insert_resident_attr(frs, frs_size, NTFS_AT_EA,
                                                    NULL, 0, 0u, new_ea, new_len);
            } else {
                err = NTFS_ERR_NOSPC;
            }
            if (err == NTFS_ERR_NOSPC) {
                err = ntfs_frs_insert_resident_attr(frs, frs_size, NTFS_AT_EA,
                                                    NULL, 0, 0u, NULL, 0u);
                if (err == NTFS_OK) {
                    need_pwrite = true;
                }
            }
            if (err == NTFS_OK) {
                ntfs_attr_hdr_t ea_h;
                size_t ea_off = 0;
                if (ntfs_frs_find_attr(frs, frs_size, NTFS_AT_EA, NULL, 0,
                                       &ea_h, &ea_off) == NTFS_OK) {
                    ea_inst = ea_h.instance;
                }
            }
        }
    }

    /* Build new $ATTRIBUTE_LIST bytes in memory before touching disk */
    uint8_t *new_al     = NULL;
    size_t   new_al_len = 0;
    if (err == NTFS_OK && has_al) {
        new_al = (uint8_t *)malloc(orig_al_len + 64u);
        if (!new_al) {
            err = NTFS_ERR_NOMEM;
        } else {
            uint8_t eai_ent[32], ea_ent[32];
            memset(eai_ent, 0, sizeof(eai_ent));
            ntfs_put_le32(eai_ent + 0x00, NTFS_AT_EA_INFORMATION);
            ntfs_put_le16(eai_ent + 0x04, 32u);
            eai_ent[0x06] = 0u;
            eai_ent[0x07] = 26u;
            ntfs_put_sle64(eai_ent + 0x08, 0);
            ntfs_put_le64(eai_ent + 0x10, file_ref);
            ntfs_put_le16(eai_ent + 0x18, eai_inst);

            memset(ea_ent, 0, sizeof(ea_ent));
            ntfs_put_le32(ea_ent + 0x00, NTFS_AT_EA);
            ntfs_put_le16(ea_ent + 0x04, 32u);
            ea_ent[0x06] = 0u;
            ea_ent[0x07] = 26u;
            ntfs_put_sle64(ea_ent + 0x08, 0);
            ntfs_put_le64(ea_ent + 0x10, file_ref);
            ntfs_put_le16(ea_ent + 0x18, ea_inst);

            bool ins_eai = (new_len == 0u);
            bool ins_ea  = (new_len == 0u);
            size_t pos   = 0;
            while (orig_al && pos + 26u <= orig_al_len) {
                uint32_t etype = ntfs_le32(orig_al + pos + 0x00);
                uint16_t elen  = ntfs_le16(orig_al + pos + 0x04);
                uint8_t  enlen = orig_al[pos + 0x06];
                if (elen < 26u || (elen & 7u) != 0u || pos + elen > orig_al_len) {
                    break;
                }
                if ((etype == NTFS_AT_EA_INFORMATION || etype == NTFS_AT_EA) && enlen == 0u) {
                    pos += elen;
                    continue;
                }
                if (!ins_eai && etype > NTFS_AT_EA_INFORMATION) {
                    memcpy(new_al + new_al_len, eai_ent, 32u);
                    new_al_len += 32u;
                    ins_eai = true;
                }
                if (!ins_ea && etype > NTFS_AT_EA) {
                    memcpy(new_al + new_al_len, ea_ent, 32u);
                    new_al_len += 32u;
                    ins_ea = true;
                }
                memcpy(new_al + new_al_len, orig_al + pos, elen);
                new_al_len += elen;
                pos += elen;
            }
            if (!ins_eai) {
                memcpy(new_al + new_al_len, eai_ent, 32u);
                new_al_len += 32u;
            }
            if (!ins_ea) {
                memcpy(new_al + new_al_len, ea_ent, 32u);
                new_al_len += 32u;
            }
        }
    }

    /* Replace resident $ATTRIBUTE_LIST in-memory when it fits (atomic single-FRS commit);
     * otherwise defer to sec_al_write_bytes (auto-promotes resident AL on overflow). */
    bool al_pwrite_after = orig_al_nr;
    if (err == NTFS_OK && has_al && !orig_al_nr && new_al) {
        ntfs_attr_hdr_t ral_hdr;
        size_t ral_off = 0;
        ntfs_mft_hdr_t chdr;
        if (ntfs_frs_find_attr(frs, frs_size, NTFS_AT_ATTRIBUTE_LIST, NULL, 0,
                               &ral_hdr, &ral_off) == NTFS_OK &&
            ntfs_mft_parse_hdr(frs, frs_size, &chdr) == NTFS_OK) {
            size_t new_al_attr_len = NTFS_ALIGN8(24u + new_al_len);
            size_t free_bytes      = (chdr.bytes_allocated > chdr.bytes_in_use)
                                         ? (size_t)(chdr.bytes_allocated - chdr.bytes_in_use)
                                         : 0u;
            if (new_al_attr_len <= (size_t)ral_hdr.length + free_bytes) {
                (void)ntfs_frs_delete_attr_at(frs, frs_size, ral_off);
                err = ntfs_frs_insert_resident_attr(frs, frs_size, NTFS_AT_ATTRIBUTE_LIST,
                                                    NULL, 0, 0u, new_al, new_al_len);
            } else {
                al_pwrite_after = true;
            }
        }
    }

    /* Commit base FRS -> $ATTRIBUTE_LIST (if non-res or promoted) -> $EA payload (if non-res) */
    bool base_written   = false;
    bool pwrite_started = false;
    if (err == NTFS_OK) {
        err = ntfs_mft_write_record(vol, mft_no, frs);
        if (err == NTFS_OK) {
            base_written = true;
        }
    }
    if (err == NTFS_OK && has_al && al_pwrite_after) {
        err = sec_al_write_bytes(vol, mft_no, new_al, new_al_len);
    }
    if (err == NTFS_OK && need_pwrite) {
        pwrite_started = true;
        ntfs_attr_handle_t eah;
        err = ntfs_attr_open(vol, mft_no, NTFS_AT_EA, NULL, 0, &eah);
        if (err == NTFS_OK) {
            size_t nw = 0;
            err = ntfs_attr_pwrite(&eah, new_ea, new_len, 0, &nw);
            ntfs_attr_close(&eah);
        }
    }

    if (err == NTFS_OK) {
        /* Commit succeeded: clean old extension FRSs, free old non-res $EA clusters, sync parent $I30 */
        sec_clean_ext_ea(vol, frs_size, old_ext_nos, old_ext_cnt);
        if (has_old_nr_ea && vol->alloc) {
            (void)ntfs_free_clusters(vol->alloc, &old_ea_rl);
        }
        sec_sync_parent_i30_ea_size(vol, mft_no, frs, frs_size, file_ref);
    } else if (base_written) {
        /* Roll back cleanly to post-spill snapshot (old ext FRSs & old_ea_rl were never touched).
         * Always capture newly allocated clusters first, restore orig_frs, and ONLY THEN free them. */
        ntfs_runlist_t rb_al_rl, rb_ea_rl;
        ntfs_runlist_init(&rb_al_rl);
        ntfs_runlist_init(&rb_ea_rl);
        bool free_rb_al     = false;
        bool free_rb_ea     = false;
        bool can_write_orig = true;

        if (pwrite_started) {
            ntfs_attr_handle_t cur_ea;
            if (ntfs_attr_open(vol, mft_no, NTFS_AT_EA, NULL, 0, &cur_ea) == NTFS_OK) {
                if (cur_ea.non_resident && ntfs_runlist_merge(&rb_ea_rl, &cur_ea.runlist) == NTFS_OK) {
                    free_rb_ea = true;
                }
                ntfs_attr_close(&cur_ea);
            }
        }

        ntfs_err_t al_rb_err = NTFS_ERR_INVAL;
        bool wrote_orig      = false;
        uint8_t *live_al     = NULL;
        size_t   live_al_len = 0;
        if (has_al && orig_al_nr && orig_al) {
            /* Inspect live base FRS before mutating AL (in-pwrite spill may have demoted AL to resident) */
            uint8_t *live_frs = (uint8_t *)malloc(frs_size);
            ntfs_attr_hdr_t live_al_hdr;
            size_t live_al_off = 0;
            bool live_ok = (live_frs != NULL &&
                            ntfs_mft_read_record(vol, mft_no, live_frs) == NTFS_OK &&
                            ntfs_frs_find_attr(live_frs, frs_size, NTFS_AT_ATTRIBUTE_LIST, NULL, 0,
                                               &live_al_hdr, &live_al_off) == NTFS_OK);
            if (!live_ok) {
                can_write_orig = false;
            } else if (live_al_hdr.non_resident == 0u) {
                /* AL was demoted to resident by an in-pwrite spill: rebuild orig_al in fresh clusters */
                wrote_orig = sec_rebuild_nr_al_into_orig(vol, mft_no, orig_frs, frs_size,
                                                         orig_al, orig_al_len);
                can_write_orig = false; /* Already written (or left live_frs + live_al intact) */
            } else {
                /* Snapshot actual on-disk live_al ONLY if AL commit succeeded (pwrite_started) */
                if (pwrite_started) {
                    ntfs_attr_handle_t cur_al_h;
                    if (ntfs_attr_open(vol, mft_no, NTFS_AT_ATTRIBUTE_LIST, NULL, 0, &cur_al_h) == NTFS_OK) {
                        if (cur_al_h.data_size > 0u && cur_al_h.data_size <= 262144u) {
                            live_al = (uint8_t *)malloc((size_t)cur_al_h.data_size);
                            if (live_al) {
                                size_t got = 0;
                                if (ntfs_attr_pread(&cur_al_h, live_al, (size_t)cur_al_h.data_size,
                                                    0, &got) == NTFS_OK) {
                                    live_al_len = got;
                                } else {
                                    free(live_al);
                                    live_al = NULL;
                                }
                            }
                        }
                        ntfs_attr_close(&cur_al_h);
                    }
                }
                al_rb_err = sec_al_write_bytes(vol, mft_no, orig_al, orig_al_len);
                if (al_rb_err != NTFS_OK ||
                    ntfs_mft_read_record(vol, mft_no, live_frs) != NTFS_OK ||
                    !sec_splice_live_al(orig_frs, live_frs, frs_size)) {
                    can_write_orig = false;
                }
            }
            free(live_frs);
        } else if (!orig_al_nr) {
            bool cur_al_promoted = false;
            ntfs_attr_handle_t cur_al;
            if (ntfs_attr_open(vol, mft_no, NTFS_AT_ATTRIBUTE_LIST, NULL, 0, &cur_al) == NTFS_OK) {
                if (cur_al.non_resident) {
                    cur_al_promoted = true;
                    if (ntfs_runlist_merge(&rb_al_rl, &cur_al.runlist) == NTFS_OK) {
                        free_rb_al = true;
                    }
                }
                ntfs_attr_close(&cur_al);
            }
            if (!wrote_orig && can_write_orig && ntfs_mft_write_record(vol, mft_no, orig_frs) == NTFS_OK) {
                wrote_orig = true;
            }
            if (!wrote_orig && cur_al_promoted && has_al && !pwrite_started && orig_al) {
                /* Promoted non-res AL has data_size == orig_al_len: restore clean orig_al (0 MFT writes) */
                (void)sec_al_write_bytes(vol, mft_no, orig_al, orig_al_len);
            }
            can_write_orig = false;
        }

        if (!wrote_orig && can_write_orig && ntfs_mft_write_record(vol, mft_no, orig_frs) == NTFS_OK) {
            wrote_orig = true;
        }
        if (wrote_orig && vol->alloc) {
            if (free_rb_al) {
                (void)ntfs_free_clusters(vol->alloc, &rb_al_rl);
            }
            if (free_rb_ea) {
                (void)ntfs_free_clusters(vol->alloc, &rb_ea_rl);
            }
        }
        if (has_al && orig_al_nr && !wrote_orig && live_al) {
            /* Keep on-disk AL coherent with actual post-spill live_frs; restore orig_al on EIO */
            if (sec_al_write_bytes(vol, mft_no, live_al, live_al_len) != NTFS_OK &&
                al_rb_err == NTFS_OK && orig_al) {
                (void)sec_al_write_bytes(vol, mft_no, orig_al, orig_al_len);
            }
        }
        free(live_al);
        ntfs_runlist_free(&rb_al_rl);
        ntfs_runlist_free(&rb_ea_rl);
    }

    free(new_al);
    free(old_ext_nos);
    free(orig_al);
    ntfs_runlist_free(&old_ea_rl);
    free(orig_frs);
    free(frs);
    free(new_ea);
    return err;
}
