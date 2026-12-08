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
    if ((rev != 2u && rev != 4u) || acl_size < 8u) {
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
    if (!sd || sd_len < 20u || sd_len > 65536u) {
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
        idx_hdr.length > 65536u + NTFS_SDS_HDR_SIZE) {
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
            if (h.length == 0u) {
                append_off = base + pos;
                break;
            }
            if (h.length < NTFS_SDS_HDR_SIZE || pos + h.length > nread) {
                append_off = base + pos;
                break;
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
                            uint8_t rep_sdh_v[24];
                            ntfs_put_le32(rep_sdh_k + 0, h.hash);
                            ntfs_put_le32(rep_sdh_k + 4, h.security_id);
                            write_sd_hdr(rep_sdh_v, &h);
                            rep_sdh_v[20] = 'I'; rep_sdh_v[21] = 'I';
                            rep_sdh_v[22] = 0;   rep_sdh_v[23] = 0;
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
    if (in_chunk >= NTFS_SDS_CHUNK_SIZE || in_chunk + aligned_len > NTFS_SDS_CHUNK_SIZE) {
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

    /* Insert into $SDH (key = (hash, sec_id), data = 20B header + "II\0\0") */
    uint8_t sdh_key[8];
    uint8_t sdh_val[24];
    ntfs_put_le32(sdh_key + 0, hash);
    ntfs_put_le32(sdh_key + 4, new_sec_id);
    write_sd_hdr(sdh_val, &new_hdr);
    sdh_val[20] = 'I'; sdh_val[21] = 'I'; sdh_val[22] = 0; sdh_val[23] = 0;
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

/* Register an unnamed base-FRS attribute in $ATTRIBUTE_LIST (if AL exists) in sorted type order. */
static ntfs_err_t sec_al_register_unnamed(ntfs_volume_t *vol, ntfs_mft_no_t mft_no,
                                          uint8_t *frs, size_t frs_size,
                                          uint32_t type, uint16_t instance,
                                          ntfs_mft_ref_t base_ref) {
    ntfs_attr_hdr_t al_hdr;
    size_t al_off = 0;
    if (ntfs_frs_find_attr(frs, frs_size, NTFS_AT_ATTRIBUTE_LIST, NULL, 0,
                           &al_hdr, &al_off) != NTFS_OK) {
        return NTFS_OK;
    }

    uint8_t new_ent[32];
    memset(new_ent, 0, sizeof(new_ent));
    ntfs_put_le32(new_ent + 0x00, type);
    ntfs_put_le16(new_ent + 0x04, (uint16_t)sizeof(new_ent));
    new_ent[0x06] = 0u;  /* unnamed */
    new_ent[0x07] = 26u;
    ntfs_put_sle64(new_ent + 0x08, 0);
    ntfs_put_le64(new_ent + 0x10, base_ref);
    ntfs_put_le16(new_ent + 0x18, instance);

    bool al_nr = (al_hdr.non_resident != 0u);
    uint8_t *al_buf = NULL;
    size_t   al_len = 0;
    if (!al_nr) {
        size_t voff = al_off + al_hdr.value_offset;
        if (!ntfs_range_ok(voff, al_hdr.value_length, frs_size)) {
            return NTFS_ERR_CORRUPT;
        }
        al_len = al_hdr.value_length;
        al_buf = (uint8_t *)malloc(al_len + sizeof(new_ent));
        if (!al_buf) {
            return NTFS_ERR_NOMEM;
        }
        memcpy(al_buf, frs + voff, al_len);
    } else {
        ntfs_attr_handle_t al_h;
        ntfs_err_t err = ntfs_attr_open(vol, mft_no, NTFS_AT_ATTRIBUTE_LIST, NULL, 0, &al_h);
        if (err != NTFS_OK) {
            return err;
        }
        al_len = (size_t)al_h.data_size;
        al_buf = (uint8_t *)malloc(al_len + sizeof(new_ent));
        if (!al_buf) {
            ntfs_attr_close(&al_h);
            return NTFS_ERR_NOMEM;
        }
        size_t got = 0;
        err = ntfs_attr_pread(&al_h, al_buf, al_len, 0, &got);
        ntfs_attr_close(&al_h);
        if (err != NTFS_OK) {
            free(al_buf);
            return err;
        }
        al_len = got;
    }

    uint8_t *out_al = (uint8_t *)malloc(al_len + sizeof(new_ent));
    if (!out_al) {
        free(al_buf);
        return NTFS_ERR_NOMEM;
    }
    size_t out_len = 0, pos = 0;
    bool inserted = false;
    while (pos + 26u <= al_len) {
        uint32_t etype = ntfs_le32(al_buf + pos + 0x00);
        uint16_t elen  = ntfs_le16(al_buf + pos + 0x04);
        uint8_t  enlen = al_buf[pos + 0x06];
        if (elen < 26u || (elen & 7u) != 0u || pos + elen > al_len) {
            break;
        }
        if (etype == type && enlen == 0u) {
            pos += elen;
            continue;
        }
        if (!inserted && etype > type) {
            memcpy(out_al + out_len, new_ent, sizeof(new_ent));
            out_len += sizeof(new_ent);
            inserted = true;
        }
        memcpy(out_al + out_len, al_buf + pos, elen);
        out_len += elen;
        pos += elen;
    }
    if (!inserted) {
        memcpy(out_al + out_len, new_ent, sizeof(new_ent));
        out_len += sizeof(new_ent);
    }
    free(al_buf);

    ntfs_err_t err = NTFS_OK;
    if (!al_nr) {
        (void)ntfs_frs_delete_attr_at(frs, frs_size, al_off);
        err = ntfs_frs_insert_resident_attr(frs, frs_size, NTFS_AT_ATTRIBUTE_LIST,
                                            NULL, 0, 0u, out_al, out_len);
    } else {
        ntfs_attr_handle_t al_h;
        err = ntfs_attr_open(vol, mft_no, NTFS_AT_ATTRIBUTE_LIST, NULL, 0, &al_h);
        if (err == NTFS_OK) {
            size_t nw = 0;
            err = ntfs_attr_pwrite(&al_h, out_al, out_len, 0, &nw);
            if (err == NTFS_OK && al_h.data_size > out_len) {
                err = ntfs_attr_truncate(&al_h, out_len);
            }
            ntfs_attr_close(&al_h);
            if (err == NTFS_OK) {
                /* Re-read updated base FRS so non-res AL header stays coherent */
                err = ntfs_mft_read_record(vol, mft_no, frs);
            }
        }
    }
    free(out_al);
    return err;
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

    /* Preserve any existing non-$LX* EAs */
    ntfs_attr_handle_t old_ea;
    if (ntfs_attr_open(vol, mft_no, NTFS_AT_EA, NULL, 0, &old_ea) == NTFS_OK) {
        size_t old_size = (size_t)old_ea.data_size;
        if (old_size > 0 && old_size <= 65536u) {
            uint8_t *obuf = (uint8_t *)malloc(old_size);
            if (obuf) {
                size_t nr = 0;
                if (ntfs_attr_pread(&old_ea, obuf, old_size, 0, &nr) == NTFS_OK) {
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
                }
                free(obuf);
            }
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
    memcpy(orig_frs, frs, frs_size);

    ntfs_mft_hdr_t mhdr;
    ntfs_mft_ref_t file_ref = NTFS_MAKE_MFT_REF(mft_no, 0);
    if (ntfs_mft_parse_hdr(frs, frs_size, &mhdr) == NTFS_OK) {
        file_ref = NTFS_MAKE_MFT_REF(mft_no, mhdr.sequence_number);
    }

    /* Collect old non-resident $EA runlist (across base or extension FRSs) before modifying */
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

    /* Clean any existing $EA_INFORMATION / $EA from extension FRSs if $ATTRIBUTE_LIST exists */
    ntfs_attr_hdr_t ah;
    size_t aoff = 0;
    if (ntfs_frs_find_attr(frs, frs_size, NTFS_AT_ATTRIBUTE_LIST, NULL, 0, &ah, &aoff) == NTFS_OK) {
        bool al_nr = (ah.non_resident != 0u);
        ntfs_attr_handle_t al_h;
        if (ntfs_attr_open(vol, mft_no, NTFS_AT_ATTRIBUTE_LIST, NULL, 0, &al_h) == NTFS_OK) {
            if (al_h.data_size > 0 && al_h.data_size <= 262144u) {
                uint8_t *al_buf = (uint8_t *)malloc((size_t)al_h.data_size);
                uint8_t *new_al = (uint8_t *)malloc((size_t)al_h.data_size);
                if (al_buf && new_al) {
                    size_t got = 0;
                    if (ntfs_attr_pread(&al_h, al_buf, (size_t)al_h.data_size, 0, &got) == NTFS_OK) {
                        size_t pos = 0, nlen = 0;
                        bool stripped = false;
                        while (pos + 26u <= got) {
                            uint32_t etype = ntfs_le32(al_buf + pos + 0x00);
                            uint16_t elen  = ntfs_le16(al_buf + pos + 0x04);
                            uint8_t  enlen = al_buf[pos + 0x06];
                            ntfs_mft_ref_t eref = ntfs_le64(al_buf + pos + 0x10);
                            if (elen < 26u || (elen & 7u) != 0u || pos + elen > got) {
                                break;
                            }
                            if ((etype == NTFS_AT_EA_INFORMATION || etype == NTFS_AT_EA) && enlen == 0u) {
                                ntfs_mft_no_t eno = NTFS_MFT_NO(eref);
                                if (eno != mft_no) {
                                    uint8_t *efrs = (uint8_t *)malloc(frs_size);
                                    if (efrs && ntfs_mft_read_record(vol, eno, efrs) == NTFS_OK) {
                                        ntfs_attr_hdr_t eah;
                                        size_t eaoff = 0;
                                        bool emod = false;
                                        while (ntfs_frs_find_attr(efrs, frs_size, etype, NULL, 0,
                                                                  &eah, &eaoff) == NTFS_OK) {
                                            (void)ntfs_frs_delete_attr_at(efrs, frs_size, eaoff);
                                            emod = true;
                                        }
                                        if (emod) {
                                            (void)ntfs_mft_write_record(vol, eno, efrs);
                                        }
                                    }
                                    free(efrs);
                                }
                                stripped = true;
                                pos += elen;
                                continue;
                            }
                            memcpy(new_al + nlen, al_buf + pos, elen);
                            nlen += elen;
                            pos += elen;
                        }
                        if (stripped) {
                            if (!al_nr) {
                                (void)ntfs_frs_delete_attr_at(frs, frs_size, aoff);
                                (void)ntfs_frs_insert_resident_attr(frs, frs_size,
                                    NTFS_AT_ATTRIBUTE_LIST, NULL, 0, 0u, new_al, nlen);
                            } else {
                                size_t nw_al = 0;
                                if (ntfs_attr_pwrite(&al_h, new_al, nlen, 0, &nw_al) == NTFS_OK &&
                                    al_h.data_size > nlen) {
                                    (void)ntfs_attr_truncate(&al_h, nlen);
                                }
                                /* Re-read base FRS immediately so non-res AL header/runlist stays coherent */
                                (void)ntfs_mft_read_record(vol, mft_no, frs);
                            }
                        }
                    }
                }
                free(al_buf);
                free(new_al);
            }
            ntfs_attr_close(&al_h);
        }
    }

    /* Delete $EA_INFORMATION and $EA from base FRS */
    while (ntfs_frs_find_attr(frs, frs_size, NTFS_AT_EA_INFORMATION, NULL, 0, &ah, &aoff) == NTFS_OK) {
        (void)ntfs_frs_delete_attr_at(frs, frs_size, aoff);
    }
    while (ntfs_frs_find_attr(frs, frs_size, NTFS_AT_EA, NULL, 0, &ah, &aoff) == NTFS_OK) {
        (void)ntfs_frs_delete_attr_at(frs, frs_size, aoff);
    }

    /* Update $FILE_NAME.ea_or_reparse_tag = packed_sz in FRS (defer parent $I30 sync until commit) */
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

    bool spilled = false;
    if (new_len > 0) {
        uint8_t ea_info[8];
        ntfs_put_le16(ea_info + 0x00, packed_sz);
        ntfs_put_le16(ea_info + 0x02, need_cnt);
        ntfs_put_le32(ea_info + 0x04, (uint32_t)new_len);

        err = ntfs_frs_insert_resident_attr(frs, frs_size, NTFS_AT_EA_INFORMATION,
                                            NULL, 0, 0u, ea_info, sizeof(ea_info));
        if (err == NTFS_ERR_NOSPC) {
            err = ntfs_mft_spill_to_extension(vol, mft_no, frs);
            if (err == NTFS_OK) {
                spilled = true;
                err = ntfs_frs_insert_resident_attr(frs, frs_size, NTFS_AT_EA_INFORMATION,
                                                    NULL, 0, 0u, ea_info, sizeof(ea_info));
            }
        }
        if (err == NTFS_OK) {
            ntfs_attr_hdr_t eai_h;
            size_t eai_off = 0;
            if (ntfs_frs_find_attr(frs, frs_size, NTFS_AT_EA_INFORMATION, NULL, 0,
                                   &eai_h, &eai_off) == NTFS_OK) {
                err = sec_al_register_unnamed(vol, mft_no, frs, frs_size,
                                              NTFS_AT_EA_INFORMATION, eai_h.instance, file_ref);
            }
        }
        if (err == NTFS_OK) {
            err = ntfs_frs_insert_resident_attr(frs, frs_size, NTFS_AT_EA,
                                                NULL, 0, 0u, new_ea, new_len);
            if (err == NTFS_ERR_NOSPC) {
                /* Insert empty resident $EA (spill if needed), register in AL, write FRS, promote via pwrite */
                err = ntfs_frs_insert_resident_attr(frs, frs_size, NTFS_AT_EA,
                                                    NULL, 0, 0u, NULL, 0u);
                if (err == NTFS_ERR_NOSPC) {
                    err = ntfs_mft_spill_to_extension(vol, mft_no, frs);
                    if (err == NTFS_OK) {
                        spilled = true;
                        err = ntfs_frs_insert_resident_attr(frs, frs_size, NTFS_AT_EA,
                                                            NULL, 0, 0u, NULL, 0u);
                    }
                }
                if (err == NTFS_OK) {
                    ntfs_attr_hdr_t ea_h;
                    size_t ea_off = 0;
                    if (ntfs_frs_find_attr(frs, frs_size, NTFS_AT_EA, NULL, 0,
                                           &ea_h, &ea_off) == NTFS_OK) {
                        err = sec_al_register_unnamed(vol, mft_no, frs, frs_size,
                                                      NTFS_AT_EA, ea_h.instance, file_ref);
                    }
                }
                if (err == NTFS_OK) {
                    err = ntfs_mft_write_record(vol, mft_no, frs);
                }
                if (err == NTFS_OK) {
                    ntfs_attr_handle_t eah;
                    err = ntfs_attr_open(vol, mft_no, NTFS_AT_EA, NULL, 0, &eah);
                    if (err == NTFS_OK) {
                        size_t nw = 0;
                        err = ntfs_attr_pwrite(&eah, new_ea, new_len, 0, &nw);
                        ntfs_attr_close(&eah);
                    }
                    if (err == NTFS_OK) {
                        if (has_old_nr_ea && vol->alloc) {
                            (void)ntfs_free_clusters(vol->alloc, &old_ea_rl);
                        }
                        sec_sync_parent_i30_ea_size(vol, mft_no, frs, frs_size, file_ref);
                    } else if (!spilled) {
                        /* Only restore pre-spill orig_frs if no extension FRS was committed */
                        (void)ntfs_mft_write_record(vol, mft_no, orig_frs);
                    }
                }
                ntfs_runlist_free(&old_ea_rl);
                free(orig_frs);
                free(frs);
                free(new_ea);
                return err;
            }
            if (err == NTFS_OK) {
                ntfs_attr_hdr_t ea_h;
                size_t ea_off = 0;
                if (ntfs_frs_find_attr(frs, frs_size, NTFS_AT_EA, NULL, 0,
                                       &ea_h, &ea_off) == NTFS_OK) {
                    err = sec_al_register_unnamed(vol, mft_no, frs, frs_size,
                                                  NTFS_AT_EA, ea_h.instance, file_ref);
                }
            }
        }
    }

    if (err == NTFS_OK) {
        err = ntfs_mft_write_record(vol, mft_no, frs);
        if (err == NTFS_OK) {
            if (has_old_nr_ea && vol->alloc) {
                (void)ntfs_free_clusters(vol->alloc, &old_ea_rl);
            }
            sec_sync_parent_i30_ea_size(vol, mft_no, frs, frs_size, file_ref);
        }
    }

    ntfs_runlist_free(&old_ea_rl);
    free(orig_frs);
    free(frs);
    free(new_ea);
    return err;
}
