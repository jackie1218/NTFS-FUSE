#include "ntfs/compress.h"
#include "ntfs/alloc.h"
#include "ntfs/attr.h"
#include "ntfs/endian.h"
#include "ntfs/mft.h"
#include "ntfs/reparse.h"
#include "ntfs/volume.h"

#include <stdlib.h>
#include <string.h>

/* ==========================================================================
 * 1. Native NTFS LZNT1 Decompression & Compression (ntfs-runtime.md §3.1)
 * ========================================================================== */

static inline void lznt1_split_bits(size_t out_pos, uint32_t *out_disp_bits,
                                    uint32_t *out_len_bits, uint32_t *out_l_mask) {
    uint32_t disp_bits = 4u;
    size_t   threshold = 16u;
    while (out_pos > threshold && disp_bits < 12u) {
        disp_bits++;
        threshold <<= 1u;
    }
    uint32_t len_bits = 16u - disp_bits;
    *out_disp_bits = disp_bits;
    *out_len_bits  = len_bits;
    *out_l_mask    = (1u << len_bits) - 1u;
}

ntfs_err_t ntfs_lznt1_decompress_cu(const uint8_t *src, size_t src_len,
                                    uint8_t *dst, size_t cu_bytes) {
    if (src == NULL || dst == NULL || cu_bytes == 0) {
        return NTFS_ERR_INVAL;
    }

    size_t in_pos = 0;
    for (size_t chunk_off = 0; chunk_off < cu_bytes; chunk_off += NTFS_LZNT1_CHUNK_SIZE) {
        size_t chunk_cap = (cu_bytes - chunk_off < NTFS_LZNT1_CHUNK_SIZE)
            ? (cu_bytes - chunk_off)
            : NTFS_LZNT1_CHUNK_SIZE;

        if (in_pos + 2u > src_len) {
            memset(dst + chunk_off, 0, cu_bytes - chunk_off);
            return NTFS_OK;
        }
        uint16_t hdr = ntfs_le16(src + in_pos);
        in_pos += 2u;

        if (hdr == 0x0000u) {
            memset(dst + chunk_off, 0, cu_bytes - chunk_off);
            return NTFS_OK;
        }

        uint16_t sig = (uint16_t)((hdr >> 12u) & 0x7u);
        if (sig != 3u) {
            return NTFS_ERR_COMPRESSED;
        }

        size_t payload_len = (size_t)(hdr & 0x0FFFu) + 1u;
        if (in_pos + payload_len > src_len) {
            return NTFS_ERR_COMPRESSED;
        }

        bool is_comp = ((hdr >> 15u) & 1u) != 0;
        uint8_t *out = dst + chunk_off;

        if (!is_comp) {
            if (payload_len > chunk_cap) {
                return NTFS_ERR_COMPRESSED;
            }
            memcpy(out, src + in_pos, payload_len);
            if (payload_len < chunk_cap) {
                memset(out + payload_len, 0, chunk_cap - payload_len);
            }
            in_pos += payload_len;
            continue;
        }

        const uint8_t *p     = src + in_pos;
        const uint8_t *p_end = p + payload_len;
        size_t out_pos = 0;

        while (p < p_end && out_pos < chunk_cap) {
            uint8_t flags = *p++;
            for (uint32_t bit = 0; bit < 8u && p < p_end && out_pos < chunk_cap; ++bit) {
                if ((flags & (1u << bit)) == 0) {
                    out[out_pos++] = *p++;
                } else {
                    if (out_pos == 0 || (size_t)(p_end - p) < 2u) {
                        return NTFS_ERR_COMPRESSED;
                    }
                    uint16_t tok = ntfs_le16(p);
                    p += 2u;

                    uint32_t disp_bits = 0, len_bits = 0, l_mask = 0;
                    lznt1_split_bits(out_pos, &disp_bits, &len_bits, &l_mask);
                    NTFS_UNUSED(disp_bits);

                    size_t disp = (size_t)(tok >> len_bits) + 1u;
                    size_t mlen = (size_t)(tok & l_mask) + 3u;
                    if (disp > out_pos || out_pos + mlen > chunk_cap) {
                        return NTFS_ERR_COMPRESSED;
                    }
                    /* Mandatory byte-by-byte overlapping copy */
                    for (size_t i = 0; i < mlen; ++i) {
                        out[out_pos + i] = out[out_pos + i - disp];
                    }
                    out_pos += mlen;
                }
            }
        }

        if (out_pos < chunk_cap) {
            memset(out + out_pos, 0, chunk_cap - out_pos);
        }
        in_pos += payload_len;
    }

    return NTFS_OK;
}

static bool is_all_zero(const uint8_t *buf, size_t len) {
    for (size_t i = 0; i < len; ++i) {
        if (buf[i] != 0) {
            return false;
        }
    }
    return true;
}

static size_t lznt1_compress_chunk(const uint8_t *in, size_t in_len,
                                   uint8_t *out, size_t out_cap) {
    /* Fast hash-chain LZ77 for up to 4096-byte chunk */
    int16_t head[4096];
    int16_t prev[NTFS_LZNT1_CHUNK_SIZE];
    for (size_t i = 0; i < 4096u; ++i) {
        head[i] = -1;
    }

    size_t in_pos  = 0;
    size_t out_pos = 0;

    while (in_pos < in_len) {
        if (out_pos + 1u > out_cap) {
            return SIZE_MAX;
        }
        size_t flag_pos = out_pos++;
        uint8_t flags = 0;

        for (uint32_t bit = 0; bit < 8u && in_pos < in_len; ++bit) {
            size_t best_len  = 0;
            size_t best_disp = 0;

            if (in_pos > 0 && in_pos + 3u <= in_len) {
                uint32_t disp_bits = 0, len_bits = 0, l_mask = 0;
                lznt1_split_bits(in_pos, &disp_bits, &len_bits, &l_mask);
                size_t max_disp = (size_t)1u << disp_bits;
                if (max_disp > in_pos) {
                    max_disp = in_pos;
                }
                size_t max_len = (size_t)l_mask + 3u;
                if (max_len > in_len - in_pos) {
                    max_len = in_len - in_pos;
                }

                uint32_t h = (((uint32_t)in[in_pos] << 4u) ^
                              ((uint32_t)in[in_pos + 1u] << 2u) ^
                              (uint32_t)in[in_pos + 2u]) & 0x0FFFu;

                int16_t cand = head[h];
                uint32_t steps = 0;
                while (cand >= 0 && steps < 32u) {
                    size_t cpos = (size_t)cand;
                    size_t disp = in_pos - cpos;
                    if (disp > max_disp) {
                        break;
                    }
                    if (in[cpos] == in[in_pos] &&
                        in[cpos + 1u] == in[in_pos + 1u] &&
                        in[cpos + 2u] == in[in_pos + 2u]) {
                        size_t mlen = 3u;
                        while (mlen < max_len && in[cpos + mlen] == in[in_pos + mlen]) {
                            mlen++;
                        }
                        if (mlen > best_len) {
                            best_len  = mlen;
                            best_disp = disp;
                            if (best_len == max_len) {
                                break;
                            }
                        }
                    }
                    cand = prev[cpos];
                    steps++;
                }
            }

            if (best_len >= 3u) {
                if (out_pos + 2u > out_cap) {
                    return SIZE_MAX;
                }
                uint32_t disp_bits = 0, len_bits = 0, l_mask = 0;
                lznt1_split_bits(in_pos, &disp_bits, &len_bits, &l_mask);
                NTFS_UNUSED(disp_bits);
                NTFS_UNUSED(l_mask);

                uint16_t tok = (uint16_t)(((best_disp - 1u) << len_bits) | (best_len - 3u));
                ntfs_put_le16(out + out_pos, tok);
                out_pos += 2u;
                flags   |= (uint8_t)(1u << bit);

                /* Insert matched positions into hash chain */
                for (size_t k = 0; k < best_len; ++k) {
                    size_t p = in_pos + k;
                    if (p + 3u <= in_len) {
                        uint32_t h = (((uint32_t)in[p] << 4u) ^
                                      ((uint32_t)in[p + 1u] << 2u) ^
                                      (uint32_t)in[p + 2u]) & 0x0FFFu;
                        prev[p] = head[h];
                        head[h] = (int16_t)p;
                    }
                }
                in_pos += best_len;
            } else {
                if (out_pos + 1u > out_cap) {
                    return SIZE_MAX;
                }
                if (in_pos + 3u <= in_len) {
                    uint32_t h = (((uint32_t)in[in_pos] << 4u) ^
                                  ((uint32_t)in[in_pos + 1u] << 2u) ^
                                  (uint32_t)in[in_pos + 2u]) & 0x0FFFu;
                    prev[in_pos] = head[h];
                    head[h]      = (int16_t)in_pos;
                }
                out[out_pos++] = in[in_pos++];
            }
        }
        out[flag_pos] = flags;
    }

    return out_pos;
}

ntfs_err_t ntfs_lznt1_compress_cu(const uint8_t *src, size_t cu_bytes,
                                  uint8_t *dst, size_t dst_cap,
                                  size_t *out_comp_len) {
    if (src == NULL || dst == NULL || out_comp_len == NULL || cu_bytes == 0) {
        return NTFS_ERR_INVAL;
    }

    /* Trim trailing all-zero full chunks (encoded implicitly via 0x0000 terminator) */
    size_t active_bytes = cu_bytes;
    while (active_bytes >= NTFS_LZNT1_CHUNK_SIZE &&
           (active_bytes % NTFS_LZNT1_CHUNK_SIZE) == 0 &&
           is_all_zero(src + active_bytes - NTFS_LZNT1_CHUNK_SIZE, NTFS_LZNT1_CHUNK_SIZE)) {
        active_bytes -= NTFS_LZNT1_CHUNK_SIZE;
    }

    size_t out_pos = 0;
    uint8_t tmp[NTFS_LZNT1_CHUNK_SIZE];

    for (size_t chunk_off = 0; chunk_off < active_bytes; chunk_off += NTFS_LZNT1_CHUNK_SIZE) {
        size_t chunk_len = (active_bytes - chunk_off < NTFS_LZNT1_CHUNK_SIZE)
            ? (active_bytes - chunk_off)
            : NTFS_LZNT1_CHUNK_SIZE;
        size_t comp_len = (chunk_len > 1u)
            ? lznt1_compress_chunk(src + chunk_off, chunk_len, tmp, chunk_len - 1u)
            : SIZE_MAX;
        if (comp_len < chunk_len) {
            if (out_pos + 2u + comp_len > dst_cap) {
                return NTFS_ERR_NOSPC;
            }
            uint16_t hdr = (uint16_t)(0xB000u | (uint16_t)(comp_len - 1u));
            ntfs_put_le16(dst + out_pos, hdr);
            out_pos += 2u;
            memcpy(dst + out_pos, tmp, comp_len);
            out_pos += comp_len;
        } else {
            /* Uncompressed chunk */
            if (out_pos + 2u + chunk_len > dst_cap) {
                return NTFS_ERR_NOSPC;
            }
            uint16_t hdr = (uint16_t)(0x3000u | (uint16_t)(chunk_len - 1u));
            ntfs_put_le16(dst + out_pos, hdr);
            out_pos += 2u;
            memcpy(dst + out_pos, src + chunk_off, chunk_len);
            out_pos += chunk_len;
        }
    }

    /* Append 0x0000 end-of-CU terminator if trailing chunks were trimmed or space permits */
    if (active_bytes < cu_bytes || out_pos + 2u <= dst_cap) {
        if (out_pos + 2u > dst_cap) {
            return NTFS_ERR_NOSPC;
        }
        ntfs_put_le16(dst + out_pos, 0x0000u);
        out_pos += 2u;
    }

    *out_comp_len = out_pos;
    return NTFS_OK;
}

/* ==========================================================================
 * Stream-level LZNT1 Read & Write (RMW + Delayed Allocation)
 * ========================================================================== */

static ntfs_err_t read_cu_from_disk(ntfs_attr_handle_t *attr, uint64_t cu_idx,
                                    uint32_t cu_clusters, uint8_t *cu_buf) {
    ntfs_volume_t *vol = attr->vol;
    uint32_t clus_size = vol->boot.bytes_per_cluster;
    size_t   cu_bytes  = (size_t)cu_clusters * clus_size;

    ntfs_vcn_t base_vcn = (ntfs_vcn_t)(cu_idx * cu_clusters);
    uint64_t alloc_cnt = 0;
    bool has_hole = false;
    for (uint32_t i = 0; i < cu_clusters; ) {
        ntfs_lcn_t lcn = NTFS_LCN_HOLE;
        uint64_t contig = 0;
        ntfs_err_t err = ntfs_runlist_vcn_to_lcn(&attr->runlist, base_vcn + (ntfs_vcn_t)i,
                                                 &lcn, &contig);
        if (err == NTFS_ERR_NOENT) {
            break;
        }
        if (err != NTFS_OK) {
            return err;
        }
        uint64_t take = (contig > cu_clusters - i) ? (cu_clusters - i) : contig;
        if (lcn != NTFS_LCN_HOLE) {
            alloc_cnt += take;
        } else {
            has_hole = true;
        }
        i += (uint32_t)take;
    }

    if (alloc_cnt == 0) {
        memset(cu_buf, 0, cu_bytes);
        return NTFS_OK;
    }

    if (!has_hole || alloc_cnt == cu_clusters) {
        /* Raw uncompressed CU (including Windows partial uncompressed final CU with no hole) */
        memset(cu_buf, 0, cu_bytes);
        uint32_t done = 0;
        while (done < cu_clusters) {
            ntfs_lcn_t lcn = NTFS_LCN_HOLE;
            uint64_t contig = 0;
            ntfs_err_t err = ntfs_runlist_vcn_to_lcn(&attr->runlist, base_vcn + (ntfs_vcn_t)done,
                                                     &lcn, &contig);
            if (err == NTFS_ERR_NOENT) {
                break;
            }
            if (err != NTFS_OK) {
                return err;
            }
            uint32_t take = (contig > cu_clusters - done) ? (cu_clusters - done) : (uint32_t)contig;
            if (lcn != NTFS_LCN_HOLE) {
                err = ntfs_io_pread(vol->io, cu_buf + (size_t)done * clus_size,
                                    (size_t)take * clus_size, (uint64_t)lcn * clus_size);
                if (err != NTFS_OK) {
                    return err;
                }
            }
            done += take;
        }
        return NTFS_OK;
    }

    /* Compressed CU: read the alloc_cnt physical clusters then LZNT1 decompress */
    size_t comp_bytes = (size_t)alloc_cnt * clus_size;
    uint8_t *comp_buf = (uint8_t *)malloc(comp_bytes);
    if (comp_buf == NULL) {
        return NTFS_ERR_NOMEM;
    }
    size_t dst_off = 0;
    for (uint32_t i = 0; i < cu_clusters && dst_off < comp_bytes; ) {
        ntfs_lcn_t lcn = NTFS_LCN_HOLE;
        uint64_t contig = 0;
        ntfs_err_t err = ntfs_runlist_vcn_to_lcn(&attr->runlist, base_vcn + (ntfs_vcn_t)i,
                                                 &lcn, &contig);
        if (err == NTFS_ERR_NOENT) {
            break;
        }
        if (err != NTFS_OK) {
            free(comp_buf);
            return err;
        }
        uint32_t take = (contig > cu_clusters - i) ? (cu_clusters - i) : (uint32_t)contig;
        if (lcn != NTFS_LCN_HOLE) {
            size_t bytes = (size_t)take * clus_size;
            if (dst_off + bytes > comp_bytes) {
                bytes = comp_bytes - dst_off;
            }
            err = ntfs_io_pread(vol->io, comp_buf + dst_off, bytes, (uint64_t)lcn * clus_size);
            if (err != NTFS_OK) {
                free(comp_buf);
                return err;
            }
            dst_off += bytes;
        }
        i += take;
    }

    ntfs_err_t err = ntfs_lznt1_decompress_cu(comp_buf, comp_bytes, cu_buf, cu_bytes);
    free(comp_buf);
    return err;
}

ntfs_err_t ntfs_lznt1_pread(ntfs_attr_handle_t *attr, void *buf, size_t len,
                            uint64_t offset, size_t *out_read) {
    if (attr == NULL || buf == NULL || out_read == NULL) {
        return NTFS_ERR_INVAL;
    }
    *out_read = 0;
    if (!attr->non_resident || (attr->flags & NTFS_ATTR_FLAG_COMPRESSED) == 0) {
        return ntfs_attr_pread(attr, buf, len, offset, out_read);
    }
    if (offset >= attr->data_size || len == 0) {
        return NTFS_OK;
    }

    size_t to_read = len;
    if ((uint64_t)to_read > attr->data_size - offset) {
        to_read = (size_t)(attr->data_size - offset);
    }

    uint32_t cu_shift    = (attr->compression_unit > 0 && attr->compression_unit <= 8u)
                               ? attr->compression_unit
                               : NTFS_LZNT1_DEFAULT_CU_SHIFT;
    uint32_t cu_clusters = 1u << cu_shift;
    size_t   cu_bytes    = (size_t)cu_clusters * attr->vol->boot.bytes_per_cluster;

    uint8_t *cu_buf = (uint8_t *)malloc(cu_bytes);
    if (cu_buf == NULL) {
        return NTFS_ERR_NOMEM;
    }

    uint8_t *out = (uint8_t *)buf;
    size_t done = 0;
    while (done < to_read) {
        uint64_t cur_off = offset + done;
        if (cur_off >= attr->initialized_size) {
            memset(out + done, 0, to_read - done);
            done = to_read;
            break;
        }
        uint64_t cu_idx = cur_off / cu_bytes;
        size_t   in_cu  = (size_t)(cur_off % cu_bytes);
        size_t   take   = cu_bytes - in_cu;
        if (take > to_read - done) {
            take = to_read - done;
        }
        if (cur_off + take > attr->initialized_size) {
            take = (size_t)(attr->initialized_size - cur_off);
        }

        ntfs_err_t err = read_cu_from_disk(attr, cu_idx, cu_clusters, cu_buf);
        if (err != NTFS_OK) {
            free(cu_buf);
            return err;
        }
        memcpy(out + done, cu_buf + in_cu, take);
        done += take;
    }

    free(cu_buf);
    *out_read = done;
    return NTFS_OK;
}

static ntfs_err_t clone_runlist(const ntfs_runlist_t *src, ntfs_runlist_t *dst) {
    ntfs_runlist_init(dst);
    ntfs_err_t err = ntfs_runlist_reserve(dst, src->count);
    if (err != NTFS_OK) {
        return err;
    }
    for (size_t i = 0; i < src->count; ++i) {
        err = ntfs_runlist_append(dst, src->runs[i].vcn, src->runs[i].lcn, src->runs[i].len);
        if (err != NTFS_OK) {
            ntfs_runlist_free(dst);
            return err;
        }
    }
    return NTFS_OK;
}

static ntfs_err_t collect_cu_phys_runs(ntfs_runlist_t *rl, ntfs_vcn_t base_vcn,
                                       uint32_t cu_clusters, ntfs_runlist_t *out_phys) {
    for (uint32_t i = 0; i < cu_clusters; ) {
        ntfs_lcn_t lcn = NTFS_LCN_HOLE;
        uint64_t contig = 0;
        ntfs_err_t err = ntfs_runlist_vcn_to_lcn(rl, base_vcn + (ntfs_vcn_t)i, &lcn, &contig);
        if (err == NTFS_ERR_NOENT) {
            break;
        }
        if (err != NTFS_OK) {
            return err;
        }
        uint32_t step = (contig > cu_clusters - i) ? (cu_clusters - i) : (uint32_t)contig;
        if (lcn != NTFS_LCN_HOLE) {
            err = ntfs_runlist_append(out_phys, base_vcn + (ntfs_vcn_t)i, lcn, step);
            if (err != NTFS_OK) {
                return err;
            }
        }
        i += step;
    }
    return NTFS_OK;
}

/* Encode & write a single CU buffer, appending newly allocated physical runs to all_new_rl
 * and merging the CU into attr->runlist. Does NOT free old CU clusters (caller frees after persist). */
static ntfs_err_t write_single_cu(ntfs_attr_handle_t *attr, uint64_t cu_idx,
                                  uint32_t cu_clusters, const uint8_t *cu_buf,
                                  uint8_t *comp_buf, ntfs_runlist_t *all_old_rl,
                                  ntfs_runlist_t *all_new_rl) {
    ntfs_volume_t *vol = attr->vol;
    uint32_t clus_size = vol->boot.bytes_per_cluster;
    size_t   cu_bytes  = (size_t)cu_clusters * clus_size;
    ntfs_vcn_t base_vcn = (ntfs_vcn_t)(cu_idx * cu_clusters);

    ntfs_err_t err = collect_cu_phys_runs(&attr->runlist, base_vcn, cu_clusters, all_old_rl);
    if (err != NTFS_OK) {
        return err;
    }

    ntfs_runlist_t cu_rl;
    ntfs_runlist_init(&cu_rl);

    if (is_all_zero(cu_buf, cu_bytes)) {
        err = ntfs_runlist_append(&cu_rl, base_vcn, NTFS_LCN_HOLE, cu_clusters);
    } else {
        size_t comp_len = 0;
        ntfs_err_t cerr = ntfs_lznt1_compress_cu(cu_buf, cu_bytes,
                                                 comp_buf, cu_bytes, &comp_len);
        uint32_t k = (cerr == NTFS_OK)
            ? (uint32_t)((comp_len + clus_size - 1u) / clus_size)
            : cu_clusters;
        if (k == 0) {
            k = 1u;
        }
        bool store_compressed = (cerr == NTFS_OK && k < cu_clusters);
        uint32_t alloc_k = store_compressed ? k : cu_clusters;
        const uint8_t *wsrc = store_compressed ? comp_buf : cu_buf;
        size_t wsrc_len = store_compressed ? comp_len : cu_bytes;

        if (store_compressed && comp_len < (size_t)k * clus_size) {
            memset(comp_buf + comp_len, 0, (size_t)k * clus_size - comp_len);
            wsrc_len = (size_t)k * clus_size;
        }

        err = ntfs_alloc_clusters(vol->alloc, alloc_k, 0, base_vcn,
                                  NTFS_ALLOC_DATA, &cu_rl);
        if (err == NTFS_OK) {
            for (size_t r = 0; r < cu_rl.count; ++r) {
                if (cu_rl.runs[r].lcn != NTFS_LCN_HOLE) {
                    err = ntfs_runlist_append(all_new_rl, cu_rl.runs[r].vcn,
                                              cu_rl.runs[r].lcn, cu_rl.runs[r].len);
                    if (err != NTFS_OK) {
                        break;
                    }
                }
            }
        }
        if (err == NTFS_OK) {
            size_t src_off = 0;
            for (size_t r = 0; r < cu_rl.count && src_off < wsrc_len; ++r) {
                size_t rbytes = (size_t)cu_rl.runs[r].len * clus_size;
                if (src_off + rbytes > wsrc_len) {
                    rbytes = wsrc_len - src_off;
                }
                err = ntfs_io_pwrite(vol->io, wsrc + src_off, rbytes,
                                     (uint64_t)cu_rl.runs[r].lcn * clus_size);
                if (err != NTFS_OK) {
                    break;
                }
                src_off += rbytes;
            }
            if (err == NTFS_OK && store_compressed) {
                err = ntfs_runlist_append(&cu_rl, base_vcn + (ntfs_vcn_t)k,
                                          NTFS_LCN_HOLE, cu_clusters - k);
            }
        }
    }

    if (err == NTFS_OK) {
        uint64_t cur_total_vcn = ntfs_runlist_total_clusters(&attr->runlist);
        if ((uint64_t)base_vcn > cur_total_vcn) {
            ntfs_runlist_t gap;
            ntfs_runlist_init(&gap);
            err = ntfs_runlist_append(&gap, (ntfs_vcn_t)cur_total_vcn, NTFS_LCN_HOLE,
                                      (uint64_t)base_vcn - cur_total_vcn);
            if (err == NTFS_OK) {
                err = ntfs_runlist_merge(&attr->runlist, &gap);
            }
            ntfs_runlist_free(&gap);
        }
    }

    if (err == NTFS_OK) {
        err = ntfs_runlist_merge(&attr->runlist, &cu_rl);
    }
    ntfs_runlist_free(&cu_rl);
    return err;
}

ntfs_err_t ntfs_lznt1_pwrite(ntfs_attr_handle_t *attr, const void *buf, size_t len,
                             uint64_t offset, size_t *out_written) {
    if (attr == NULL || buf == NULL || out_written == NULL) {
        return NTFS_ERR_INVAL;
    }
    *out_written = 0;
    if (attr->vol->opts.read_only) {
        return NTFS_ERR_ROFS;
    }
    if (!attr->non_resident || (attr->flags & NTFS_ATTR_FLAG_COMPRESSED) == 0) {
        return ntfs_attr_pwrite(attr, buf, len, offset, out_written);
    }
    if (len == 0) {
        return NTFS_OK;
    }
    uint64_t write_end_chk = 0;
    if (!ntfs_add_u64(offset, (uint64_t)len, &write_end_chk)) {
        return NTFS_ERR_OVERFLOW;
    }

    ntfs_volume_t *vol   = attr->vol;
    uint32_t clus_size   = vol->boot.bytes_per_cluster;
    uint32_t cu_shift    = (attr->compression_unit > 0 && attr->compression_unit <= 8u)
                               ? attr->compression_unit
                               : NTFS_LZNT1_DEFAULT_CU_SHIFT;
    uint32_t cu_clusters = 1u << cu_shift;
    size_t   cu_bytes    = (size_t)cu_clusters * clus_size;

    uint8_t *cu_buf   = (uint8_t *)malloc(cu_bytes);
    uint8_t *comp_buf = (uint8_t *)malloc(cu_bytes + 64u);
    if (cu_buf == NULL || comp_buf == NULL) {
        free(cu_buf);
        free(comp_buf);
        return NTFS_ERR_NOMEM;
    }

    /* Save original runlist and sizes for atomic rollback on any failure */
    ntfs_runlist_t orig_rl, all_old_rl, all_new_rl;
    ntfs_runlist_init(&all_old_rl);
    ntfs_runlist_init(&all_new_rl);
    ntfs_err_t err = clone_runlist(&attr->runlist, &orig_rl);
    if (err != NTFS_OK) {
        free(cu_buf);
        free(comp_buf);
        return err;
    }
    uint64_t orig_alloc = attr->allocated_size;
    uint64_t orig_data  = attr->data_size;
    uint64_t orig_init  = attr->initialized_size;
    uint64_t orig_comp  = attr->compressed_size;

    /* VDL gap zeroing: if writing past initialized_size, zero any allocated CUs
     * intersecting [initialized_size, offset) so stale bytes are never exposed. */
    if (offset > attr->initialized_size) {
        uint64_t zpos = attr->initialized_size;
        while (zpos < offset && err == NTFS_OK) {
            uint64_t zcu   = zpos / cu_bytes;
            size_t   in_cu = (size_t)(zpos % cu_bytes);
            size_t   zlen  = cu_bytes - in_cu;
            if (zpos + zlen > offset) {
                zlen = (size_t)(offset - zpos);
            }
            /* Only rewrite if CU has allocated clusters (sparse CUs are already zero) */
            ntfs_runlist_t chk;
            ntfs_runlist_init(&chk);
            err = collect_cu_phys_runs(&attr->runlist, (ntfs_vcn_t)(zcu * cu_clusters),
                                       cu_clusters, &chk);
            bool has_phys = (chk.count > 0);
            ntfs_runlist_free(&chk);
            if (err == NTFS_OK && has_phys) {
                err = read_cu_from_disk(attr, zcu, cu_clusters, cu_buf);
                if (err == NTFS_OK) {
                    memset(cu_buf + in_cu, 0, zlen);
                    err = write_single_cu(attr, zcu, cu_clusters, cu_buf, comp_buf,
                                          &all_old_rl, &all_new_rl);
                }
            }
            zpos += zlen;
        }
    }

    const uint8_t *in = (const uint8_t *)buf;
    size_t done = 0;
    while (done < len && err == NTFS_OK) {
        uint64_t cur_off = offset + done;
        uint64_t cu_idx  = cur_off / cu_bytes;
        size_t   in_cu   = (size_t)(cur_off % cu_bytes);
        size_t   take    = cu_bytes - in_cu;
        if (take > len - done) {
            take = len - done;
        }

        if (in_cu != 0 || take < cu_bytes) {
            err = read_cu_from_disk(attr, cu_idx, cu_clusters, cu_buf);
            if (err != NTFS_OK) {
                break;
            }
        }
        memcpy(cu_buf + in_cu, in + done, take);
        err = write_single_cu(attr, cu_idx, cu_clusters, cu_buf, comp_buf,
                              &all_old_rl, &all_new_rl);
        if (err != NTFS_OK) {
            break;
        }
        done += take;
    }

    free(cu_buf);
    free(comp_buf);

    if (err == NTFS_OK) {
        uint64_t end_off = offset + done;
        if (end_off > attr->data_size) {
            attr->data_size = end_off;
        }
        if (end_off > attr->initialized_size) {
            attr->initialized_size = end_off;
        }
        attr->allocated_size  = ntfs_runlist_total_clusters(&attr->runlist) * clus_size;
        attr->compressed_size = ntfs_runlist_physical_clusters(&attr->runlist) * clus_size;

        /* Flush $Bitmap BEFORE persisting MFT, then free old CU clusters AFTER persist */
        if (vol->alloc != NULL) {
            err = ntfs_alloc_flush(vol->alloc);
        }
        if (err == NTFS_OK) {
            err = ntfs_attr_persist_nonresident(attr);
        }
    }

    if (err == NTFS_OK) {
        if (vol->alloc != NULL && all_old_rl.count > 0) {
            (void)ntfs_free_clusters(vol->alloc, &all_old_rl);
        }
        *out_written = done;
    } else {
        /* Roll back newly allocated clusters and restore original attr state */
        if (vol->alloc != NULL && all_new_rl.count > 0) {
            (void)ntfs_free_clusters(vol->alloc, &all_new_rl);
        }
        ntfs_runlist_free(&attr->runlist);
        attr->runlist          = orig_rl;
        ntfs_runlist_init(&orig_rl);
        attr->allocated_size   = orig_alloc;
        attr->data_size        = orig_data;
        attr->initialized_size = orig_init;
        attr->compressed_size  = orig_comp;
    }

    ntfs_runlist_free(&orig_rl);
    ntfs_runlist_free(&all_old_rl);
    ntfs_runlist_free(&all_new_rl);
    return err;
}

ntfs_err_t ntfs_lznt1_truncate(ntfs_attr_handle_t *attr, uint64_t new_size) {
    if (attr == NULL) {
        return NTFS_ERR_INVAL;
    }
    if (attr->vol->opts.read_only) {
        return NTFS_ERR_ROFS;
    }
    if (!attr->non_resident || (attr->flags & NTFS_ATTR_FLAG_COMPRESSED) == 0) {
        return ntfs_attr_truncate(attr, new_size);
    }

    ntfs_volume_t *vol   = attr->vol;
    uint32_t clus_size   = vol->boot.bytes_per_cluster;
    uint32_t cu_shift    = (attr->compression_unit > 0 && attr->compression_unit <= 8u)
                               ? attr->compression_unit
                               : NTFS_LZNT1_DEFAULT_CU_SHIFT;
    uint32_t cu_clusters = 1u << cu_shift;
    size_t   cu_bytes    = (size_t)cu_clusters * clus_size;

    ntfs_runlist_t orig_rl, all_old_rl, all_new_rl;
    ntfs_runlist_init(&all_old_rl);
    ntfs_runlist_init(&all_new_rl);
    ntfs_err_t err = clone_runlist(&attr->runlist, &orig_rl);
    if (err != NTFS_OK) {
        return err;
    }
    uint64_t orig_alloc = attr->allocated_size;
    uint64_t orig_data  = attr->data_size;
    uint64_t orig_init  = attr->initialized_size;
    uint64_t orig_comp  = attr->compressed_size;

    if (new_size == 0) {
        for (size_t i = 0; i < attr->runlist.count && err == NTFS_OK; ++i) {
            if (attr->runlist.runs[i].lcn != NTFS_LCN_HOLE) {
                err = ntfs_runlist_append(&all_old_rl, attr->runlist.runs[i].vcn,
                                          attr->runlist.runs[i].lcn,
                                          attr->runlist.runs[i].len);
            }
        }
        if (err == NTFS_OK) {
            err = ntfs_runlist_truncate(&attr->runlist, 0);
        }
        if (err == NTFS_OK) {
            attr->allocated_size   = 0;
            attr->data_size        = 0;
            attr->initialized_size = 0;
            attr->compressed_size  = 0;
            err = ntfs_attr_persist_nonresident(attr);
        }
    } else if (new_size >= attr->data_size) {
        /* Extend: normalize any partial uncompressed final CU before appending sparse CUs */
        uint64_t rounded = 0;
        if (!ntfs_add_u64(new_size, (uint64_t)cu_bytes - 1u, &rounded)) {
            err = NTFS_ERR_OVERFLOW;
        }
        uint64_t need_cus  = rounded / cu_bytes;
        uint64_t need_vcns = 0;
        if (err == NTFS_OK && !ntfs_mul_u64(need_cus, cu_clusters, &need_vcns)) {
            err = NTFS_ERR_OVERFLOW;
        }
        uint64_t cur_vcns = ntfs_runlist_total_clusters(&attr->runlist);
        if (err == NTFS_OK && (cur_vcns % cu_clusters) != 0) {
            uint64_t final_cu = cur_vcns / cu_clusters;
            uint8_t *cu_buf   = (uint8_t *)malloc(cu_bytes);
            uint8_t *comp_buf = (uint8_t *)malloc(cu_bytes + 64u);
            if (cu_buf == NULL || comp_buf == NULL) {
                err = NTFS_ERR_NOMEM;
            } else {
                err = read_cu_from_disk(attr, final_cu, cu_clusters, cu_buf);
                if (err == NTFS_OK) {
                    err = write_single_cu(attr, final_cu, cu_clusters, cu_buf, comp_buf,
                                          &all_old_rl, &all_new_rl);
                }
            }
            free(cu_buf);
            free(comp_buf);
            if (err == NTFS_OK && vol->alloc != NULL) {
                err = ntfs_alloc_flush(vol->alloc);
            }
            cur_vcns = ntfs_runlist_total_clusters(&attr->runlist);
        }
        if (err == NTFS_OK && need_vcns > cur_vcns) {
            err = ntfs_runlist_append(&attr->runlist, (ntfs_vcn_t)cur_vcns,
                                      NTFS_LCN_HOLE, need_vcns - cur_vcns);
        }
        if (err == NTFS_OK) {
            attr->data_size       = new_size;
            attr->allocated_size  = ntfs_runlist_total_clusters(&attr->runlist) * clus_size;
            attr->compressed_size = ntfs_runlist_physical_clusters(&attr->runlist) * clus_size;
            err = ntfs_attr_persist_nonresident(attr);
        }
    } else {
        /* Shrink: collect clusters strictly past final CU, RMW-zero tail of final CU */
        uint64_t final_cu   = (new_size - 1u) / cu_bytes;
        uint64_t keep_vcns  = (final_cu + 1u) * cu_clusters;
        size_t   tail_in_cu = (size_t)(new_size % cu_bytes);

        for (size_t i = 0; i < attr->runlist.count && err == NTFS_OK; ++i) {
            const ntfs_run_t *r = &attr->runlist.runs[i];
            if (r->lcn == NTFS_LCN_HOLE) {
                continue;
            }
            uint64_t r_start = (uint64_t)r->vcn;
            uint64_t r_end   = r_start + r->len;
            if (r_end > keep_vcns) {
                uint64_t cut_start = (r_start < keep_vcns) ? keep_vcns : r_start;
                uint64_t cut_off   = cut_start - r_start;
                err = ntfs_runlist_append(&all_old_rl, (ntfs_vcn_t)cut_start,
                                          r->lcn + (ntfs_lcn_t)cut_off,
                                          r_end - cut_start);
            }
        }

        if (err == NTFS_OK) {
            err = ntfs_runlist_truncate(&attr->runlist, keep_vcns);
        }

        if (err == NTFS_OK && tail_in_cu != 0) {
            uint8_t *cu_buf   = (uint8_t *)malloc(cu_bytes);
            uint8_t *comp_buf = (uint8_t *)malloc(cu_bytes + 64u);
            if (cu_buf == NULL || comp_buf == NULL) {
                err = NTFS_ERR_NOMEM;
            } else {
                err = read_cu_from_disk(attr, final_cu, cu_clusters, cu_buf);
                if (err == NTFS_OK) {
                    memset(cu_buf + tail_in_cu, 0, cu_bytes - tail_in_cu);
                    err = write_single_cu(attr, final_cu, cu_clusters, cu_buf, comp_buf,
                                          &all_old_rl, &all_new_rl);
                }
            }
            free(cu_buf);
            free(comp_buf);
        }

        if (err == NTFS_OK) {
            attr->data_size = new_size;
            if (attr->initialized_size > new_size) {
                attr->initialized_size = new_size;
            }
            attr->allocated_size  = ntfs_runlist_total_clusters(&attr->runlist) * clus_size;
            attr->compressed_size = ntfs_runlist_physical_clusters(&attr->runlist) * clus_size;
            if (vol->alloc != NULL) {
                err = ntfs_alloc_flush(vol->alloc);
            }
            if (err == NTFS_OK) {
                err = ntfs_attr_persist_nonresident(attr);
            }
        }
    }

    if (err == NTFS_OK) {
        if (vol->alloc != NULL && all_old_rl.count > 0) {
            (void)ntfs_free_clusters(vol->alloc, &all_old_rl);
        }
    } else {
        if (vol->alloc != NULL && all_new_rl.count > 0) {
            (void)ntfs_free_clusters(vol->alloc, &all_new_rl);
        }
        ntfs_runlist_free(&attr->runlist);
        attr->runlist          = orig_rl;
        ntfs_runlist_init(&orig_rl);
        attr->allocated_size   = orig_alloc;
        attr->data_size        = orig_data;
        attr->initialized_size = orig_init;
        attr->compressed_size  = orig_comp;
    }

    ntfs_runlist_free(&orig_rl);
    ntfs_runlist_free(&all_old_rl);
    ntfs_runlist_free(&all_new_rl);
    return err;
}

/* ==========================================================================
 * 2. MS-XCA XPRESS Huffman Decompressor (for WOF XPRESS4K/8K/16K)
 * ========================================================================== */

#define XPRESS_HUFF_SYMS     512u
#define XPRESS_HUFF_MAX_BITS 15u
#define XPRESS_HUFF_TBL_SIZE (1u << XPRESS_HUFF_MAX_BITS)

typedef struct xpress_bitstream {
    const uint8_t *src;
    size_t         src_len;
    size_t         pos;
    uint32_t       buf;
    int32_t        bits;
} xpress_bs_t;

static ntfs_err_t xpress_bs_init(xpress_bs_t *bs, const uint8_t *src, size_t len) {
    bs->src     = src;
    bs->src_len = len;
    bs->pos     = 0;
    bs->buf     = 0;
    bs->bits    = 0;
    if (len < 2u) {
        return NTFS_ERR_COMPRESSED;
    }
    uint32_t w0 = ntfs_le16(src + 0);
    bs->pos = 2u;
    bs->buf = w0 << 16u;
    bs->bits = 16;
    if (len >= 4u) {
        uint32_t w1 = ntfs_le16(src + 2u);
        bs->pos = 4u;
        bs->buf |= w1;
        bs->bits = 32;
    }
    return NTFS_OK;
}

static inline uint32_t xpress_bs_peek(const xpress_bs_t *bs, uint32_t n) {
    if (n == 0) {
        return 0;
    }
    return bs->buf >> (32u - n);
}

static inline void xpress_bs_drop(xpress_bs_t *bs, uint32_t n) {
    bs->buf  <<= n;
    bs->bits  -= (int32_t)n;
    if (bs->bits < 16) {
        if (bs->pos + 2u <= bs->src_len) {
            uint32_t w = ntfs_le16(bs->src + bs->pos);
            bs->pos += 2u;
            bs->buf |= w << (uint32_t)(16 - bs->bits);
            bs->bits += 16;
        }
    }
}

static ntfs_err_t build_huff_table(const uint8_t *lens, size_t num_syms,
                                   uint32_t max_bits, uint16_t *table) {
    uint32_t count[16] = {0};
    for (size_t i = 0; i < num_syms; ++i) {
        if (lens[i] > max_bits) {
            return NTFS_ERR_COMPRESSED;
        }
        if (lens[i] > 0) {
            count[lens[i]]++;
        }
    }

    uint32_t next_code[16] = {0};
    uint32_t code = 0;
    for (uint32_t bits = 1u; bits <= max_bits; ++bits) {
        code = (code + count[bits - 1u]) << 1u;
        next_code[bits] = code;
    }

    size_t tbl_size = (size_t)1u << max_bits;
    memset(table, 0xFF, tbl_size * sizeof(uint16_t));

    for (size_t sym = 0; sym < num_syms; ++sym) {
        uint8_t l = lens[sym];
        if (l == 0) {
            continue;
        }
        uint32_t c = next_code[l]++;
        uint32_t shift = max_bits - l;
        uint32_t start = c << shift;
        uint32_t span  = 1u << shift;
        if (start + span > tbl_size) {
            return NTFS_ERR_COMPRESSED;
        }
        uint16_t entry = (uint16_t)((sym & 0x0FFFu) | ((size_t)l << 12u));
        for (uint32_t k = 0; k < span; ++k) {
            table[start + k] = entry;
        }
    }
    return NTFS_OK;
}

ntfs_err_t ntfs_xpress_huff_decompress(const uint8_t *src, size_t src_len,
                                       uint8_t *dst, size_t expected_out_len) {
    if (src == NULL || dst == NULL) {
        return NTFS_ERR_INVAL;
    }
    if (expected_out_len == 0) {
        return NTFS_OK;
    }
    if (src_len < 256u) {
        return NTFS_ERR_COMPRESSED;
    }

    uint8_t lens[XPRESS_HUFF_SYMS];
    for (size_t i = 0; i < 256u; ++i) {
        lens[2u * i]      = (uint8_t)(src[i] & 0x0Fu);
        lens[2u * i + 1u] = (uint8_t)(src[i] >> 4u);
    }

    uint16_t *table = (uint16_t *)malloc(XPRESS_HUFF_TBL_SIZE * sizeof(uint16_t));
    if (table == NULL) {
        return NTFS_ERR_NOMEM;
    }

    ntfs_err_t err = build_huff_table(lens, XPRESS_HUFF_SYMS, XPRESS_HUFF_MAX_BITS, table);
    if (err != NTFS_OK) {
        free(table);
        return err;
    }

    xpress_bs_t bs;
    err = xpress_bs_init(&bs, src + 256u, src_len - 256u);
    if (err != NTFS_OK) {
        free(table);
        return err;
    }

    size_t out_pos = 0;
    while (out_pos < expected_out_len) {
        uint32_t idx   = xpress_bs_peek(&bs, XPRESS_HUFF_MAX_BITS);
        uint16_t entry = table[idx];
        uint32_t clen  = (uint32_t)(entry >> 12u);
        uint32_t sym   = (uint32_t)(entry & 0x0FFFu);
        if (clen == 0 || clen > XPRESS_HUFF_MAX_BITS || (int32_t)clen > bs.bits) {
            free(table);
            return NTFS_ERR_COMPRESSED;
        }
        xpress_bs_drop(&bs, clen);

        if (sym < 256u) {
            dst[out_pos++] = (uint8_t)sym;
        } else {
            if (sym == 256u && out_pos == expected_out_len) {
                break;
            }
            sym -= 256u;
            uint32_t match_len = sym & 0x0Fu;
            uint32_t off_bits  = sym >> 4u;

            if (match_len == 15u) {
                if (bs.pos >= bs.src_len) {
                    free(table);
                    return NTFS_ERR_COMPRESSED;
                }
                uint8_t extra = bs.src[bs.pos++];
                if (extra == 255u) {
                    if (bs.pos + 2u > bs.src_len) {
                        free(table);
                        return NTFS_ERR_COMPRESSED;
                    }
                    uint16_t ext16 = ntfs_le16(bs.src + bs.pos);
                    bs.pos += 2u;
                    if (ext16 == 0) {
                        if (bs.pos + 4u > bs.src_len) {
                            free(table);
                            return NTFS_ERR_COMPRESSED;
                        }
                        match_len = ntfs_le32(bs.src + bs.pos);
                        bs.pos += 4u;
                    } else {
                        match_len = ext16;
                    }
                } else {
                    match_len = 15u + extra;
                }
            }
            if (match_len > UINT32_MAX - 3u) {
                free(table);
                return NTFS_ERR_COMPRESSED;
            }
            match_len += 3u;

            uint32_t off_extra = 0;
            if (off_bits > 0) {
                if ((int32_t)off_bits > bs.bits) {
                    free(table);
                    return NTFS_ERR_COMPRESSED;
                }
                off_extra = xpress_bs_peek(&bs, off_bits);
                xpress_bs_drop(&bs, off_bits);
            }
            size_t offset = ((size_t)1u << off_bits) + (size_t)off_extra;
            if (offset == 0 || offset > out_pos || out_pos + match_len > expected_out_len) {
                free(table);
                return NTFS_ERR_COMPRESSED;
            }
            for (uint32_t i = 0; i < match_len; ++i) {
                dst[out_pos + i] = dst[out_pos + i - offset];
            }
            out_pos += match_len;
        }
    }

    free(table);
    return (out_pos == expected_out_len) ? NTFS_OK : NTFS_ERR_COMPRESSED;
}

/* ==========================================================================
 * 3. MS-XCA LZX Decompressor (32 KiB window, no E8 translation, for WOF)
 * ========================================================================== */

#define LZX_NUM_CHARS        256u
#define LZX_NUM_POS_SLOTS    30u   /* 32 KiB window */
#define LZX_MAIN_SYMS        (LZX_NUM_CHARS + 8u * LZX_NUM_POS_SLOTS) /* 496 */
#define LZX_LEN_SYMS         249u
#define LZX_PRETREE_SYMS     20u
#define LZX_ALIGNED_SYMS     8u
#define LZX_MAX_BITS         16u

static const uint32_t lzx_extra_bits[LZX_NUM_POS_SLOTS] = {
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6,
    7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13
};

static const uint32_t lzx_pos_base[LZX_NUM_POS_SLOTS] = {
    0, 1, 2, 3, 4, 6, 8, 12, 16, 24, 32, 48, 64, 96, 128, 192,
    256, 384, 512, 768, 1024, 1536, 2048, 3072, 4096, 6144,
    8192, 12288, 16384, 24576
};

typedef struct lzx_bs {
    const uint8_t *src;
    size_t         len;
    size_t         pos;
    uint32_t       buf;
    uint32_t       bits;
} lzx_bs_t;

static void lzx_bs_ensure(lzx_bs_t *bs, uint32_t n) {
    while (bs->bits < n && bs->pos + 2u <= bs->len) {
        uint32_t w = ntfs_le16(bs->src + bs->pos);
        bs->pos += 2u;
        bs->buf |= w << (16u - bs->bits);
        bs->bits += 16u;
    }
}

static uint32_t lzx_bs_read(lzx_bs_t *bs, uint32_t n) {
    if (n == 0) {
        return 0;
    }
    lzx_bs_ensure(bs, n);
    uint32_t val = bs->buf >> (32u - n);
    bs->buf <<= n;
    bs->bits = (bs->bits >= n) ? (bs->bits - n) : 0u;
    return val;
}

typedef struct lzx_huff {
    uint16_t *tbl;
    uint32_t  max_bits;
} lzx_huff_t;

static ntfs_err_t lzx_huff_build(lzx_huff_t *h, const uint8_t *lens,
                                 size_t num_syms, uint32_t max_bits) {
    uint32_t count[17] = {0};
    for (size_t i = 0; i < num_syms; ++i) {
        if (lens[i] > max_bits) {
            return NTFS_ERR_COMPRESSED;
        }
        if (lens[i] > 0) {
            count[lens[i]]++;
        }
    }
    uint32_t next_code[17] = {0};
    uint32_t code = 0;
    for (uint32_t b = 1u; b <= max_bits; ++b) {
        code = (code + count[b - 1u]) << 1u;
        next_code[b] = code;
    }

    size_t tsz = (size_t)1u << max_bits;
    memset(h->tbl, 0xFF, tsz * sizeof(uint16_t));
    h->max_bits = max_bits;

    for (size_t sym = 0; sym < num_syms; ++sym) {
        uint8_t l = lens[sym];
        if (l == 0) {
            continue;
        }
        uint32_t c = next_code[l]++;
        uint32_t shift = max_bits - l;
        uint32_t start = c << shift;
        uint32_t span  = 1u << shift;
        if (start + span > tsz) {
            return NTFS_ERR_COMPRESSED;
        }
        /* Pack sym (low 11 bits) and len (high 5 bits) */
        uint16_t e = (uint16_t)((sym & 0x07FFu) | ((size_t)l << 11u));
        for (uint32_t k = 0; k < span; ++k) {
            h->tbl[start + k] = e;
        }
    }
    return NTFS_OK;
}

static ntfs_err_t lzx_huff_decode(lzx_bs_t *bs, const lzx_huff_t *h, uint32_t *out_sym) {
    lzx_bs_ensure(bs, h->max_bits);
    uint32_t idx = bs->buf >> (32u - h->max_bits);
    uint16_t e   = h->tbl[idx];
    uint32_t l   = (uint32_t)(e >> 11u);
    if (l == 0 || l > h->max_bits || l > bs->bits) {
        return NTFS_ERR_COMPRESSED;
    }
    bs->buf <<= l;
    bs->bits = (bs->bits >= l) ? (bs->bits - l) : 0u;
    *out_sym = (uint32_t)(e & 0x07FFu);
    return NTFS_OK;
}

static ntfs_err_t lzx_read_lens(lzx_bs_t *bs, uint8_t *lens, size_t first, size_t last) {
    uint8_t pre_lens[LZX_PRETREE_SYMS];
    for (size_t i = 0; i < LZX_PRETREE_SYMS; ++i) {
        pre_lens[i] = (uint8_t)lzx_bs_read(bs, 4u);
    }
    uint16_t *pre_alloc = (uint16_t *)malloc((1u << 15u) * sizeof(uint16_t));
    if (pre_alloc == NULL) {
        return NTFS_ERR_NOMEM;
    }
    lzx_huff_t pre = { pre_alloc, 15u };
    ntfs_err_t err = lzx_huff_build(&pre, pre_lens, LZX_PRETREE_SYMS, 15u);
    if (err != NTFS_OK) {
        free(pre_alloc);
        return err;
    }

    size_t i = first;
    while (i < last) {
        uint32_t sym = 0;
        err = lzx_huff_decode(bs, &pre, &sym);
        if (err != NTFS_OK) {
            free(pre_alloc);
            return err;
        }
        if (sym == 17u) {
            uint32_t run = lzx_bs_read(bs, 4u) + 4u;
            for (uint32_t k = 0; k < run && i < last; ++k) {
                lens[i++] = 0;
            }
        } else if (sym == 18u) {
            uint32_t run = lzx_bs_read(bs, 5u) + 20u;
            for (uint32_t k = 0; k < run && i < last; ++k) {
                lens[i++] = 0;
            }
        } else if (sym == 19u) {
            uint32_t run = lzx_bs_read(bs, 1u) + 4u;
            uint32_t z = 0;
            err = lzx_huff_decode(bs, &pre, &z);
            if (err != NTFS_OK || z >= 17u) {
                free(pre_alloc);
                return (err != NTFS_OK) ? err : NTFS_ERR_COMPRESSED;
            }
            uint8_t val = (uint8_t)((lens[i] + 17u - z) % 17u);
            for (uint32_t k = 0; k < run && i < last; ++k) {
                lens[i++] = val;
            }
        } else if (sym < 17u) {
            lens[i] = (uint8_t)((lens[i] + 17u - sym) % 17u);
            i++;
        } else {
            free(pre_alloc);
            return NTFS_ERR_COMPRESSED;
        }
    }

    free(pre_alloc);
    return NTFS_OK;
}

ntfs_err_t ntfs_lzx_decompress(const uint8_t *src, size_t src_len,
                               uint8_t *dst, size_t expected_out_len) {
    if (src == NULL || dst == NULL) {
        return NTFS_ERR_INVAL;
    }
    if (expected_out_len == 0) {
        return NTFS_OK;
    }

    uint16_t *main_tbl    = (uint16_t *)malloc((1u << LZX_MAX_BITS) * sizeof(uint16_t));
    uint16_t *len_tbl     = (uint16_t *)malloc((1u << LZX_MAX_BITS) * sizeof(uint16_t));
    uint16_t *aligned_tbl = (uint16_t *)malloc((1u << 8u) * sizeof(uint16_t));
    if (main_tbl == NULL || len_tbl == NULL || aligned_tbl == NULL) {
        free(main_tbl);
        free(len_tbl);
        free(aligned_tbl);
        return NTFS_ERR_NOMEM;
    }

    uint8_t main_lens[LZX_MAIN_SYMS];
    uint8_t len_lens[LZX_LEN_SYMS];
    uint8_t aligned_lens[LZX_ALIGNED_SYMS];
    memset(main_lens, 0, sizeof(main_lens));
    memset(len_lens, 0, sizeof(len_lens));
    memset(aligned_lens, 0, sizeof(aligned_lens));

    lzx_huff_t main_h    = { main_tbl, LZX_MAX_BITS };
    lzx_huff_t len_h     = { len_tbl, LZX_MAX_BITS };
    lzx_huff_t aligned_h = { aligned_tbl, 8u };

    lzx_bs_t bs = { src, src_len, 0, 0, 0 };
    uint32_t r0 = 1u, r1 = 1u, r2 = 1u;
    size_t out_pos = 0;
    ntfs_err_t err = NTFS_OK;

    while (out_pos < expected_out_len) {
        uint32_t block_type = lzx_bs_read(&bs, 3u);
        uint32_t is_def_sz  = lzx_bs_read(&bs, 1u);
        uint32_t block_len  = is_def_sz ? 32768u : lzx_bs_read(&bs, 16u);
        if (block_len == 0) {
            err = NTFS_ERR_COMPRESSED;
            break;
        }
        if (out_pos + block_len > expected_out_len) {
            block_len = (uint32_t)(expected_out_len - out_pos);
        }

        if (block_type == 3u) {
            /* Uncompressed block */
            uint32_t rem_bits = bs.bits & 15u;
            if (rem_bits > 0) {
                (void)lzx_bs_read(&bs, rem_bits);
            }
            /* Rewind any extra 16-bit words buffered */
            while (bs.bits >= 16u && bs.pos >= 2u) {
                bs.pos -= 2u;
                bs.bits -= 16u;
            }
            bs.buf = 0;
            bs.bits = 0;
            if (bs.pos + 12u + block_len > bs.len) {
                err = NTFS_ERR_COMPRESSED;
                break;
            }
            r0 = ntfs_le32(bs.src + bs.pos);
            r1 = ntfs_le32(bs.src + bs.pos + 4u);
            r2 = ntfs_le32(bs.src + bs.pos + 8u);
            bs.pos += 12u;
            memcpy(dst + out_pos, bs.src + bs.pos, block_len);
            out_pos += block_len;
            bs.pos  += block_len;
            if ((block_len & 1u) != 0 && bs.pos < bs.len) {
                bs.pos++;
            }
            continue;
        }

        if (block_type != 1u && block_type != 2u) {
            err = NTFS_ERR_COMPRESSED;
            break;
        }

        if (block_type == 2u) {
            for (size_t i = 0; i < LZX_ALIGNED_SYMS; ++i) {
                aligned_lens[i] = (uint8_t)lzx_bs_read(&bs, 3u);
            }
            err = lzx_huff_build(&aligned_h, aligned_lens, LZX_ALIGNED_SYMS, 8u);
            if (err != NTFS_OK) {
                break;
            }
        }

        err = lzx_read_lens(&bs, main_lens, 0, LZX_NUM_CHARS);
        if (err == NTFS_OK) {
            err = lzx_read_lens(&bs, main_lens, LZX_NUM_CHARS, LZX_MAIN_SYMS);
        }
        if (err == NTFS_OK) {
            err = lzx_huff_build(&main_h, main_lens, LZX_MAIN_SYMS, LZX_MAX_BITS);
        }
        if (err == NTFS_OK) {
            err = lzx_read_lens(&bs, len_lens, 0, LZX_LEN_SYMS);
        }
        if (err == NTFS_OK) {
            err = lzx_huff_build(&len_h, len_lens, LZX_LEN_SYMS, LZX_MAX_BITS);
        }
        if (err != NTFS_OK) {
            break;
        }

        size_t block_end = out_pos + block_len;
        while (out_pos < block_end) {
            uint32_t sym = 0;
            err = lzx_huff_decode(&bs, &main_h, &sym);
            if (err != NTFS_OK) {
                break;
            }
            if (sym < LZX_NUM_CHARS) {
                dst[out_pos++] = (uint8_t)sym;
            } else {
                sym -= LZX_NUM_CHARS;
                uint32_t match_len  = sym & 7u;
                uint32_t pos_slot   = sym >> 3u;
                if (pos_slot >= LZX_NUM_POS_SLOTS) {
                    err = NTFS_ERR_COMPRESSED;
                    break;
                }
                if (match_len == 7u) {
                    uint32_t extra_len = 0;
                    err = lzx_huff_decode(&bs, &len_h, &extra_len);
                    if (err != NTFS_OK) {
                        break;
                    }
                    match_len += extra_len;
                }
                match_len += 2u;

                uint32_t offset = 0;
                if (pos_slot == 0) {
                    offset = r0;
                } else if (pos_slot == 1u) {
                    offset = r1;
                    r1 = r0;
                    r0 = offset;
                } else if (pos_slot == 2u) {
                    offset = r2;
                    r2 = r0;
                    r0 = offset;
                } else {
                    uint32_t eb = lzx_extra_bits[pos_slot];
                    uint32_t formatted_off = lzx_pos_base[pos_slot];
                    if (block_type == 2u && eb >= 3u) {
                        uint32_t verbatim = lzx_bs_read(&bs, eb - 3u) << 3u;
                        uint32_t aligned  = 0;
                        err = lzx_huff_decode(&bs, &aligned_h, &aligned);
                        if (err != NTFS_OK) {
                            break;
                        }
                        formatted_off += verbatim + aligned;
                    } else {
                        formatted_off += lzx_bs_read(&bs, eb);
                    }
                    offset = formatted_off - 2u;
                    r2 = r1;
                    r1 = r0;
                    r0 = offset;
                }

                if (offset == 0 || offset > out_pos || out_pos + match_len > block_end) {
                    err = NTFS_ERR_COMPRESSED;
                    break;
                }
                for (uint32_t i = 0; i < match_len; ++i) {
                    dst[out_pos + i] = dst[out_pos + i - offset];
                }
                out_pos += match_len;
            }
        }
        if (err != NTFS_OK) {
            break;
        }
    }

    free(main_tbl);
    free(len_tbl);
    free(aligned_tbl);
    return err;
}

/* ==========================================================================
 * 4. WOF / CompactOS Detection, Transparent Read & Decompress-on-Write
 * ========================================================================== */

/* "WofCompressedData" in UTF-16LE (17 chars = 34 bytes) */
static const uint8_t NTFS_WOF_ADS_UTF16LE[34] = {
    'W',0, 'o',0, 'f',0, 'C',0, 'o',0, 'm',0, 'p',0, 'r',0, 'e',0,
    's',0, 's',0, 'e',0, 'd',0, 'D',0, 'a',0, 't',0, 'a',0
};

ntfs_err_t ntfs_wof_detect(ntfs_volume_t *vol, ntfs_mft_no_t mft_no,
                           bool *out_is_wof, ntfs_wof_info_t *out_info) {
    if (vol == NULL || out_is_wof == NULL) {
        return NTFS_ERR_INVAL;
    }
    *out_is_wof = false;
    if (out_info != NULL) {
        memset(out_info, 0, sizeof(*out_info));
    }

    ntfs_attr_handle_t rp;
    ntfs_err_t err = ntfs_attr_open(vol, mft_no, NTFS_AT_REPARSE_POINT, NULL, 0, &rp);
    if (err == NTFS_ERR_NOENT) {
        return NTFS_OK;
    }
    if (err != NTFS_OK) {
        return err;
    }

    if (rp.data_size < 24u || rp.data_size > 16384u) {
        ntfs_attr_close(&rp);
        return NTFS_OK;
    }

    uint8_t buf[32];
    size_t to_read = (rp.data_size < sizeof(buf)) ? (size_t)rp.data_size : sizeof(buf);
    size_t got = 0;
    err = ntfs_attr_pread(&rp, buf, to_read, 0, &got);
    ntfs_attr_close(&rp);
    if (err != NTFS_OK || got < 24u) {
        return err;
    }

    uint32_t tag = ntfs_le32(buf + 0x00);
    if (tag != NTFS_REPARSE_TAG_WOF) {
        return NTFS_OK;
    }
    uint16_t dlen       = ntfs_le16(buf + 0x04);
    uint32_t wof_ver    = ntfs_le32(buf + 0x08);
    uint32_t wof_prov   = ntfs_le32(buf + 0x0C);
    uint32_t fp_ver     = ntfs_le32(buf + 0x10);
    uint32_t alg        = ntfs_le32(buf + 0x14);
    uint32_t flags      = (dlen >= 20u && got >= 28u) ? ntfs_le32(buf + 0x18) : 0u;

    if (wof_ver != 1u || wof_prov != 2u || fp_ver != 1u || alg > 3u) {
        return NTFS_OK;
    }

    uint32_t chunk_sz = 4096u;
    switch ((ntfs_wof_alg_t)alg) {
    case NTFS_WOF_ALG_XPRESS4K:  chunk_sz = 4096u;  break;
    case NTFS_WOF_ALG_LZX:       chunk_sz = 32768u; break;
    case NTFS_WOF_ALG_XPRESS8K:  chunk_sz = 8192u;  break;
    case NTFS_WOF_ALG_XPRESS16K: chunk_sz = 16384u; break;
    }

    *out_is_wof = true;
    if (out_info != NULL) {
        out_info->wof_version           = wof_ver;
        out_info->wof_provider          = wof_prov;
        out_info->file_provider_version = fp_ver;
        out_info->algorithm             = (ntfs_wof_alg_t)alg;
        out_info->chunk_size            = chunk_sz;
        out_info->flags                 = flags;
    }
    return NTFS_OK;
}

ntfs_err_t ntfs_wof_pread(ntfs_volume_t *vol, ntfs_mft_no_t mft_no,
                          const ntfs_wof_info_t *info,
                          void *buf, size_t len, uint64_t offset,
                          size_t *out_read) {
    if (vol == NULL || info == NULL || buf == NULL || out_read == NULL) {
        return NTFS_ERR_INVAL;
    }
    *out_read = 0;

    ntfs_attr_handle_t data_attr;
    ntfs_err_t err = ntfs_attr_open(vol, mft_no, NTFS_AT_DATA, NULL, 0, &data_attr);
    if (err != NTFS_OK) {
        return err;
    }
    uint64_t uncomp_size = data_attr.data_size;
    ntfs_attr_close(&data_attr);

    if (offset >= uncomp_size || len == 0) {
        return NTFS_OK;
    }
    size_t to_read = len;
    if ((uint64_t)to_read > uncomp_size - offset) {
        to_read = (size_t)(uncomp_size - offset);
    }

    ntfs_attr_handle_t wof_attr;
    err = ntfs_attr_open(vol, mft_no, NTFS_AT_DATA, NTFS_WOF_ADS_UTF16LE, 17, &wof_attr);
    if (err != NTFS_OK) {
        return err;
    }

    uint32_t C = info->chunk_size;
    uint64_t N = (uncomp_size + C - 1u) / C;
    size_t entry_w = (uncomp_size <= 0xFFFFFFFFULL) ? 4u : 8u;
    uint64_t table_size = (N > 1u) ? (N - 1u) * (uint64_t)entry_w : 0u;
    if (table_size > wof_attr.data_size) {
        ntfs_attr_close(&wof_attr);
        return NTFS_ERR_COMPRESSED;
    }
    uint64_t payload_total = wof_attr.data_size - table_size;

    uint8_t *comp_buf   = (uint8_t *)malloc(C + 64u);
    uint8_t *uncomp_buf = (uint8_t *)malloc(C);
    if (comp_buf == NULL || uncomp_buf == NULL) {
        free(comp_buf);
        free(uncomp_buf);
        ntfs_attr_close(&wof_attr);
        return NTFS_ERR_NOMEM;
    }

    uint8_t *out = (uint8_t *)buf;
    size_t done = 0;

    while (done < to_read) {
        uint64_t cur_off = offset + done;
        uint64_t cidx    = cur_off / C;
        size_t   in_chk  = (size_t)(cur_off % C);
        size_t   take    = C - in_chk;
        if (take > to_read - done) {
            take = to_read - done;
        }

        uint64_t c_start = 0;
        uint64_t c_end   = payload_total;

        if (cidx > 0) {
            uint8_t eb[8];
            size_t got = 0;
            err = ntfs_attr_pread(&wof_attr, eb, entry_w, (cidx - 1u) * entry_w, &got);
            if (err != NTFS_OK || got != entry_w) {
                err = (err == NTFS_OK) ? NTFS_ERR_COMPRESSED : err;
                break;
            }
            c_start = (entry_w == 4u) ? (uint64_t)ntfs_le32(eb) : ntfs_le64(eb);
        }
        if (cidx + 1u < N) {
            uint8_t eb[8];
            size_t got = 0;
            err = ntfs_attr_pread(&wof_attr, eb, entry_w, cidx * entry_w, &got);
            if (err != NTFS_OK || got != entry_w) {
                err = (err == NTFS_OK) ? NTFS_ERR_COMPRESSED : err;
                break;
            }
            c_end = (entry_w == 4u) ? (uint64_t)ntfs_le32(eb) : ntfs_le64(eb);
        }

        if (c_end < c_start || c_end > payload_total) {
            err = NTFS_ERR_COMPRESSED;
            break;
        }
        uint64_t comp_len = c_end - c_start;
        size_t uncomp_len = (cidx + 1u == N && (uncomp_size % C) != 0)
            ? (size_t)(uncomp_size % C)
            : (size_t)C;
        if (comp_len > uncomp_len) {
            err = NTFS_ERR_COMPRESSED;
            break;
        }

        size_t got = 0;
        err = ntfs_attr_pread(&wof_attr, comp_buf, (size_t)comp_len, table_size + c_start, &got);
        if (err != NTFS_OK || got != (size_t)comp_len) {
            err = (err == NTFS_OK) ? NTFS_ERR_COMPRESSED : err;
            break;
        }

        if (comp_len == uncomp_len) {
            memcpy(uncomp_buf, comp_buf, uncomp_len);
        } else if (info->algorithm == NTFS_WOF_ALG_LZX) {
            err = ntfs_lzx_decompress(comp_buf, (size_t)comp_len, uncomp_buf, uncomp_len);
        } else {
            err = ntfs_xpress_huff_decompress(comp_buf, (size_t)comp_len, uncomp_buf, uncomp_len);
        }
        if (err != NTFS_OK) {
            break;
        }

        memcpy(out + done, uncomp_buf + in_chk, take);
        done += take;
    }

    free(comp_buf);
    free(uncomp_buf);
    ntfs_attr_close(&wof_attr);

    if (err == NTFS_OK) {
        *out_read = done;
    }
    return err;
}

ntfs_err_t ntfs_wof_decompress_on_write(ntfs_volume_t *vol, ntfs_mft_no_t mft_no) {
    if (vol == NULL) {
        return NTFS_ERR_INVAL;
    }
    if (vol->opts.read_only) {
        return NTFS_ERR_ROFS;
    }

    bool is_wof = false;
    ntfs_wof_info_t info;
    ntfs_err_t err = ntfs_wof_detect(vol, mft_no, &is_wof, &info);
    if (err != NTFS_OK || !is_wof) {
        return err;
    }

    /* Step 1: Decompress full stream into unnamed $DATA and flush to disk */
    ntfs_attr_handle_t data_attr;
    err = ntfs_attr_open(vol, mft_no, NTFS_AT_DATA, NULL, 0, &data_attr);
    if (err != NTFS_OK) {
        return err;
    }
    uint64_t uncomp_size = data_attr.data_size;

    const size_t step_sz = 65536u;
    uint8_t *buf = (uint8_t *)malloc(step_sz);
    if (buf == NULL) {
        ntfs_attr_close(&data_attr);
        return NTFS_ERR_NOMEM;
    }

    uint64_t off = 0;
    while (off < uncomp_size) {
        size_t want = (uncomp_size - off < step_sz) ? (size_t)(uncomp_size - off) : step_sz;
        size_t got  = 0;
        err = ntfs_wof_pread(vol, mft_no, &info, buf, want, off, &got);
        if (err != NTFS_OK || got != want) {
            err = (err == NTFS_OK) ? NTFS_ERR_COMPRESSED : err;
            break;
        }
        size_t wr = 0;
        err = ntfs_attr_pwrite(&data_attr, buf, want, off, &wr);
        if (err != NTFS_OK) {
            break;
        }
        off += want;
    }
    free(buf);
    if (err != NTFS_OK) {
        /* Roll back partially allocated unnamed $DATA clusters while PRESERVING
         * data_size == uncomp_size so the original WOF file stays 100% intact! */
        ntfs_runlist_t rollback_rl;
        ntfs_runlist_init(&rollback_rl);
        for (size_t i = 0; i < data_attr.runlist.count; ++i) {
            if (data_attr.runlist.runs[i].lcn != NTFS_LCN_HOLE) {
                (void)ntfs_runlist_append(&rollback_rl, data_attr.runlist.runs[i].vcn,
                                          data_attr.runlist.runs[i].lcn,
                                          data_attr.runlist.runs[i].len);
            }
        }
        (void)ntfs_runlist_truncate(&data_attr.runlist, 0);
        data_attr.allocated_size   = 0;
        data_attr.data_size        = uncomp_size;
        data_attr.initialized_size = 0;
        data_attr.compressed_size  = 0;
        if (data_attr.non_resident &&
            ntfs_attr_persist_nonresident(&data_attr) == NTFS_OK &&
            vol->alloc != NULL) {
            (void)ntfs_free_clusters(vol->alloc, &rollback_rl);
        }
        ntfs_runlist_free(&rollback_rl);
        ntfs_attr_close(&data_attr);
        return err;
    }
    ntfs_attr_close(&data_attr);

    /* Barrier 1: Flush $Bitmap AND data/MFT BEFORE removing $REPARSE_POINT */
    if (vol->alloc != NULL) {
        err = ntfs_alloc_flush(vol->alloc);
        if (err != NTFS_OK) {
            return err;
        }
    }
    err = ntfs_io_sync(vol->io);
    if (err != NTFS_OK) {
        return err;
    }

    /* Step 2: Delete $REPARSE_POINT (also clears FILE_ATTRIBUTE_REPARSE_POINT) */
    err = ntfs_reparse_delete(vol, mft_no);
    if (err != NTFS_OK) {
        return err;
    }

    /* Step 3: Free clusters of WofCompressedData ADS and delete its attribute (base + ext FRSs) */
    ntfs_attr_handle_t wof_attr;
    if (ntfs_attr_open(vol, mft_no, NTFS_AT_DATA, NTFS_WOF_ADS_UTF16LE, 17, &wof_attr) == NTFS_OK) {
        (void)ntfs_attr_truncate(&wof_attr, 0);
        ntfs_attr_close(&wof_attr);
    }

    uint32_t frs_size = vol->boot.mft_record_size;
    uint8_t *frs = (uint8_t *)malloc(frs_size);
    if (frs == NULL) {
        return NTFS_ERR_NOMEM;
    }

    /* Update $ATTRIBUTE_LIST BEFORE deleting/freeing any extension FRSs */
    ntfs_attr_handle_t al_attr;
    bool has_al = (ntfs_attr_open(vol, mft_no, NTFS_AT_ATTRIBUTE_LIST,
                                  NULL, 0, &al_attr) == NTFS_OK);
    if (has_al) {
        ntfs_mft_no_t *ext_list = NULL;
        size_t ext_count = 0, ext_cap = 0;
        bool base_cleaned = false;
        bool al_commit_ok = false;

        if (al_attr.data_size > 0 && al_attr.data_size <= 256u * 1024u) {
            size_t al_len = (size_t)al_attr.data_size;
            uint8_t *al_buf = (uint8_t *)malloc(al_len);
            uint8_t *new_al = (uint8_t *)malloc(al_len);
            if (al_buf != NULL && new_al != NULL) {
                size_t got = 0;
                if (ntfs_attr_pread(&al_attr, al_buf, al_len, 0, &got) == NTFS_OK) {
                    size_t pos = 0, out_pos = 0;
                    bool al_changed = false;
                    while (pos + 26u <= got) {
                        uint32_t etype = ntfs_le32(al_buf + pos);
                        uint16_t elen  = ntfs_le16(al_buf + pos + 4u);
                        uint8_t  enlen = al_buf[pos + 6u];
                        uint8_t  enoff = al_buf[pos + 7u];
                        if (elen < 26u || pos + elen > got) {
                            break;
                        }
                        bool is_wof_ads = (etype == NTFS_AT_DATA && enlen == 17u &&
                                           (size_t)enoff + 34u <= elen &&
                                           memcmp(al_buf + pos + enoff, NTFS_WOF_ADS_UTF16LE, 34u) == 0);
                        if (is_wof_ads) {
                            ntfs_mft_no_t ext_no = NTFS_MFT_NO(ntfs_le64(al_buf + pos + 16u));
                            if (ext_no != mft_no) {
                                bool dup = false;
                                for (size_t k = 0; k < ext_count; ++k) {
                                    if (ext_list[k] == ext_no) {
                                        dup = true;
                                        break;
                                    }
                                }
                                if (!dup) {
                                    if (ext_count == ext_cap) {
                                        size_t nc = (ext_cap == 0) ? 4u : ext_cap * 2u;
                                        ntfs_mft_no_t *np = (ntfs_mft_no_t *)realloc(
                                            ext_list, nc * sizeof(*np));
                                        if (np != NULL) {
                                            ext_list = np;
                                            ext_cap  = nc;
                                        }
                                    }
                                    if (ext_count < ext_cap) {
                                        ext_list[ext_count++] = ext_no;
                                    }
                                }
                            }
                            al_changed = true;
                        } else {
                            memcpy(new_al + out_pos, al_buf + pos, elen);
                            out_pos += elen;
                        }
                        pos += elen;
                    }

                    if (al_changed) {
                        if (!al_attr.non_resident) {
                            /* Atomically replace resident $ATTRIBUTE_LIST + delete base WofCompressedData */
                            if (ntfs_mft_read_record(vol, mft_no, frs) == NTFS_OK) {
                                ntfs_attr_hdr_t ahdr;
                                size_t aoff = 0;
                                ntfs_err_t al_err = ntfs_frs_find_attr(
                                    frs, frs_size, NTFS_AT_ATTRIBUTE_LIST, NULL, 0, &ahdr, &aoff);
                                if (al_err == NTFS_OK) {
                                    al_err = ntfs_frs_delete_attr_at(frs, frs_size, aoff);
                                }
                                if (al_err == NTFS_OK && out_pos > 0) {
                                    al_err = ntfs_frs_insert_resident_attr(
                                        frs, frs_size, NTFS_AT_ATTRIBUTE_LIST,
                                        NULL, 0, 0, new_al, out_pos);
                                }
                                if (al_err == NTFS_OK &&
                                    ntfs_frs_find_attr(frs, frs_size, NTFS_AT_DATA,
                                                       NTFS_WOF_ADS_UTF16LE, 17,
                                                       &ahdr, &aoff) == NTFS_OK) {
                                    (void)ntfs_frs_delete_attr_at(frs, frs_size, aoff);
                                }
                                if (al_err == NTFS_OK) {
                                    al_err = ntfs_mft_write_record(vol, mft_no, frs);
                                }
                                al_commit_ok = (al_err == NTFS_OK);
                                base_cleaned = al_commit_ok;
                            } else {
                                al_commit_ok = false;
                            }
                        } else {
                            /* Non-resident $ATTRIBUTE_LIST: pwrite + truncate BEFORE touching ext/base FRS */
                            size_t wr = 0;
                            ntfs_err_t al_err = NTFS_OK;
                            if (out_pos > 0) {
                                al_err = ntfs_attr_pwrite(&al_attr, new_al, out_pos, 0, &wr);
                            }
                            if (al_err == NTFS_OK) {
                                al_err = ntfs_attr_truncate(&al_attr, out_pos);
                            }
                            al_commit_ok = (al_err == NTFS_OK);
                        }
                    } else {
                        al_commit_ok = true;
                    }
                }
            }
            free(al_buf);
            free(new_al);
        }
        ntfs_attr_close(&al_attr);

        if (al_commit_ok) {
            if (!base_cleaned && ntfs_mft_read_record(vol, mft_no, frs) == NTFS_OK) {
                ntfs_attr_hdr_t ahdr;
                size_t aoff = 0;
                if (ntfs_frs_find_attr(frs, frs_size, NTFS_AT_DATA,
                                       NTFS_WOF_ADS_UTF16LE, 17, &ahdr, &aoff) == NTFS_OK &&
                    ntfs_frs_delete_attr_at(frs, frs_size, aoff) == NTFS_OK) {
                    (void)ntfs_mft_write_record(vol, mft_no, frs);
                }
            }
            for (size_t k = 0; k < ext_count; ++k) {
                ntfs_mft_no_t ext_no = ext_list[k];
                if (ntfs_mft_read_record(vol, ext_no, frs) == NTFS_OK) {
                    ntfs_attr_hdr_t eah;
                    size_t eaoff = 0;
                    if (ntfs_frs_find_attr(frs, frs_size, NTFS_AT_DATA,
                                           NTFS_WOF_ADS_UTF16LE, 17, &eah, &eaoff) == NTFS_OK &&
                        ntfs_frs_delete_attr_at(frs, frs_size, eaoff) == NTFS_OK) {
                        ntfs_attr_iter_t eit;
                        ntfs_attr_hdr_t dummy_h;
                        size_t dummy_o = 0;
                        bool ext_empty = (ntfs_attr_iter_init(frs, frs_size, &eit) == NTFS_OK &&
                                          ntfs_attr_iter_next(&eit, &dummy_h, &dummy_o) != NTFS_OK);
                        if (ext_empty && ext_no >= NTFS_FIRST_USER_MFT) {
                            (void)ntfs_mft_free_record(vol, ext_no);
                        } else {
                            (void)ntfs_mft_write_record(vol, ext_no, frs);
                        }
                    }
                }
            }
        }
        free(ext_list);
    } else if (ntfs_mft_read_record(vol, mft_no, frs) == NTFS_OK) {
        ntfs_attr_hdr_t ahdr;
        size_t aoff = 0;
        if (ntfs_frs_find_attr(frs, frs_size, NTFS_AT_DATA,
                               NTFS_WOF_ADS_UTF16LE, 17, &ahdr, &aoff) == NTFS_OK &&
            ntfs_frs_delete_attr_at(frs, frs_size, aoff) == NTFS_OK) {
            (void)ntfs_mft_write_record(vol, mft_no, frs);
        }
    }
    free(frs);

    if (vol->alloc != NULL) {
        (void)ntfs_alloc_flush(vol->alloc);
    }
    return ntfs_io_sync(vol->io);
}
