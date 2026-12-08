#include "ntfs/runlist.h"

#include "ntfs/endian.h"

#include <stdlib.h>
#include <string.h>

void ntfs_runlist_init(ntfs_runlist_t *rl) {
    if (rl == NULL) {
        return;
    }
    rl->runs = NULL;
    rl->count = 0;
    rl->capacity = 0;
    rl->last_hint = 0;
}

void ntfs_runlist_free(ntfs_runlist_t *rl) {
    if (rl == NULL) {
        return;
    }
    free(rl->runs);
    rl->runs = NULL;
    rl->count = 0;
    rl->capacity = 0;
    rl->last_hint = 0;
}

ntfs_err_t ntfs_runlist_reserve(ntfs_runlist_t *rl, size_t cap) {
    if (rl == NULL) {
        return NTFS_ERR_INVAL;
    }
    if (cap <= rl->capacity) {
        return NTFS_OK;
    }
    size_t new_cap = (rl->capacity == 0u) ? 8u : rl->capacity;
    while (new_cap < cap) {
        if (new_cap > SIZE_MAX / 2u) {
            new_cap = cap;
            break;
        }
        new_cap *= 2u;
    }
    size_t bytes = 0;
    if (!ntfs_mul_size(new_cap, sizeof(ntfs_run_t), &bytes)) {
        return NTFS_ERR_NOMEM;
    }
    ntfs_run_t *nr = (ntfs_run_t *)realloc(rl->runs, bytes);
    if (nr == NULL) {
        return NTFS_ERR_NOMEM;
    }
    rl->runs = nr;
    rl->capacity = new_cap;
    return NTFS_OK;
}

ntfs_err_t ntfs_runlist_append(ntfs_runlist_t *rl, ntfs_vcn_t vcn,
                               ntfs_lcn_t lcn, uint64_t len) {
    if (rl == NULL || len == 0u || vcn < 0 || len > (uint64_t)INT64_MAX) {
        return NTFS_ERR_INVAL;
    }
    int64_t vcn_end = 0;
    if (!ntfs_add_s64(vcn, (int64_t)len, &vcn_end)) {
        return NTFS_ERR_OVERFLOW;
    }
    if (lcn != NTFS_LCN_HOLE) {
        if (lcn < 0) {
            return NTFS_ERR_INVAL;
        }
        int64_t lcn_end = 0;
        if (!ntfs_add_s64(lcn, (int64_t)len, &lcn_end)) {
            return NTFS_ERR_OVERFLOW;
        }
    }

    /* Coalesce with previous run if contiguous */
    if (rl->count > 0u) {
        ntfs_run_t *prev = &rl->runs[rl->count - 1u];
        int64_t prev_vcn_end = 0;
        if (ntfs_add_s64(prev->vcn, (int64_t)prev->len, &prev_vcn_end) &&
            prev_vcn_end == vcn) {
            bool can_merge = false;
            if (prev->lcn == NTFS_LCN_HOLE && lcn == NTFS_LCN_HOLE) {
                can_merge = true;
            } else if (prev->lcn != NTFS_LCN_HOLE && lcn != NTFS_LCN_HOLE) {
                int64_t prev_lcn_end = 0;
                if (ntfs_add_s64(prev->lcn, (int64_t)prev->len, &prev_lcn_end) &&
                    prev_lcn_end == lcn) {
                    can_merge = true;
                }
            }
            if (can_merge) {
                uint64_t merged_len = 0;
                if (!ntfs_add_u64(prev->len, len, &merged_len) ||
                    merged_len > (uint64_t)INT64_MAX) {
                    return NTFS_ERR_OVERFLOW;
                }
                prev->len = merged_len;
                return NTFS_OK;
            }
        }
    }

    ntfs_err_t err = ntfs_runlist_reserve(rl, rl->count + 1u);
    if (err != NTFS_OK) {
        return err;
    }
    rl->runs[rl->count].vcn = vcn;
    rl->runs[rl->count].lcn = lcn;
    rl->runs[rl->count].len = len;
    rl->count++;
    return NTFS_OK;
}

ntfs_err_t ntfs_runlist_decode(const uint8_t *mp, size_t mp_len,
                               ntfs_vcn_t lowest_vcn, uint64_t total_clusters,
                               ntfs_runlist_t *out_rl) {
    if (mp == NULL || out_rl == NULL || lowest_vcn < 0) {
        return NTFS_ERR_INVAL;
    }

    ntfs_vcn_t cur_vcn = lowest_vcn;
    ntfs_lcn_t prev_lcn = 0;
    size_t pos = 0;

    while (pos < mp_len) {
        uint8_t hdr = mp[pos++];
        if (hdr == 0x00u) {
            break;
        }

        size_t len_size = (size_t)(hdr & 0x0Fu);
        size_t off_size = (size_t)((hdr >> 4u) & 0x0Fu);
        if (len_size < 1u || len_size > 8u || off_size > 8u) {
            return NTFS_ERR_CORRUPT;
        }
        if (!ntfs_range_ok(pos, len_size + off_size, mp_len)) {
            return NTFS_ERR_CORRUPT;
        }

        uint64_t run_len = ntfs_le_var_u64(mp + pos, len_size);
        pos += len_size;
        if (run_len == 0u || run_len > (uint64_t)INT64_MAX) {
            return NTFS_ERR_CORRUPT;
        }

        int64_t next_vcn = 0;
        if (!ntfs_add_s64(cur_vcn, (int64_t)run_len, &next_vcn)) {
            return NTFS_ERR_CORRUPT;
        }

        ntfs_lcn_t lcn = NTFS_LCN_HOLE;
        if (off_size > 0u) {
            int64_t delta = ntfs_le_var_s64(mp + pos, off_size);
            pos += off_size;
            if (!ntfs_add_s64(prev_lcn, delta, &lcn) || lcn < 0) {
                return NTFS_ERR_CORRUPT;
            }
            uint64_t lcn_end = 0;
            if (!ntfs_add_u64((uint64_t)lcn, run_len, &lcn_end) ||
                lcn_end > (uint64_t)INT64_MAX) {
                return NTFS_ERR_CORRUPT;
            }
            if (total_clusters > 0u && lcn_end > total_clusters) {
                return NTFS_ERR_CORRUPT;
            }
            prev_lcn = lcn;
        }

        ntfs_err_t err = ntfs_runlist_append(out_rl, cur_vcn, lcn, run_len);
        if (err != NTFS_OK) {
            return err;
        }
        cur_vcn = next_vcn;
    }

    return NTFS_OK;
}

static size_t minimal_s64_bytes(int64_t v) {
    for (size_t n = 1u; n < 8u; ++n) {
        int64_t min_v = -(1LL << (n * 8u - 1u));
        int64_t max_v = (1LL << (n * 8u - 1u)) - 1LL;
        if (v >= min_v && v <= max_v) {
            return n;
        }
    }
    return 8u;
}

static ntfs_err_t emit_mp_entry(uint8_t *out_buf, size_t out_cap, size_t *pos,
                                uint64_t run_len, ntfs_lcn_t lcn,
                                ntfs_lcn_t *prev_lcn) {
    if (run_len == 0u || run_len > (uint64_t)INT64_MAX) {
        return NTFS_ERR_INVAL;
    }

    /* Windows ntfs.sys / chkdsk.exe / ntfs-3g sign-extend run length, so MSB must be 0 */
    size_t len_size = minimal_s64_bytes((int64_t)run_len);
    size_t off_size = 0u;
    int64_t delta = 0;

    if (lcn != NTFS_LCN_HOLE) {
        if (lcn < 0) {
            return NTFS_ERR_INVAL;
        }
        int64_t neg_prev = -(*prev_lcn);
        if (!ntfs_add_s64(lcn, neg_prev, &delta)) {
            return NTFS_ERR_OVERFLOW;
        }
        off_size = minimal_s64_bytes(delta);
        *prev_lcn = lcn;
    }

    size_t entry_bytes = 1u + len_size + off_size;
    if (out_buf != NULL && ntfs_range_ok(*pos, entry_bytes, out_cap)) {
        out_buf[*pos] = (uint8_t)((off_size << 4u) | len_size);
        for (size_t b = 0; b < len_size; ++b) {
            out_buf[*pos + 1u + b] = (uint8_t)((run_len >> (b * 8u)) & 0xFFu);
        }
        uint64_t udelta = (uint64_t)delta;
        for (size_t b = 0; b < off_size; ++b) {
            out_buf[*pos + 1u + len_size + b] = (uint8_t)((udelta >> (b * 8u)) & 0xFFu);
        }
    }
    *pos += entry_bytes;
    return NTFS_OK;
}

ntfs_err_t ntfs_runlist_encode(const ntfs_runlist_t *rl,
                               size_t start_idx, size_t run_count,
                               uint8_t *out_buf, size_t out_cap,
                               size_t *out_len) {
    if (rl == NULL || out_len == NULL) {
        return NTFS_ERR_INVAL;
    }
    if (start_idx > rl->count || run_count > rl->count - start_idx) {
        return NTFS_ERR_INVAL;
    }

    ntfs_lcn_t prev_lcn = 0;
    size_t pos = 0;
    ntfs_vcn_t expected_vcn = 0;

    if (run_count > 0u) {
        if (start_idx == 0u && rl->runs[0].vcn > 0) {
            /* Emit leading sparse hole from VCN 0 to runs[0].vcn */
            ntfs_err_t err = emit_mp_entry(out_buf, out_cap, &pos,
                                           (uint64_t)rl->runs[0].vcn,
                                           NTFS_LCN_HOLE, &prev_lcn);
            if (err != NTFS_OK) {
                return err;
            }
        }
        expected_vcn = rl->runs[start_idx].vcn;
    }

    for (size_t i = 0; i < run_count; ++i) {
        const ntfs_run_t *r = &rl->runs[start_idx + i];
        if (r->len == 0u || r->vcn < expected_vcn) {
            return NTFS_ERR_CORRUPT;
        }
        if (r->vcn > expected_vcn) {
            /* Bridge VCN gap with a sparse hole run */
            ntfs_err_t err = emit_mp_entry(out_buf, out_cap, &pos,
                                           (uint64_t)(r->vcn - expected_vcn),
                                           NTFS_LCN_HOLE, &prev_lcn);
            if (err != NTFS_OK) {
                return err;
            }
        }
        ntfs_err_t err = emit_mp_entry(out_buf, out_cap, &pos,
                                       r->len, r->lcn, &prev_lcn);
        if (err != NTFS_OK) {
            return err;
        }
        int64_t next_vcn = 0;
        if (!ntfs_add_s64(r->vcn, (int64_t)r->len, &next_vcn)) {
            return NTFS_ERR_OVERFLOW;
        }
        expected_vcn = next_vcn;
    }

    /* Terminating 0x00 byte */
    if (out_buf != NULL && pos < out_cap) {
        out_buf[pos] = 0x00u;
    }
    pos += 1u;

    *out_len = pos;
    if (out_buf != NULL && pos > out_cap) {
        return NTFS_ERR_RANGE;
    }
    return NTFS_OK;
}

static bool run_contains_vcn(const ntfs_run_t *r, ntfs_vcn_t vcn) {
    if (vcn < r->vcn) {
        return false;
    }
    return (uint64_t)(vcn - r->vcn) < r->len;
}

ntfs_err_t ntfs_runlist_vcn_to_lcn(ntfs_runlist_t *rl, ntfs_vcn_t vcn,
                                   ntfs_lcn_t *out_lcn, uint64_t *out_contig) {
    if (rl == NULL || vcn < 0) {
        return NTFS_ERR_INVAL;
    }
    if (rl->count == 0u) {
        return NTFS_ERR_NOENT;
    }

    /* Fast path: O(1) sequential hint (atomic for MT shared runlists) */
    size_t idx = SIZE_MAX;
    size_t hint = __atomic_load_n(&rl->last_hint, __ATOMIC_RELAXED);
    if (hint < rl->count) {
        if (run_contains_vcn(&rl->runs[hint], vcn)) {
            idx = hint;
        } else if (hint + 1u < rl->count &&
                   run_contains_vcn(&rl->runs[hint + 1u], vcn)) {
            idx = hint + 1u;
        }
    }

    if (idx == SIZE_MAX) {
        size_t lo = 0;
        size_t hi = rl->count;
        while (lo < hi) {
            size_t mid = lo + (hi - lo) / 2u;
            const ntfs_run_t *r = &rl->runs[mid];
            if (vcn < r->vcn) {
                hi = mid;
            } else if ((uint64_t)(vcn - r->vcn) >= r->len) {
                lo = mid + 1u;
            } else {
                idx = mid;
                break;
            }
        }
    }

    if (idx == SIZE_MAX) {
        return NTFS_ERR_NOENT;
    }

    const ntfs_run_t *r = &rl->runs[idx];
    uint64_t delta = (uint64_t)(vcn - r->vcn);
    if (out_lcn != NULL) {
        *out_lcn = (r->lcn == NTFS_LCN_HOLE) ? NTFS_LCN_HOLE : (r->lcn + (ntfs_lcn_t)delta);
    }
    if (out_contig != NULL) {
        *out_contig = r->len - delta;
    }
    __atomic_store_n(&rl->last_hint, idx, __ATOMIC_RELAXED);
    return NTFS_OK;
}

ntfs_err_t ntfs_runlist_truncate(ntfs_runlist_t *rl, uint64_t new_total_clusters) {
    if (rl == NULL || new_total_clusters > (uint64_t)INT64_MAX) {
        return NTFS_ERR_INVAL;
    }
    if (new_total_clusters == 0u) {
        rl->count = 0;
        rl->last_hint = 0;
        return NTFS_OK;
    }

    ntfs_vcn_t limit = (ntfs_vcn_t)new_total_clusters;
    size_t keep = 0;
    for (size_t i = 0; i < rl->count; ++i) {
        ntfs_run_t *r = &rl->runs[i];
        if (r->vcn >= limit) {
            break;
        }
        uint64_t avail = (uint64_t)(limit - r->vcn);
        if (r->len > avail) {
            r->len = avail;
            keep = i + 1u;
            break;
        }
        keep = i + 1u;
    }

    rl->count = keep;
    if (__atomic_load_n(&rl->last_hint, __ATOMIC_RELAXED) >= rl->count) {
        __atomic_store_n(&rl->last_hint, 0u, __ATOMIC_RELAXED);
    }
    return NTFS_OK;
}

static ntfs_err_t append_with_gap_bridge(ntfs_runlist_t *rl, ntfs_vcn_t vcn,
                                         ntfs_lcn_t lcn, uint64_t len) {
    if (rl->count > 0u) {
        const ntfs_run_t *prev = &rl->runs[rl->count - 1u];
        int64_t prev_end = 0;
        if (!ntfs_add_s64(prev->vcn, (int64_t)prev->len, &prev_end)) {
            return NTFS_ERR_OVERFLOW;
        }
        if (vcn > prev_end) {
            ntfs_err_t err = ntfs_runlist_append(rl, prev_end, NTFS_LCN_HOLE,
                                                 (uint64_t)(vcn - prev_end));
            if (err != NTFS_OK) {
                return err;
            }
        }
    }
    return ntfs_runlist_append(rl, vcn, lcn, len);
}

ntfs_err_t ntfs_runlist_merge(ntfs_runlist_t *dst, const ntfs_runlist_t *src) {
    if (dst == NULL || src == NULL) {
        return NTFS_ERR_INVAL;
    }
    if (src->count == 0u) {
        return NTFS_OK;
    }

    ntfs_runlist_t merged;
    ntfs_runlist_init(&merged);
    ntfs_err_t err = ntfs_runlist_reserve(&merged, dst->count + src->count);
    if (err != NTFS_OK) {
        return err;
    }

    size_t i = 0;
    size_t j = 0;
    ntfs_vcn_t dst_off = 0; /* Consumed clusters from dst->runs[i] */

    while (i < dst->count || j < src->count) {
        if (i >= dst->count) {
            const ntfs_run_t *s = &src->runs[j++];
            err = append_with_gap_bridge(&merged, s->vcn, s->lcn, s->len);
            if (err != NTFS_OK) {
                ntfs_runlist_free(&merged);
                return err;
            }
            continue;
        }

        const ntfs_run_t *d = &dst->runs[i];
        ntfs_vcn_t d_start = d->vcn + dst_off;
        uint64_t d_rem = d->len - (uint64_t)dst_off;
        ntfs_vcn_t d_end = d_start + (ntfs_vcn_t)d_rem;
        ntfs_lcn_t d_lcn = (d->lcn == NTFS_LCN_HOLE) ? NTFS_LCN_HOLE : (d->lcn + dst_off);

        if (j >= src->count) {
            err = append_with_gap_bridge(&merged, d_start, d_lcn, d_rem);
            if (err != NTFS_OK) {
                ntfs_runlist_free(&merged);
                return err;
            }
            i++;
            dst_off = 0;
            continue;
        }

        const ntfs_run_t *s = &src->runs[j];
        ntfs_vcn_t s_start = s->vcn;
        ntfs_vcn_t s_end = s->vcn + (ntfs_vcn_t)s->len;

        if (s_end <= d_start) {
            /* src run completely before current dst slice */
            err = append_with_gap_bridge(&merged, s->vcn, s->lcn, s->len);
            if (err != NTFS_OK) {
                ntfs_runlist_free(&merged);
                return err;
            }
            j++;
        } else if (d_end <= s_start) {
            /* dst slice completely before src run */
            err = append_with_gap_bridge(&merged, d_start, d_lcn, d_rem);
            if (err != NTFS_OK) {
                ntfs_runlist_free(&merged);
                return err;
            }
            i++;
            dst_off = 0;
        } else {
            /* Overlap: emit any leading portion of dst before s_start */
            if (d_start < s_start) {
                uint64_t lead = (uint64_t)(s_start - d_start);
                err = append_with_gap_bridge(&merged, d_start, d_lcn, lead);
                if (err != NTFS_OK) {
                    ntfs_runlist_free(&merged);
                    return err;
                }
                dst_off += (ntfs_vcn_t)lead;
            }
            /* Emit src run (overwriting overlapping dst portion) */
            err = append_with_gap_bridge(&merged, s->vcn, s->lcn, s->len);
            if (err != NTFS_OK) {
                ntfs_runlist_free(&merged);
                return err;
            }
            j++;

            /* Skip all dst runs/portions covered by [s_start, s_end) */
            while (i < dst->count) {
                const ntfs_run_t *dd = &dst->runs[i];
                ntfs_vcn_t dd_end = dd->vcn + (ntfs_vcn_t)dd->len;
                if (dd_end <= s_end) {
                    i++;
                    dst_off = 0;
                } else {
                    if (dd->vcn + dst_off < s_end) {
                        dst_off = s_end - dd->vcn;
                    }
                    break;
                }
            }
        }
    }

    ntfs_runlist_free(dst);
    *dst = merged;
    return NTFS_OK;
}

uint64_t ntfs_runlist_total_clusters(const ntfs_runlist_t *rl) {
    if (rl == NULL || rl->count == 0u) {
        return 0;
    }
    const ntfs_run_t *last = &rl->runs[rl->count - 1u];
    return (uint64_t)last->vcn + last->len;
}

uint64_t ntfs_runlist_physical_clusters(const ntfs_runlist_t *rl) {
    if (rl == NULL) {
        return 0;
    }
    uint64_t total = 0;
    for (size_t i = 0; i < rl->count; ++i) {
        if (rl->runs[i].lcn != NTFS_LCN_HOLE) {
            total += rl->runs[i].len;
        }
    }
    return total;
}
