#include "ntfs/usa.h"

#include "ntfs/endian.h"

ntfs_err_t ntfs_usa_validate_header(const uint8_t *buf, size_t record_size,
                                    size_t min_header_size,
                                    uint16_t *out_usa_offset,
                                    uint16_t *out_usa_count) {
    if (buf == NULL) {
        return NTFS_ERR_INVAL;
    }
    if (record_size < NTFS_USA_STRIDE || (record_size % NTFS_USA_STRIDE) != 0u) {
        return NTFS_ERR_BAD_USA;
    }
    if (min_header_size < 8u || min_header_size > record_size) {
        return NTFS_ERR_INVAL;
    }

    uint16_t usa_offset = ntfs_le16(buf + 0x04);
    uint16_t usa_count  = ntfs_le16(buf + 0x06);

    size_t expected_count = 1u + (record_size / NTFS_USA_STRIDE);
    if (expected_count > UINT16_MAX) {
        return NTFS_ERR_BAD_USA;
    }
    if ((size_t)usa_offset < min_header_size || (usa_offset & 1u) != 0u) {
        return NTFS_ERR_BAD_USA;
    }
    if ((size_t)usa_count != expected_count) {
        return NTFS_ERR_BAD_USA;
    }

    size_t usa_bytes = (size_t)usa_count * 2u;
    size_t usa_end = 0;
    if (!ntfs_add_size((size_t)usa_offset, usa_bytes, &usa_end) || usa_end > record_size) {
        return NTFS_ERR_BAD_USA;
    }

    /* Ensure the USA array itself does not overlap any 512-byte sector tail. */
    for (size_t i = 1; i < expected_count; ++i) {
        size_t tail_off = i * NTFS_USA_STRIDE - 2u;
        if (tail_off + 2u > (size_t)usa_offset && tail_off < usa_end) {
            return NTFS_ERR_BAD_USA;
        }
    }

    if (out_usa_offset != NULL) {
        *out_usa_offset = usa_offset;
    }
    if (out_usa_count != NULL) {
        *out_usa_count = usa_count;
    }
    return NTFS_OK;
}

ntfs_err_t ntfs_usa_unfixup(uint8_t *buf, size_t record_size,
                            size_t min_header_size, uint16_t *out_usn) {
    uint16_t usa_offset = 0;
    uint16_t usa_count = 0;
    ntfs_err_t err = ntfs_usa_validate_header(buf, record_size, min_header_size,
                                              &usa_offset, &usa_count);
    if (err != NTFS_OK) {
        return err;
    }

    uint16_t usn = ntfs_le16(buf + usa_offset);

    /* Pass 1: Verify all sector tails match USN before modifying buffer. */
    for (size_t i = 1; i < (size_t)usa_count; ++i) {
        size_t tail_off = i * NTFS_USA_STRIDE - 2u;
        uint16_t disk_tail = ntfs_le16(buf + tail_off);
        if (disk_tail != usn) {
            return NTFS_ERR_BAD_USA;
        }
    }

    /* Pass 2: Restore saved original 2-byte tails from usa[1..usa_count-1]. */
    for (size_t i = 1; i < (size_t)usa_count; ++i) {
        size_t tail_off = i * NTFS_USA_STRIDE - 2u;
        uint16_t saved = ntfs_le16(buf + (size_t)usa_offset + i * 2u);
        ntfs_put_le16(buf + tail_off, saved);
    }

    if (out_usn != NULL) {
        *out_usn = usn;
    }
    return NTFS_OK;
}

ntfs_err_t ntfs_usa_fixup(uint8_t *buf, size_t record_size,
                          size_t min_header_size) {
    uint16_t usa_offset = 0;
    uint16_t usa_count = 0;
    ntfs_err_t err = ntfs_usa_validate_header(buf, record_size, min_header_size,
                                              &usa_offset, &usa_count);
    if (err != NTFS_OK) {
        return err;
    }

    uint16_t usn = ntfs_le16(buf + usa_offset);
    if (usn == 0xFFFFu || usn == 0xFFFEu) {
        usn = 1u;
    } else {
        usn = (uint16_t)(usn + 1u);
        if (usn == 0u) {
            usn = 1u;
        }
    }

    ntfs_put_le16(buf + usa_offset, usn);

    for (size_t i = 1; i < (size_t)usa_count; ++i) {
        size_t tail_off = i * NTFS_USA_STRIDE - 2u;
        uint16_t orig = ntfs_le16(buf + tail_off);
        ntfs_put_le16(buf + (size_t)usa_offset + i * 2u, orig);
        ntfs_put_le16(buf + tail_off, usn);
    }

    return NTFS_OK;
}
