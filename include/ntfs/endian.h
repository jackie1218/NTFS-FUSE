#ifndef NTFS_ENDIAN_H
#define NTFS_ENDIAN_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Explicit unaligned little-endian read/write helpers.
 * Safe against strict aliasing, unaligned memory access, and host endianness.
 * Modern GCC/Clang optimize these into single unaligned load/store instructions.
 */

static inline uint16_t ntfs_le16(const void *ptr) {
    const uint8_t *p = (const uint8_t *)ptr;
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}

static inline uint32_t ntfs_le32(const void *ptr) {
    const uint8_t *p = (const uint8_t *)ptr;
    return (uint32_t)p[0]
         | ((uint32_t)p[1] << 8)
         | ((uint32_t)p[2] << 16)
         | ((uint32_t)p[3] << 24);
}

static inline uint64_t ntfs_le64(const void *ptr) {
    const uint8_t *p = (const uint8_t *)ptr;
    return (uint64_t)p[0]
         | ((uint64_t)p[1] << 8)
         | ((uint64_t)p[2] << 16)
         | ((uint64_t)p[3] << 24)
         | ((uint64_t)p[4] << 32)
         | ((uint64_t)p[5] << 40)
         | ((uint64_t)p[6] << 48)
         | ((uint64_t)p[7] << 56);
}

static inline int16_t ntfs_sle16(const void *ptr) {
    return (int16_t)ntfs_le16(ptr);
}

static inline int32_t ntfs_sle32(const void *ptr) {
    return (int32_t)ntfs_le32(ptr);
}

static inline int64_t ntfs_sle64(const void *ptr) {
    return (int64_t)ntfs_le64(ptr);
}

static inline void ntfs_put_le16(void *ptr, uint16_t v) {
    uint8_t *p = (uint8_t *)ptr;
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8) & 0xFFu);
}

static inline void ntfs_put_le32(void *ptr, uint32_t v) {
    uint8_t *p = (uint8_t *)ptr;
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8) & 0xFFu);
    p[2] = (uint8_t)((v >> 16) & 0xFFu);
    p[3] = (uint8_t)((v >> 24) & 0xFFu);
}

static inline void ntfs_put_le64(void *ptr, uint64_t v) {
    uint8_t *p = (uint8_t *)ptr;
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8) & 0xFFu);
    p[2] = (uint8_t)((v >> 16) & 0xFFu);
    p[3] = (uint8_t)((v >> 24) & 0xFFu);
    p[4] = (uint8_t)((v >> 32) & 0xFFu);
    p[5] = (uint8_t)((v >> 40) & 0xFFu);
    p[6] = (uint8_t)((v >> 48) & 0xFFu);
    p[7] = (uint8_t)((v >> 56) & 0xFFu);
}

static inline void ntfs_put_sle16(void *ptr, int16_t v) {
    ntfs_put_le16(ptr, (uint16_t)v);
}

static inline void ntfs_put_sle32(void *ptr, int32_t v) {
    ntfs_put_le32(ptr, (uint32_t)v);
}

static inline void ntfs_put_sle64(void *ptr, int64_t v) {
    ntfs_put_le64(ptr, (uint64_t)v);
}

/*
 * Variable-length little-endian unsigned/signed integer readers (1..8 bytes),
 * useful for NTFS mapping pairs / data runs.
 */
static inline uint64_t ntfs_le_var_u64(const void *ptr, size_t nbytes) {
    const uint8_t *p = (const uint8_t *)ptr;
    uint64_t v = 0;
    if (nbytes > 8) {
        nbytes = 8;
    }
    for (size_t i = 0; i < nbytes; ++i) {
        v |= ((uint64_t)p[i]) << (i * 8u);
    }
    return v;
}

static inline int64_t ntfs_le_var_s64(const void *ptr, size_t nbytes) {
    if (nbytes == 0) {
        return 0;
    }
    if (nbytes > 8) {
        nbytes = 8;
    }
    uint64_t v = ntfs_le_var_u64(ptr, nbytes);
    if (nbytes < 8) {
        const uint8_t *p = (const uint8_t *)ptr;
        if ((p[nbytes - 1] & 0x80u) != 0) {
            v |= (~0ULL) << (nbytes * 8u);
        }
    }
    return (int64_t)v;
}

#ifdef __cplusplus
}
#endif

#endif /* NTFS_ENDIAN_H */
