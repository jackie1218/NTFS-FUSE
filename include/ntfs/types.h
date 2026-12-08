#ifndef NTFS_TYPES_H
#define NTFS_TYPES_H

#include <errno.h>
#include <limits.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <time.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ==========================================================================
 * Compiler & Alignment Helpers
 * ========================================================================== */
#define NTFS_UNUSED(x) ((void)(x))

#if defined(__GNUC__) || defined(__clang__)
#define NTFS_LIKELY(x)   __builtin_expect(!!(x), 1)
#define NTFS_UNLIKELY(x) __builtin_expect(!!(x), 0)
#define NTFS_WARN_UNUSED __attribute__((warn_unused_result))
#else
#define NTFS_LIKELY(x)   (x)
#define NTFS_UNLIKELY(x) (x)
#define NTFS_WARN_UNUSED
#endif

#define NTFS_ALIGN_UP(val, align)   (((val) + ((align) - 1u)) & ~((align) - 1u))
#define NTFS_ALIGN4(val)            NTFS_ALIGN_UP((val), 4u)
#define NTFS_ALIGN8(val)            NTFS_ALIGN_UP((val), 8u)
#define NTFS_ALIGN16(val)           NTFS_ALIGN_UP((val), 16u)
#define NTFS_IS_POW2(v)             ((v) != 0 && (((v) & ((v) - 1u)) == 0))

/* ==========================================================================
 * Core Addressing Types
 * ========================================================================== */
typedef uint64_t ntfs_mft_ref_t; /* Bits 0..47: MFT record no, 48..63: seq no */
typedef uint64_t ntfs_mft_no_t;  /* 48-bit MFT record index */
typedef int64_t  ntfs_vcn_t;     /* Virtual Cluster Number */
typedef int64_t  ntfs_lcn_t;     /* Logical Cluster Number (-1 = sparse hole) */
typedef int64_t  ntfs_lsn_t;     /* $LogFile Sequence Number */
typedef uint64_t ntfs_time_t;    /* 100ns intervals since 1601-01-01 UTC */

#define NTFS_MFT_NO_MASK            0x0000FFFFFFFFFFFFULL
#define NTFS_MFT_NO(ref)            ((ntfs_mft_no_t)((ref) & NTFS_MFT_NO_MASK))
#define NTFS_MFT_SEQ(ref)           ((uint16_t)(((ref) >> 48) & 0xFFFFu))
#define NTFS_MAKE_MFT_REF(no, seq)  (((ntfs_mft_ref_t)(no) & NTFS_MFT_NO_MASK) | ((ntfs_mft_ref_t)(seq) << 48))

#define NTFS_LCN_HOLE               ((ntfs_lcn_t)-1)

/* Forward declaration of core volume handle */
typedef struct ntfs_volume ntfs_volume_t;

/* ==========================================================================
 * NTFS Timestamp Conversion (FILETIME <-> POSIX timespec)
 * ========================================================================== */
#define NTFS_EPOCH_OFFSET_100NS     116444736000000000ULL
#define NTFS_TICKS_PER_SEC          10000000ULL

static inline struct timespec ntfs_time_to_timespec(ntfs_time_t ft) {
    struct timespec ts;
    if (ft >= NTFS_EPOCH_OFFSET_100NS) {
        uint64_t rel = ft - NTFS_EPOCH_OFFSET_100NS;
        ts.tv_sec  = (time_t)(rel / NTFS_TICKS_PER_SEC);
        ts.tv_nsec = (long)((rel % NTFS_TICKS_PER_SEC) * 100ULL);
    } else {
        uint64_t diff = NTFS_EPOCH_OFFSET_100NS - ft;
        uint64_t secs = diff / NTFS_TICKS_PER_SEC;
        uint64_t rem  = diff % NTFS_TICKS_PER_SEC;
        if (rem == 0) {
            ts.tv_sec  = -(time_t)secs;
            ts.tv_nsec = 0;
        } else {
            ts.tv_sec  = -(time_t)(secs + 1ULL);
            ts.tv_nsec = (long)((NTFS_TICKS_PER_SEC - rem) * 100ULL);
        }
    }
    return ts;
}

static inline ntfs_time_t ntfs_timespec_to_time(struct timespec ts) {
    /* Clamp to [1601-01-01T00:00:00Z, INT64_MAX FILETIME (~year 30828)] to prevent signed overflow UB. */
    const int64_t min_sec = -11644473600LL;
    const int64_t max_sec =  910692730085LL;
    int64_t sec = (int64_t)ts.tv_sec;
    long nsec = ts.tv_nsec;

    if (nsec < 0) {
        nsec = 0;
    } else if (nsec >= 1000000000L) {
        nsec = 999999999L;
    }
    if (sec < min_sec) {
        return 0ULL;
    }
    if (sec >= max_sec) {
        return (ntfs_time_t)INT64_MAX;
    }
    uint64_t rel_sec = (uint64_t)(sec - min_sec);
    return rel_sec * NTFS_TICKS_PER_SEC + (uint64_t)(nsec / 100L);
}

/* ==========================================================================
 * Reserved System MFT Record Numbers (NTFS 3.1)
 * ========================================================================== */
enum {
    NTFS_MFT_MFT            = 0,
    NTFS_MFT_MFTMIRR        = 1,
    NTFS_MFT_LOGFILE        = 2,
    NTFS_MFT_VOLUME         = 3,
    NTFS_MFT_ATTRDEF        = 4,
    NTFS_MFT_ROOT           = 5,
    NTFS_MFT_BITMAP         = 6,
    NTFS_MFT_BOOT           = 7,
    NTFS_MFT_BADCLUS        = 8,
    NTFS_MFT_SECURE         = 9,
    NTFS_MFT_UPCASE         = 10,
    NTFS_MFT_EXTEND         = 11,
    NTFS_MFT_RESERVED_END   = 15,
    NTFS_FIRST_USER_MFT     = 24
};

/* ==========================================================================
 * NTFS Attribute Type Codes
 * ========================================================================== */
enum {
    NTFS_AT_STANDARD_INFORMATION    = 0x00000010u,
    NTFS_AT_ATTRIBUTE_LIST          = 0x00000020u,
    NTFS_AT_FILE_NAME               = 0x00000030u,
    NTFS_AT_OBJECT_ID               = 0x00000040u,
    NTFS_AT_SECURITY_DESCRIPTOR     = 0x00000050u,
    NTFS_AT_VOLUME_NAME             = 0x00000060u,
    NTFS_AT_VOLUME_INFORMATION      = 0x00000070u,
    NTFS_AT_DATA                    = 0x00000080u,
    NTFS_AT_INDEX_ROOT              = 0x00000090u,
    NTFS_AT_INDEX_ALLOCATION        = 0x000000A0u,
    NTFS_AT_BITMAP                  = 0x000000B0u,
    NTFS_AT_REPARSE_POINT           = 0x000000C0u,
    NTFS_AT_EA_INFORMATION          = 0x000000D0u,
    NTFS_AT_EA                      = 0x000000E0u,
    NTFS_AT_PROPERTY_SET            = 0x000000F0u,
    NTFS_AT_LOGGED_UTILITY_STREAM   = 0x00000100u
};
#define NTFS_AT_END                 0xFFFFFFFFu

/* ==========================================================================
 * DOS / Win32 FILE_ATTRIBUTE_* Flags
 * ========================================================================== */
enum {
    NTFS_FA_READONLY                = 0x00000001u,
    NTFS_FA_HIDDEN                  = 0x00000002u,
    NTFS_FA_SYSTEM                  = 0x00000004u,
    NTFS_FA_ARCHIVE                 = 0x00000020u,
    NTFS_FA_DEVICE                  = 0x00000040u,
    NTFS_FA_NORMAL                  = 0x00000080u,
    NTFS_FA_TEMPORARY               = 0x00000100u,
    NTFS_FA_SPARSE_FILE             = 0x00000200u,
    NTFS_FA_REPARSE_POINT           = 0x00000400u,
    NTFS_FA_COMPRESSED              = 0x00000800u,
    NTFS_FA_OFFLINE                 = 0x00001000u,
    NTFS_FA_NOT_CONTENT_INDEXED     = 0x00002000u,
    NTFS_FA_ENCRYPTED               = 0x00004000u,
    NTFS_FA_INTEGRITY_STREAM        = 0x00008000u,
    NTFS_FA_NO_SCRUB_DATA           = 0x00020000u,
    NTFS_FA_RECALL_ON_OPEN          = 0x00040000u,
    NTFS_FA_PINNED                  = 0x00080000u,
    NTFS_FA_UNPINNED                = 0x00100000u,
    NTFS_FA_RECALL_ON_DATA_ACCESS   = 0x00400000u,
    NTFS_FA_DUP_FILE_NAME_INDEX     = 0x10000000u, /* In $FILE_NAME only */
    NTFS_FA_DUP_VIEW_INDEX          = 0x20000000u  /* In $FILE_NAME only */
};

/* Per-directory case sensitivity flag at $STANDARD_INFORMATION offset 0x28 */
#define NTFS_FILE_CS_FLAG_CASE_SENSITIVE_DIR 0x00000001u

/* ==========================================================================
 * $Volume ($VOLUME_INFORMATION) Flags
 * ========================================================================== */
enum {
    NTFS_VOL_IS_DIRTY               = 0x0001u,
    NTFS_VOL_RESIZE_LOG_FILE        = 0x0002u,
    NTFS_VOL_UPGRADE_ON_MOUNT       = 0x0004u,
    NTFS_VOL_MOUNTED_ON_NT4         = 0x0008u,
    NTFS_VOL_DELETE_USN_UNDERWAY    = 0x0010u,
    NTFS_VOL_REPAIR_OBJECT_ID       = 0x0020u,
    NTFS_VOL_CHKDSK_UNDERWAY        = 0x4000u,
    NTFS_VOL_MODIFIED_BY_CHKDSK     = 0x8000u
};

/* ==========================================================================
 * Collation Rules
 * ========================================================================== */
enum {
    NTFS_COLLATION_BINARY               = 0x00000000u,
    NTFS_COLLATION_FILENAME             = 0x00000001u,
    NTFS_COLLATION_UNICODE_STRING       = 0x00000002u,
    NTFS_COLLATION_NTOFS_ULONG          = 0x00000010u,
    NTFS_COLLATION_NTOFS_SID            = 0x00000011u,
    NTFS_COLLATION_NTOFS_SECURITY_HASH  = 0x00000012u,
    NTFS_COLLATION_NTOFS_ULONGS         = 0x00000013u
};

/* ==========================================================================
 * Unified Error Codes
 *  - 0 (NTFS_OK) indicates success.
 *  - Negative values -1..-4095 map directly to negative POSIX errno values.
 *  - Negative values <= -10000 represent NTFS-specific structural/journal errors.
 * ========================================================================== */
typedef int32_t ntfs_err_t;

enum {
    NTFS_OK                 = 0,

    /* Common POSIX-aligned errors */
    NTFS_ERR_PERM           = -EPERM,
    NTFS_ERR_NOENT          = -ENOENT,
    NTFS_ERR_IO             = -EIO,
    NTFS_ERR_NOMEM          = -ENOMEM,
    NTFS_ERR_ACCES          = -EACCES,
    NTFS_ERR_BUSY           = -EBUSY,
    NTFS_ERR_EXIST          = -EEXIST,
    NTFS_ERR_NOTDIR         = -ENOTDIR,
    NTFS_ERR_ISDIR          = -EISDIR,
    NTFS_ERR_INVAL          = -EINVAL,
    NTFS_ERR_NOSPC          = -ENOSPC,
    NTFS_ERR_ROFS           = -EROFS,
    NTFS_ERR_NAMETOOLONG    = -ENAMETOOLONG,
    NTFS_ERR_NOTEMPTY       = -ENOTEMPTY,
    NTFS_ERR_RANGE          = -ERANGE,
    NTFS_ERR_NOTSUP         = -ENOTSUP,
    NTFS_ERR_OVERFLOW       = -EOVERFLOW,
    NTFS_ERR_ILSEQ          = -EILSEQ,
    NTFS_ERR_NODATA         = -ENODATA,
    NTFS_ERR_STALE          = -ESTALE,

    /* NTFS-specific errors */
    NTFS_ERR_CORRUPT        = -10001, /* On-disk structure failed validation */
    NTFS_ERR_BAD_USA        = -10002, /* Multi-sector USA fixup mismatch */
    NTFS_ERR_BAD_BOOT       = -10003, /* Invalid $Boot BPB or signature */
    NTFS_ERR_DIRTY_VOLUME   = -10004, /* Volume dirty bit set / needs recovery */
    NTFS_ERR_JOURNAL        = -10005, /* $LogFile parse or replay failure */
    NTFS_ERR_COMPRESSED     = -10006, /* LZNT1 / WOF decompression or codec error */
    NTFS_ERR_CROSSLINK      = -10007, /* Cross-linked cluster allocation detected */
    NTFS_ERR_CYCLE          = -10008, /* Directory or attribute-list cycle detected */
    NTFS_ERR_UNSUPPORTED_FS = -10009, /* Unsupported NTFS version or feature */
    NTFS_ERR_BAD_CLUSTER    = -10010  /* Unreadable / bad sector encountered */
};

/* Returns a human-readable static string describing an ntfs_err_t code. */
const char *ntfs_strerror(ntfs_err_t err);

/* Converts an ntfs_err_t into a positive POSIX errno suitable for FUSE replies. */
int ntfs_err_to_errno(ntfs_err_t err);

/* ==========================================================================
 * Checked Overflow Arithmetic Helpers
 * Return true on success (writing result to *out), false on overflow.
 * ========================================================================== */
static inline NTFS_WARN_UNUSED bool ntfs_add_u64(uint64_t a, uint64_t b, uint64_t *out) {
#if defined(__GNUC__) || defined(__clang__)
    return !__builtin_add_overflow(a, b, out);
#else
    if (a > UINT64_MAX - b) {
        return false;
    }
    *out = a + b;
    return true;
#endif
}

static inline NTFS_WARN_UNUSED bool ntfs_sub_u64(uint64_t a, uint64_t b, uint64_t *out) {
#if defined(__GNUC__) || defined(__clang__)
    return !__builtin_sub_overflow(a, b, out);
#else
    if (a < b) {
        return false;
    }
    *out = a - b;
    return true;
#endif
}

static inline NTFS_WARN_UNUSED bool ntfs_mul_u64(uint64_t a, uint64_t b, uint64_t *out) {
#if defined(__GNUC__) || defined(__clang__)
    return !__builtin_mul_overflow(a, b, out);
#else
    if (a != 0 && b > UINT64_MAX / a) {
        return false;
    }
    *out = a * b;
    return true;
#endif
}

static inline NTFS_WARN_UNUSED bool ntfs_add_s64(int64_t a, int64_t b, int64_t *out) {
#if defined(__GNUC__) || defined(__clang__)
    return !__builtin_add_overflow(a, b, out);
#else
    if ((b > 0 && a > INT64_MAX - b) || (b < 0 && a < INT64_MIN - b)) {
        return false;
    }
    *out = a + b;
    return true;
#endif
}

static inline NTFS_WARN_UNUSED bool ntfs_add_size(size_t a, size_t b, size_t *out) {
#if defined(__GNUC__) || defined(__clang__)
    return !__builtin_add_overflow(a, b, out);
#else
    if (a > SIZE_MAX - b) {
        return false;
    }
    *out = a + b;
    return true;
#endif
}

static inline NTFS_WARN_UNUSED bool ntfs_mul_size(size_t a, size_t b, size_t *out) {
#if defined(__GNUC__) || defined(__clang__)
    return !__builtin_mul_overflow(a, b, out);
#else
    if (a != 0 && b > SIZE_MAX / a) {
        return false;
    }
    *out = a * b;
    return true;
#endif
}

/* Checked bounds helper: returns true iff [offset, offset + len) fits in [0, total). */
static inline NTFS_WARN_UNUSED bool ntfs_range_ok(size_t offset, size_t len, size_t total) {
    size_t end = 0;
    return ntfs_add_size(offset, len, &end) && end <= total;
}

#ifdef __cplusplus
}
#endif

#endif /* NTFS_TYPES_H */
