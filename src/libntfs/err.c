#include "ntfs/types.h"

#include <string.h>

const char *ntfs_strerror(ntfs_err_t err) {
    if (err == NTFS_OK) {
        return "Success";
    }
    switch (err) {
    case NTFS_ERR_CORRUPT:
        return "Corrupt NTFS on-disk structure";
    case NTFS_ERR_BAD_USA:
        return "NTFS multi-sector USA fixup mismatch";
    case NTFS_ERR_BAD_BOOT:
        return "Invalid NTFS boot sector";
    case NTFS_ERR_DIRTY_VOLUME:
        return "NTFS volume is dirty and requires recovery";
    case NTFS_ERR_JOURNAL:
        return "NTFS $LogFile journal error";
    case NTFS_ERR_COMPRESSED:
        return "NTFS compression codec error";
    case NTFS_ERR_CROSSLINK:
        return "NTFS cross-linked cluster allocation";
    case NTFS_ERR_CYCLE:
        return "NTFS structural cycle detected";
    case NTFS_ERR_UNSUPPORTED_FS:
        return "Unsupported NTFS version or feature";
    case NTFS_ERR_BAD_CLUSTER:
        return "Unreadable bad cluster";
    default:
        break;
    }
    if (err < 0 && err > -4096) {
        return strerror((int)(-err));
    }
    return "Unknown NTFS error";
}

int ntfs_err_to_errno(ntfs_err_t err) {
    if (err >= 0) {
        return 0;
    }
    if (err > -4096) {
        return (int)(-err);
    }
    switch (err) {
    case NTFS_ERR_CORRUPT:
    case NTFS_ERR_BAD_USA:
    case NTFS_ERR_BAD_BOOT:
    case NTFS_ERR_JOURNAL:
    case NTFS_ERR_COMPRESSED:
    case NTFS_ERR_CROSSLINK:
    case NTFS_ERR_CYCLE:
    case NTFS_ERR_BAD_CLUSTER:
        return EIO;
    case NTFS_ERR_DIRTY_VOLUME:
        return EROFS;
    case NTFS_ERR_UNSUPPORTED_FS:
        return ENOTSUP;
    default:
        return EIO;
    }
}
