#include "ntfs/types.h"

#include <stdio.h>

int main(int argc, char *argv[]) {
    NTFS_UNUSED(argc);
    NTFS_UNUSED(argv);
    printf("ntfs-chkdsk 0.1.0 (status=%s)\n", ntfs_strerror(NTFS_OK));
    return 0;
}
