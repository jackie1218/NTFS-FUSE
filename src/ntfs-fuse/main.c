#include "ntfs/types.h"

#include <fuse3/fuse_lowlevel.h>
#include <stdio.h>

int main(int argc, char *argv[]) {
    NTFS_UNUSED(argc);
    NTFS_UNUSED(argv);
    printf("ntfs-fuse 0.1.0 (libfuse3 %s, status=%s)\n",
           fuse_pkgversion(), ntfs_strerror(NTFS_OK));
    return 0;
}
