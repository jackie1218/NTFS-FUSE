#include "ntfs/endian.h"
#include "ntfs/types.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define TEST_CHECK(expr)                                                     \
    do {                                                                     \
        if (!(expr)) {                                                       \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #expr);  \
            exit(1);                                                         \
        }                                                                    \
    } while (0)

static void test_errors(void) {
    TEST_CHECK(ntfs_err_to_errno(NTFS_OK) == 0);
    TEST_CHECK(ntfs_err_to_errno(NTFS_ERR_NOENT) == ENOENT);
    TEST_CHECK(ntfs_err_to_errno(NTFS_ERR_INVAL) == EINVAL);
    TEST_CHECK(ntfs_err_to_errno(NTFS_ERR_CORRUPT) == EIO);
    TEST_CHECK(ntfs_err_to_errno(NTFS_ERR_DIRTY_VOLUME) == EROFS);
    TEST_CHECK(ntfs_err_to_errno(NTFS_ERR_UNSUPPORTED_FS) == ENOTSUP);
    TEST_CHECK(strcmp(ntfs_strerror(NTFS_OK), "Success") == 0);
    TEST_CHECK(strstr(ntfs_strerror(NTFS_ERR_BAD_USA), "USA") != NULL);
}

static void test_checked_math(void) {
    uint64_t u = 0;
    int64_t s = 0;
    size_t sz = 0;

    TEST_CHECK(ntfs_add_u64(10, 20, &u) && u == 30);
    TEST_CHECK(!ntfs_add_u64(UINT64_MAX, 1, &u));

    TEST_CHECK(ntfs_sub_u64(20, 10, &u) && u == 10);
    TEST_CHECK(!ntfs_sub_u64(10, 20, &u));

    TEST_CHECK(ntfs_mul_u64(1000, 4096, &u) && u == 4096000);
    TEST_CHECK(!ntfs_mul_u64(UINT64_MAX / 2 + 1, 2, &u));

    TEST_CHECK(ntfs_add_s64(INT64_MAX - 5, 5, &s) && s == INT64_MAX);
    TEST_CHECK(!ntfs_add_s64(INT64_MAX, 1, &s));
    TEST_CHECK(!ntfs_add_s64(INT64_MIN, -1, &s));

    TEST_CHECK(ntfs_add_size(128, 256, &sz) && sz == 384);
    TEST_CHECK(!ntfs_add_size(SIZE_MAX, 1, &sz));

    TEST_CHECK(ntfs_mul_size(512, 8, &sz) && sz == 4096);
    TEST_CHECK(!ntfs_mul_size(SIZE_MAX, 2, &sz));

    TEST_CHECK(ntfs_range_ok(10, 5, 15));
    TEST_CHECK(!ntfs_range_ok(10, 6, 15));
    TEST_CHECK(!ntfs_range_ok(SIZE_MAX, 1, SIZE_MAX));
}

static void test_endian(void) {
    uint8_t buf[17];
    memset(buf, 0, sizeof(buf));

    /* Test deliberately unaligned offsets (+1, +3, +5) */
    ntfs_put_le16(buf + 1, 0x1234u);
    TEST_CHECK(buf[1] == 0x34u && buf[2] == 0x12u);
    TEST_CHECK(ntfs_le16(buf + 1) == 0x1234u);

    ntfs_put_le32(buf + 3, 0xDEADBEEFu);
    TEST_CHECK(buf[3] == 0xEFu && buf[4] == 0xBEu && buf[5] == 0xADu && buf[6] == 0xDEu);
    TEST_CHECK(ntfs_le32(buf + 3) == 0xDEADBEEFu);

    ntfs_put_le64(buf + 5, 0x0123456789ABCDEFULL);
    TEST_CHECK(ntfs_le64(buf + 5) == 0x0123456789ABCDEFULL);

    ntfs_put_sle16(buf + 1, -1234);
    TEST_CHECK(ntfs_sle16(buf + 1) == -1234);

    ntfs_put_sle32(buf + 3, -123456789);
    TEST_CHECK(ntfs_sle32(buf + 3) == -123456789);

    ntfs_put_sle64(buf + 5, -987654321012345LL);
    TEST_CHECK(ntfs_sle64(buf + 5) == -987654321012345LL);

    /* Variable-length signed/unsigned decoding (mapping pair style) */
    const uint8_t neg1[1] = { 0xFFu };
    const uint8_t neg2[2] = { 0xFEu, 0xFFu };
    const uint8_t pos3[3] = { 0x01u, 0x02u, 0x03u };
    const uint8_t neg3[3] = { 0x00u, 0x00u, 0x80u };

    TEST_CHECK(ntfs_le_var_u64(neg1, 1) == 0xFFULL);
    TEST_CHECK(ntfs_le_var_s64(neg1, 1) == -1);
    TEST_CHECK(ntfs_le_var_s64(neg2, 2) == -2);
    TEST_CHECK(ntfs_le_var_u64(pos3, 3) == 0x030201ULL);
    TEST_CHECK(ntfs_le_var_s64(pos3, 3) == 0x030201LL);
    TEST_CHECK(ntfs_le_var_s64(neg3, 3) == -(1LL << 23));
    TEST_CHECK(ntfs_le_var_s64(neg1, 0) == 0);
}

int main(void) {
    test_errors();
    test_checked_math();
    test_endian();
    printf("test_foundation: ALL PASSED\n");
    return 0;
}
