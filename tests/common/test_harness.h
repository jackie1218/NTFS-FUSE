#ifndef NTFS_TEST_HARNESS_H
#define NTFS_TEST_HARNESS_H

#include "ntfs/types.h"

#include <inttypes.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* ==========================================================================
 * Lightweight C17 Test Harness for libntfs / ntfs-chkdsk / ntfs-fuse
 * ========================================================================== */

typedef struct ntfs_test_stats {
    unsigned tests_run;
    unsigned tests_passed;
    unsigned tests_failed;
    unsigned checks_run;
    unsigned checks_failed;
    const char *current_test;
    bool current_failed;
} ntfs_test_stats_t;

static ntfs_test_stats_t g_ntfs_test_stats = { 0, 0, 0, 0, 0, NULL, false };

#define TEST_FAIL_MSG(fmt, ...)                                               \
    do {                                                                      \
        fprintf(stderr, "  [FAIL] %s:%d (%s): " fmt "\n",                     \
                __FILE__, __LINE__,                                           \
                g_ntfs_test_stats.current_test ? g_ntfs_test_stats.current_test : "?", \
                ##__VA_ARGS__);                                               \
        g_ntfs_test_stats.checks_failed++;                                    \
        g_ntfs_test_stats.current_failed = true;                              \
    } while (0)

#define TEST_CHECK(expr)                                                      \
    do {                                                                      \
        g_ntfs_test_stats.checks_run++;                                       \
        if (!(expr)) {                                                        \
            TEST_FAIL_MSG("expression failed: %s", #expr);                    \
        }                                                                     \
    } while (0)

#define TEST_REQUIRE(expr)                                                    \
    do {                                                                      \
        g_ntfs_test_stats.checks_run++;                                       \
        if (!(expr)) {                                                        \
            TEST_FAIL_MSG("required expression failed: %s", #expr);           \
            return;                                                           \
        }                                                                     \
    } while (0)

#define TEST_CHECK_OK(err_expr)                                               \
    do {                                                                      \
        ntfs_err_t _e = (err_expr);                                           \
        g_ntfs_test_stats.checks_run++;                                       \
        if (_e != NTFS_OK) {                                                  \
            TEST_FAIL_MSG("%s returned %" PRId32 " (%s), expected NTFS_OK",   \
                          #err_expr, _e, ntfs_strerror(_e));                  \
        }                                                                     \
    } while (0)

#define TEST_REQUIRE_OK(err_expr)                                             \
    do {                                                                      \
        ntfs_err_t _e = (err_expr);                                           \
        g_ntfs_test_stats.checks_run++;                                       \
        if (_e != NTFS_OK) {                                                  \
            TEST_FAIL_MSG("%s returned %" PRId32 " (%s), expected NTFS_OK",   \
                          #err_expr, _e, ntfs_strerror(_e));                  \
            return;                                                           \
        }                                                                     \
    } while (0)

#define TEST_CHECK_ERR(err_expr, expected_err)                                \
    do {                                                                      \
        ntfs_err_t _e = (err_expr);                                           \
        ntfs_err_t _exp = (expected_err);                                     \
        g_ntfs_test_stats.checks_run++;                                       \
        if (_e != _exp) {                                                     \
            TEST_FAIL_MSG("%s returned %" PRId32 " (%s), expected %" PRId32 " (%s)", \
                          #err_expr, _e, ntfs_strerror(_e),                   \
                          _exp, ntfs_strerror(_exp));                         \
        }                                                                     \
    } while (0)

#define TEST_CHECK_EQ_U64(a, b)                                               \
    do {                                                                      \
        uint64_t _a = (uint64_t)(a);                                          \
        uint64_t _b = (uint64_t)(b);                                          \
        g_ntfs_test_stats.checks_run++;                                       \
        if (_a != _b) {                                                       \
            TEST_FAIL_MSG("%s (%" PRIu64 ") != %s (%" PRIu64 ")",             \
                          #a, _a, #b, _b);                                    \
        }                                                                     \
    } while (0)

#define TEST_CHECK_EQ_I64(a, b)                                               \
    do {                                                                      \
        int64_t _a = (int64_t)(a);                                            \
        int64_t _b = (int64_t)(b);                                            \
        g_ntfs_test_stats.checks_run++;                                       \
        if (_a != _b) {                                                       \
            TEST_FAIL_MSG("%s (%" PRId64 ") != %s (%" PRId64 ")",             \
                          #a, _a, #b, _b);                                    \
        }                                                                     \
    } while (0)

#define TEST_CHECK_MEM_EQ(a, b, len)                                          \
    do {                                                                      \
        size_t _len = (size_t)(len);                                          \
        g_ntfs_test_stats.checks_run++;                                       \
        if (memcmp((a), (b), _len) != 0) {                                    \
            TEST_FAIL_MSG("memory mismatch between %s and %s (%zu bytes)",    \
                          #a, #b, _len);                                      \
        }                                                                     \
    } while (0)

#define RUN_TEST(fn)                                                          \
    do {                                                                      \
        g_ntfs_test_stats.tests_run++;                                        \
        g_ntfs_test_stats.current_test = #fn;                                 \
        g_ntfs_test_stats.current_failed = false;                             \
        fn();                                                                 \
        if (g_ntfs_test_stats.current_failed) {                               \
            g_ntfs_test_stats.tests_failed++;                                 \
            fprintf(stderr, "[FAIL] %s\n", #fn);                              \
        } else {                                                              \
            g_ntfs_test_stats.tests_passed++;                                 \
            printf("[PASS] %s\n", #fn);                                       \
        }                                                                     \
        g_ntfs_test_stats.current_test = NULL;                                \
    } while (0)

#define TEST_SUMMARY(suite_name)                                              \
    do {                                                                      \
        printf("%s: %u/%u tests passed (%u checks, %u failed)\n",             \
               (suite_name),                                                  \
               g_ntfs_test_stats.tests_passed,                                \
               g_ntfs_test_stats.tests_run,                                   \
               g_ntfs_test_stats.checks_run,                                  \
               g_ntfs_test_stats.checks_failed);                              \
        return (g_ntfs_test_stats.tests_failed == 0 &&                        \
                g_ntfs_test_stats.checks_failed == 0) ? 0 : 1;                \
    } while (0)

#endif /* NTFS_TEST_HARNESS_H */
