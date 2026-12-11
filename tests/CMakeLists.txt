# ==============================================================================
# NTFS-FUSE2 4-Tier Test & Benchmark Suite
# ==============================================================================

# Tier 1: Shared test harness, image builder & fault-injection library
add_library(ntfs_test_common STATIC
    common/test_img.c
    common/fault_io.c
)
target_include_directories(ntfs_test_common PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/common
)
target_link_libraries(ntfs_test_common
    PUBLIC  ntfs::libntfs
    PRIVATE ntfs_compile_opts
)

# Tier 2: Comprehensive C17 Unit Tests
function(ntfs_add_unit_test target src test_name)
    add_executable(${target} ${src})
    target_link_libraries(${target} PRIVATE
        ntfs_test_common
        ntfs::libntfs
        ntfs_compile_opts
    )
    add_test(NAME ${test_name} COMMAND ${target})
    set_tests_properties(${test_name} PROPERTIES LABELS "unit")
endfunction()

ntfs_add_unit_test(test_core      unit/test_core.c      unit.core)
ntfs_add_unit_test(test_index_sec unit/test_index_sec.c unit.index_sec)
ntfs_add_unit_test(test_runtime   unit/test_runtime.c   unit.runtime)
ntfs_add_unit_test(test_audit_reg unit/test_audit_regressions.c unit.audit_reg)

# Deterministic mutation fuzzer (libntfs + ntfs-chkdsk under ASan+UBSan)
add_executable(test_fuzz unit/test_fuzz.c)
target_link_libraries(test_fuzz PRIVATE
    ntfs_test_common
    ntfs::libntfs
    ntfs_compile_opts
)
if(TARGET ntfs-chkdsk)
    add_test(NAME unit.fuzz COMMAND test_fuzz $<TARGET_FILE:ntfs-chkdsk>)
else()
    add_test(NAME unit.fuzz COMMAND test_fuzz)
endif()
set_tests_properties(unit.fuzz PROPERTIES LABELS "unit;fuzz")

# Round-2 Deep Data-Loss & Power-Loss Regression Suite
add_executable(test_dataloss_reg unit/test_dataloss_reg.c)
target_link_libraries(test_dataloss_reg PRIVATE
    ntfs_test_common
    ntfs::libntfs
    ntfs_compile_opts
)
if(TARGET ntfs-chkdsk)
    add_test(NAME unit.dataloss_reg COMMAND test_dataloss_reg $<TARGET_FILE:ntfs-chkdsk>)
else()
    add_test(NAME unit.dataloss_reg COMMAND test_dataloss_reg)
endif()
set_tests_properties(unit.dataloss_reg PROPERTIES LABELS "unit;dataloss")

# Real-world Windows 10/11 LFS 2.0 $LogFile & $Secure NT ACL Compatibility Suite
add_executable(test_win11_compat unit/test_win11_compat.c)
target_link_libraries(test_win11_compat PRIVATE
    ntfs_test_common
    ntfs::libntfs
    ntfs_compile_opts
)
if(TARGET ntfs-chkdsk)
    add_test(NAME unit.win11_compat COMMAND test_win11_compat $<TARGET_FILE:ntfs-chkdsk>)
else()
    add_test(NAME unit.win11_compat COMMAND test_win11_compat)
endif()
set_tests_properties(unit.win11_compat PROPERTIES LABELS "unit;win11")

# Tier 3: ntfs-chkdsk Corruption Injection & Repair E2E Suite
add_executable(ntfs_corrupt chkdsk/ntfs_corrupt.c)
target_link_libraries(ntfs_corrupt PRIVATE
    ntfs_test_common
    ntfs::libntfs
    ntfs_compile_opts
)

if(TARGET ntfs-chkdsk)
    add_test(NAME chkdsk.e2e
        COMMAND bash ${CMAKE_CURRENT_SOURCE_DIR}/chkdsk/test_chkdsk.sh
                $<TARGET_FILE:ntfs-chkdsk>
                $<TARGET_FILE:ntfs_corrupt>
    )
    set_tests_properties(chkdsk.e2e PROPERTIES LABELS "chkdsk")

    add_executable(test_chkdsk_exhaustive chkdsk/test_chkdsk_exhaustive.c)
    target_link_libraries(test_chkdsk_exhaustive PRIVATE
        ntfs_test_common
        ntfs::libntfs
        ntfs_compile_opts
    )
    if(TARGET ntfs-fuse)
        add_test(NAME chkdsk.exhaustive
            COMMAND test_chkdsk_exhaustive
                    $<TARGET_FILE:ntfs-chkdsk>
                    $<TARGET_FILE:ntfs-fuse>
        )
    else()
        add_test(NAME chkdsk.exhaustive
            COMMAND test_chkdsk_exhaustive
                    $<TARGET_FILE:ntfs-chkdsk>
        )
    endif()
    set_tests_properties(chkdsk.exhaustive PROPERTIES LABELS "chkdsk;exhaustive")

    # Real EIO bad-sector /R salvage, relocation & $BadClus verification
    add_executable(test_chkdsk_badsector
        chkdsk/test_chkdsk_badsector.c
        ${CMAKE_SOURCE_DIR}/src/ntfs-chkdsk/cli.c
        ${CMAKE_SOURCE_DIR}/src/ntfs-chkdsk/undo.c
        ${CMAKE_SOURCE_DIR}/src/ntfs-chkdsk/preflight.c
        ${CMAKE_SOURCE_DIR}/src/ntfs-chkdsk/stage1.c
        ${CMAKE_SOURCE_DIR}/src/ntfs-chkdsk/stage2.c
        ${CMAKE_SOURCE_DIR}/src/ntfs-chkdsk/stage3.c
        ${CMAKE_SOURCE_DIR}/src/ntfs-chkdsk/stage45.c
        ${CMAKE_SOURCE_DIR}/src/ntfs-chkdsk/report.c
    )
    target_include_directories(test_chkdsk_badsector PRIVATE
        ${CMAKE_SOURCE_DIR}/src/ntfs-chkdsk
    )
    target_link_libraries(test_chkdsk_badsector PRIVATE
        ntfs_test_common
        ntfs::libntfs
        ntfs_compile_opts
    )
    add_test(NAME chkdsk.badsector COMMAND test_chkdsk_badsector)
    set_tests_properties(chkdsk.badsector PROPERTIES LABELS "chkdsk;badsector")
endif()

# Tier 4a & 4b: Live /dev/fuse Integration & ntfs-3g Interop Tests
if(TARGET ntfs-fuse AND TARGET ntfs-chkdsk)
    add_test(NAME fuse.live
        COMMAND bash ${CMAKE_CURRENT_SOURCE_DIR}/fuse/test_fuse.sh
                $<TARGET_FILE:ntfs-fuse>
                $<TARGET_FILE:ntfs-chkdsk>
    )
    set_tests_properties(fuse.live PROPERTIES LABELS "fuse")

    add_test(NAME fuse.stress
        COMMAND bash ${CMAKE_CURRENT_SOURCE_DIR}/fuse/test_fuse_stress.sh
                $<TARGET_FILE:ntfs-fuse>
                $<TARGET_FILE:ntfs-chkdsk>
    )
    set_tests_properties(fuse.stress PROPERTIES LABELS "fuse;stress")

    add_test(NAME fuse.dataloss
        COMMAND bash ${CMAKE_CURRENT_SOURCE_DIR}/fuse/test_fuse_dataloss.sh
                $<TARGET_FILE:ntfs-fuse>
                $<TARGET_FILE:ntfs-chkdsk>
    )
    set_tests_properties(fuse.dataloss PROPERTIES LABELS "fuse;dataloss")

    add_test(NAME fuse.fstab
        COMMAND bash ${CMAKE_CURRENT_SOURCE_DIR}/fuse/test_fuse_fstab.sh
                $<TARGET_FILE:ntfs-fuse>
                $<TARGET_FILE:ntfs-chkdsk>
                $<TARGET_FILE:ntfs_corrupt>
    )
    set_tests_properties(fuse.fstab PROPERTIES LABELS "fuse;fstab")

    add_test(NAME interop.ntfs3g
        COMMAND bash ${CMAKE_CURRENT_SOURCE_DIR}/interop/test_interop.sh
                $<TARGET_FILE:ntfs-fuse>
                $<TARGET_FILE:ntfs-chkdsk>
    )
    set_tests_properties(interop.ntfs3g PROPERTIES LABELS "interop")
endif()

# Tier 4c: Performance Benchmark Binary (LZNT1 microbench + shell suite)
add_executable(bench_lznt1 bench/bench_lznt1.c)
target_link_libraries(bench_lznt1 PRIVATE
    ntfs::libntfs
    ntfs_compile_opts
)
