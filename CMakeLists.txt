cmake_minimum_required(VERSION 3.20)

project(ntfs-fuse2
    VERSION 0.1.0
    DESCRIPTION "Clean-room Linux NTFS FUSE3 driver and Linux-compatible chkdsk"
    LANGUAGES C
)

set(CMAKE_C_STANDARD 17)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

# Default to Debug if no build type is specified
if(NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
    set(CMAKE_BUILD_TYPE "Debug" CACHE STRING "Build type (Debug, Release, RelWithDebInfo)" FORCE)
endif()

# Build options
option(NTFS_ENABLE_ASAN     "Enable AddressSanitizer" OFF)
option(NTFS_ENABLE_UBSAN    "Enable UndefinedBehaviorSanitizer" OFF)
option(NTFS_ENABLE_ANALYZER "Enable GCC -fanalyzer static analysis" OFF)
option(NTFS_BUILD_FUSE         "Build ntfs-fuse FUSE3 driver" ON)
option(NTFS_BUILD_CHKDSK       "Build ntfs-chkdsk repair utility" ON)
option(NTFS_BUILD_TESTS        "Build unit and integration tests" ON)
option(NTFS_INSTALL_MOUNT_NTFS "Install mount.ntfs symlink" OFF)

include(GNUInstallDirs)
find_package(Threads REQUIRED)

# Shared strict warning & hardening interface
add_library(ntfs_compile_opts INTERFACE)
target_compile_definitions(ntfs_compile_opts INTERFACE
    _GNU_SOURCE
    _FILE_OFFSET_BITS=64
)
target_compile_options(ntfs_compile_opts INTERFACE
    -Wall
    -Wextra
    -Werror
    -Wpedantic
    -Wshadow
    -Wconversion
    -Wstrict-prototypes
    -Wmissing-prototypes
    -fstack-protector-strong
    $<$<CONFIG:Debug>:-O0 -g3>
    $<$<CONFIG:Release>:-O3 -DNDEBUG -D_FORTIFY_SOURCE=2>
    $<$<CONFIG:RelWithDebInfo>:-O2 -g -DNDEBUG -D_FORTIFY_SOURCE=2>
)

if(NTFS_ENABLE_ANALYZER AND CMAKE_C_COMPILER_ID STREQUAL "GNU")
    target_compile_options(ntfs_compile_opts INTERFACE -fanalyzer)
endif()

set(NTFS_SANITIZER_FLAGS "")
if(NTFS_ENABLE_ASAN)
    list(APPEND NTFS_SANITIZER_FLAGS -fsanitize=address -fno-omit-frame-pointer)
endif()
if(NTFS_ENABLE_UBSAN)
    list(APPEND NTFS_SANITIZER_FLAGS -fsanitize=undefined -fno-sanitize-recover=all)
endif()
if(NTFS_SANITIZER_FLAGS)
    target_compile_options(ntfs_compile_opts INTERFACE ${NTFS_SANITIZER_FLAGS})
    target_link_options(ntfs_compile_opts INTERFACE ${NTFS_SANITIZER_FLAGS})
endif()

# ==============================================================================
# Target 1: libntfs (Static C17 Core Library - zero FUSE dependency)
# ==============================================================================
set(LIBNTFS_SOURCES
    src/libntfs/err.c
    src/libntfs/io.c
    src/libntfs/usa.c
    src/libntfs/boot.c
    src/libntfs/name.c
    src/libntfs/mft.c
    src/libntfs/runlist.c
    src/libntfs/attr.c
    src/libntfs/index.c
    src/libntfs/security.c
    src/libntfs/reparse.c
    src/libntfs/extend.c
    src/libntfs/alloc.c
    src/libntfs/journal.c
    src/libntfs/compress.c
    src/libntfs/cache.c
    src/libntfs/volume.c
    src/libntfs/ops.c
)

add_library(ntfs STATIC ${LIBNTFS_SOURCES})
add_library(ntfs::libntfs ALIAS ntfs)
target_include_directories(ntfs PUBLIC
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
)
target_link_libraries(ntfs
    PRIVATE ntfs_compile_opts
    PUBLIC  Threads::Threads
)

# ==============================================================================
# Target 2: ntfs-fuse (FUSE3 Low-Level Driver)
# ==============================================================================
if(NTFS_BUILD_FUSE)
    find_package(PkgConfig REQUIRED)
    pkg_check_modules(FUSE3 REQUIRED IMPORTED_TARGET fuse3>=3.10)

    set(NTFS_FUSE_SOURCES
        src/ntfs-fuse/fuse_opts.c
        src/ntfs-fuse/fuse_inode.c
        src/ntfs-fuse/fuse_ops.c
        src/ntfs-fuse/main.c
    )

    add_executable(ntfs-fuse ${NTFS_FUSE_SOURCES})
    target_compile_definitions(ntfs-fuse PRIVATE FUSE_USE_VERSION=312)
    target_link_libraries(ntfs-fuse PRIVATE
        ntfs::libntfs
        PkgConfig::FUSE3
        ntfs_compile_opts
    )
endif()

# ==============================================================================
# Target 3: ntfs-chkdsk (Linux-Compatible NTFS Repair Utility)
# ==============================================================================
if(NTFS_BUILD_CHKDSK)
    set(NTFS_CHKDSK_SOURCES
        src/ntfs-chkdsk/cli.c
        src/ntfs-chkdsk/undo.c
        src/ntfs-chkdsk/preflight.c
        src/ntfs-chkdsk/stage1.c
        src/ntfs-chkdsk/stage2.c
        src/ntfs-chkdsk/stage3.c
        src/ntfs-chkdsk/stage45.c
        src/ntfs-chkdsk/report.c
        src/ntfs-chkdsk/main.c
    )

    add_executable(ntfs-chkdsk ${NTFS_CHKDSK_SOURCES})
    target_link_libraries(ntfs-chkdsk PRIVATE
        ntfs::libntfs
        ntfs_compile_opts
    )
endif()

# ==============================================================================
# Target 4: Tests (Unit, Chkdsk, Interop, FUSE, Benchmarks)
# ==============================================================================
if(NTFS_BUILD_TESTS)
    enable_testing()

    add_executable(test_foundation tests/unit/test_foundation.c)
    target_link_libraries(test_foundation PRIVATE
        ntfs::libntfs
        ntfs_compile_opts
    )
    add_test(NAME unit.foundation COMMAND test_foundation)
    set_tests_properties(unit.foundation PROPERTIES LABELS "unit")

    if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/tests/CMakeLists.txt")
        add_subdirectory(tests)
    endif()
endif()

# ==============================================================================
# Installation Rules (Linux /etc/fstab mount.ntfs-fuse & fsck.ntfs helpers)
# ==============================================================================
if(NTFS_BUILD_FUSE)
    install(TARGETS ntfs-fuse
        RUNTIME DESTINATION "${CMAKE_INSTALL_BINDIR}"
    )
    install(CODE "
        set(_sbindir \"\$ENV{DESTDIR}\${CMAKE_INSTALL_PREFIX}/${CMAKE_INSTALL_SBINDIR}\")
        file(MAKE_DIRECTORY \"\${_sbindir}\")
        file(CREATE_LINK \"../${CMAKE_INSTALL_BINDIR}/ntfs-fuse\" \"\${_sbindir}/mount.ntfs-fuse\" SYMBOLIC)
    ")
    if(NTFS_INSTALL_MOUNT_NTFS)
        install(CODE "
            set(_sbindir \"\$ENV{DESTDIR}\${CMAKE_INSTALL_PREFIX}/${CMAKE_INSTALL_SBINDIR}\")
            file(MAKE_DIRECTORY \"\${_sbindir}\")
            file(CREATE_LINK \"../${CMAKE_INSTALL_BINDIR}/ntfs-fuse\" \"\${_sbindir}/mount.ntfs\" SYMBOLIC)
        ")
    endif()
endif()

if(NTFS_BUILD_CHKDSK)
    install(TARGETS ntfs-chkdsk
        RUNTIME DESTINATION "${CMAKE_INSTALL_BINDIR}"
    )
    install(CODE "
        set(_sbindir \"\$ENV{DESTDIR}\${CMAKE_INSTALL_PREFIX}/${CMAKE_INSTALL_SBINDIR}\")
        file(MAKE_DIRECTORY \"\${_sbindir}\")
        file(CREATE_LINK \"../${CMAKE_INSTALL_BINDIR}/ntfs-chkdsk\" \"\${_sbindir}/fsck.ntfs\" SYMBOLIC)
    ")
endif()
