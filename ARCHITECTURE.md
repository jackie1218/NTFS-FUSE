# NTFS-FUSE2 Clean-Room Architecture & Environment Specification

> **Status**: Phase 1 Baseline Architecture  
> **Scope**: Clean-room Linux NTFS FUSE3 driver (`ntfs-fuse`), shared core library (`libntfs`), and Linux-compatible NTFS repair utility (`ntfs-chkdsk`).  
> **Clean-Room Guarantee**: Zero code, disassembly, or copyrighted material from Windows binaries is ever copied into this repository. All implementations are written from scratch against the original engineering specifications in `docs/spec/`.

---

## 1. Host & Target Environment Probe

### 1.1 Windows Host Environment
| Component | Observed Value |
| --- | --- |
| OS | Windows 10/11 Pro (DisplayVersion `26H2`, Build `26300.10075`, NT `10.0.26300.0`) |
| Git | `git 2.55.0.windows.3` (`C:\Program Files\Git\cmd\git.exe`) |
| Python | `Python 3.13.7` (`C:\Python313\python.exe`) with `pefile` and `capstone` installed |
| Native Tools | `clang 22.1.7`, `llvm-objdump`, `cmake 4.4.3`, `rustc 1.97.1`, `cargo 1.97.1` |
| Missing on Host | `dumpbin`, `objdump`, `radare2`, `ghidra`, `cl`, `gcc`, `lief`, `r2pipe`, `angr` |

### 1.2 Verified Windows Reference Binaries (Read-Only Spec Analysis Only)
All five reference binaries were verified readable (`MZ` header intact) for clean-room specification work by the Phase 1 RE team:

| Binary | Size (bytes) | File Version | Arch | Sections | Exports | Import DLLs | PDB Name |
| --- | ---: | --- | --- | ---: | ---: | ---: | --- |
| `C:\Windows\System32\drivers\ntfs.sys` | 3,693,888 | `10.0.26100.1` | `x86_64` (`0x8664`) | 12 | 0 | 8 | `ntfs.pdb` |
| `C:\Windows\System32\chkdsk.exe` | 53,248 | `10.0.26100.1` | `x86_64` (`0x8664`) | 7 | 0 | 12 | `chkdsk.pdb` |
| `C:\Windows\System32\untfs.dll` | 692,224 | `10.0.26100.10068` | `x86_64` (`0x8664`) | 7 | 168 | 22 | `untfs.pdb` |
| `C:\Windows\System32\ifsutil.dll` | 306,560 | `10.0.26100.9818` | `x86_64` (`0x8664`) | 8 | 331 | 26 | `ifsutil.pdb` |
| `C:\Windows\System32\ulib.dll` | 208,248 | `10.0.26100.8521` | `x86_64` (`0x8664`) | 8 | 463 | 29 | `ulib.pdb` |

### 1.3 WSL2 Linux Build & Runtime Environment
| Component | Status | Details |
| --- | --- | --- |
| Distro | Installed (default) | `Ubuntu 26.04.1 LTS` (WSL 2) |
| Kernel | Active | `Linux 6.6.87.2-microsoft-standard-WSL2 x86_64` |
| Workspace Mount | Verified | `/mnt/h/NTFS-FUSE2` (read/write) |
| C/C++ Compiler | Installed & Verified | `gcc 15.2.0` (`-std=c17` compile + run verified), `g++ 15.2.0`, `ar`, `ld`, `nm`, `objdump`, `libc6-dev 2.43` |
| FUSE Runtime | Installed & Ready | `/dev/fuse` (`crw-rw-rw-`), `fusermount3` (setuid root), `fuse3 3.18.2-1`, `libfuse3.so.4` (`3.18.2`), `/usr/include/linux/fuse.h` |
| Scripting / VCS | Installed | `python3 3.14.4`, `git` |
| Packages to Install in WSL | Available in `apt` | `libfuse3-dev` (`3.18.2-1`), `cmake` (`4.2.3`), `ninja-build` (`1.13.2`), `pkg-config` (`2.5.1`), `make` (`4.4.1`), `ntfs-3g` (`1:2022.10.3`), `gdb` (`17.1`), `valgrind` (`3.26.0`) |
| Rust in WSL | Not Installed | `rustc`/`cargo` absent in WSL (only present on Windows host) |

> **WSL Setup Note**: Because `sudo` requires a password in the default user session, Phase 2 build setup should install the apt dev packages via `wsl -u root -- apt-get update && wsl -u root -- apt-get install -y libfuse3-dev cmake ninja-build pkg-config make ntfs-3g gdb valgrind` (or interactively via `sudo apt-get`). Even prior to installing `cmake`/`libfuse3-dev`, `libntfs`, `ntfs-chkdsk`, and the entire C17 unit/chkdsk test suite can compile and run immediately with the pre-installed `gcc 15.2.0` via a zero-dependency `scripts/build.sh` fallback.

---

## 2. Implementation Language & Toolchain Decision

### Decision: **C17 (`-std=c17`) with `libfuse3` Low-Level API**

**Why C17 over Rust for this project:**
1. **Verified Native WSL2 Toolchain**: `gcc 15.2.0` and `libfuse3.so.4` (`3.18.2`) are already present in WSL2 Ubuntu 26.04. No Rust toolchain installation or external crates.io network dependencies are required.
2. **Direct `libfuse3` Low-Level API Access**: Native C integration with `<fuse3/fuse_lowlevel.h>` (`FUSE_USE_VERSION 312`) provides first-class, zero-abstraction access to `fuse_lowlevel_ops`, `fuse_reply_data` (kernel splice/zero-copy), `FUSE_CAP_WRITEBACK_CACHE`, `FUSE_CAP_ASYNC_READ`, `FUSE_CAP_SPLICE_READ`, `FUSE_CAP_SPLICE_WRITE`, `FUSE_CAP_PARALLEL_DIROPS`, `FUSE_CAP_CACHE_SYMLINKS`, and `FUSE_CAP_POSIX_LOCKS`.
3. **Predictable Performance & Memory Layout**: Direct control over page-aligned I/O buffers, lock-striped slab/LRU caches for MFT records and B+ tree index blocks, and zero-copy extent I/O.
4. **First-Class Safety Tooling in GCC 15**: Strict warnings (`-Wall -Wextra -Werror -Wpedantic -Wshadow -Wconversion -Wstrict-prototypes`), stack hardening (`-fstack-protector-strong -D_FORTIFY_SOURCE=2`), runtime sanitizers (`-fsanitize=address,undefined` in Debug/Test builds), and GCC 15's built-in static analyzer (`-fanalyzer`).

### Mandatory C17 Safety & Clean-Room Coding Standards
Every module in `libntfs`, `ntfs-fuse`, and `ntfs-chkdsk` MUST adhere to:
- **No Unaligned/Packed Pointer Dereferences on Disk Buffers**: All on-disk integers are read/written via explicit little-endian helpers (`ntfs_le16`, `ntfs_le32`, `ntfs_le64`, `ntfs_put_le16`, `ntfs_put_le32`, `ntfs_put_le64`) in `include/ntfs/endian.h`.
- **Checked Arithmetic**: All byte offsets, cluster counts, runlist deltas, allocation sizes, and buffer bounds use checked overflow helpers (`ntfs_add_u64`, `ntfs_mul_u64`, `ntfs_add_s64`) wrapping `__builtin_*_overflow`.
- **Untrusted Input Assumption**: Every disk sector, MFT record, attribute header, mapping pair, B+ tree node, `$LogFile` page, and compressed chunk is treated as potentially corrupt/malicious and bounds-checked before access.
- **Explicit Error Propagation**: Every fallible function returns `ntfs_err_t` (negative POSIX-mapped error codes plus NTFS-specific status codes) or sets an explicit out-parameter; silent truncation or ignored return values are forbidden.
- **Zero Global Mutable State**: All volume state lives in `ntfs_volume_t` so multiple volumes can be mounted or tested concurrently in-process.

---

## 3. High-Level Architecture

The repository is structured into **three cleanly separated layers** plus a comprehensive **four-tier test suite**:

```
┌─────────────────────────────────────────────────────────────────────────┐
│                           Executables (apps)                            │
│  ┌──────────────────────────────┐   ┌────────────────────────────────┐  │
│  │          ntfs-fuse           │   │          ntfs-chkdsk           │  │
│  │  FUSE3 Low-Level Driver      │   │  Windows-Compatible Repair CLI │  │
│  │  - Windows defaults + -o     │   │  - /F /R /X /V /I /C /L /B ... │  │
│  │  - Inode & FH table          │   │  - Stages 1-5 + Preflight      │  │
│  │  - Splice / writeback cache  │   │  - Read-only default + undo    │  │
│  └──────────────┬───────────────┘   └───────────────┬────────────────┘  │
└─────────────────┼───────────────────────────────────┼───────────────────┘
                  │  Public C17 API (include/ntfs/*.h)│
                  ▼                                   ▼
┌─────────────────────────────────────────────────────────────────────────┐
│                       libntfs (Static C17 Core)                         │
│  Zero FUSE dependency; portable POSIX; thread-safe per-volume locking   │
│                                                                         │
│  [Volume & VFS Ops]  volume.c, ops.c                                    │
│  [Runtime & Perf]    cache.c, journal.c ($LogFile), alloc.c ($Bitmap),  │
│                      compress.c (LZNT1 + WOF), extend.c ($UsnJrnl/etc)  │
│  [Core Structures]   mft.c, attr.c, runlist.c, index.c ($I30 B+ tree),  │
│                      security.c ($Secure), reparse.c, name.c (UTF16/8.3)│
│  [Low-Level I/O]     boot.c ($Boot), usa.c (fixups), io.c (block/image) │
└─────────────────────────────────────────────────────────────────────────┘
                                  │
                                  ▼
              Block Device / Raw Image / Mock Fault-Injecting IO
```

---

## 4. Clean-Room Module Boundaries

### 4.1 `libntfs` Core Library (`src/libntfs/` & `include/ntfs/`)

| Module | Public Header | Responsibility | Spec Reference |
| --- | --- | --- | --- |
| **Types & Endian** | `include/ntfs/types.h`, `endian.h`, `err.h` | On-disk constants, `ntfs_err_t`, LE codecs, checked math, NTFS timestamps (`100ns` since 1601) <-> `timespec`. | `ntfs-core.md` |
| **Block I/O** | `include/ntfs/io.h` | Pluggable `ntfs_io_ops_t` vtable: POSIX file/block device backend (`pread`/`pwrite`/`fdatasync`, sector alignment, strict read-only guard), in-memory backend, and fault-injection wrapper (bad-sector simulation, power-loss torn-write cutoff). | `ntfs-core.md`, `ntfs-runtime.md` |
| **USA Fixups** | `include/ntfs/usa.h` | Multi-sector Update Sequence Array validation, unfixup (on read), and fixup (on write) for `FILE`, `INDX`, `RSTR`, `RCRD`. | `ntfs-core.md` |
| **Boot & Geometry** | `include/ntfs/boot.h` | `$Boot` BPB parsing & invariant checks, backup boot sector fallback/repair, cluster/sector/FRS/index-block sizing. | `ntfs-core.md`, `chkdsk-spec.md` |
| **UTF-16 & Names** | `include/ntfs/name.h` | UTF-16LE <-> UTF-8 (WTF-8 safe), `$UpCase` table loader & exact case-folding collation, Windows filename validation, 8.3 short name generation. | `ntfs-core.md` |
| **MFT Engine** | `include/ntfs/mft.h` | `FILE` record parse/serialize, base & extension FRS management, sequence number bump on reuse, `$MFT` / `$MFTMirr` sync, system files 0–15 & `$Extend` lookup. | `ntfs-core.md` |
| **Attributes & Runlists** | `include/ntfs/attr.h`, `runlist.h` | Attribute header iteration, resident/non-resident read/write/truncate, `$ATTRIBUTE_LIST` management, mapping pairs (data runs) encode/decode with sparse runs, `allocated_size`/`data_size`/`initialized_size` zeroing invariant, ADS, `$STANDARD_INFORMATION`, `$FILE_NAME`, `$EA`, `$OBJECT_ID`, `$VOLUME_*`. | `ntfs-core.md`, `ntfs-runtime.md` |
| **B+ Tree Index (`$I30`)** | `include/ntfs/index.h` | Generic NTFS index engine (`$INDEX_ROOT`, `$INDEX_ALLOCATION`, `$BITMAP`) + `$I30` directory lookup, readdir cursor, insert, node split, delete, node merge/rebalance, per-directory case sensitivity, hard-link count management. | `ntfs-core.md` |
| **Cluster Allocator** | `include/ntfs/alloc.h` | `$Bitmap` extent-tree allocator, `NtfsMftZoneReservation` (default 12.5%), locality/best-fit contiguous run allocation, `$MFT` expansion & `$MFT` `$BITMAP`, `$BadClus` exclusion. | `ntfs-runtime.md` |
| **Journaling (`$LogFile`)** | `include/ntfs/journal.h` | LFS v1.1 & v2.0 `RSTR` dual restart pages & `RCRD` log pages, Analysis/Redo/Undo dirty-volume recovery, runtime metadata transaction logging & checkpointing, clean-unmount protocol, `$Volume` dirty bit. | `ntfs-runtime.md`, `chkdsk-spec.md` |
| **Compression** | `include/ntfs/compress.h` | Native NTFS LZNT1 compression/decompression (16-cluster compression unit, 4 KiB chunks, sparse chunks, partial overwrite) + WOF (`IO_REPARSE_TAG_WOF` / `WofCompressedData`) XPRESS4K/8K/16K/LZX read & decompress-on-write. | `ntfs-runtime.md` |
| **Security (`$Secure`)** | `include/ntfs/security.h` | `$SDS`/`$SDH`/`$SII` hash & index lookup/insert, Windows Security Descriptor parsing/generation, POSIX mode/UID/GID mapping & ACL inheritance. | `ntfs-core.md`, `chkdsk-spec.md` |
| **Reparse Points** | `include/ntfs/reparse.h` | Reparse tag decode/encode: symlinks, mount points/junctions, WSL (`LX_SYMLINK`, `FIFO`, `AF_UNIX`, `CHR`, `BLK`), WOF, cloud tags. | `ntfs-core.md` |
| **Extend Metadata** | `include/ntfs/extend.h` | `$Extend\$UsnJrnl` (`$Max`, `$J`), `$ObjId`, `$Reparse`, `$Quota` maintenance and validation helpers. | `ntfs-core.md`, `chkdsk-spec.md` |
| **Cache Layer** | `include/ntfs/cache.h` | Lock-striped / RW-locked LRU caches: MFT record cache, MCB/runlist extent cache, `$I30` index block cache, block cache with read-ahead & dirty write-back coalescing. | `ntfs-runtime.md` |
| **Volume & High-Level Ops** | `include/ntfs/volume.h`, `ops.h` | `ntfs_volume_t` open/mount/sync/unmount, mount configuration struct (`ntfs_mount_opts_t` with Windows defaults), high-level file/dir/xattr/link/rename/truncate/fallocate operations. | `ntfs-core.md`, `ntfs-runtime.md` |

### 4.2 `ntfs-fuse` FUSE3 Low-Level Driver (`src/ntfs-fuse/`)
Links against `libntfs.a` and `libfuse3` (`-lfuse3 -lpthread`).

- **`fuse_opts.c`**: Parses standard FUSE options plus NTFS mount switches (aligned with `docs/spec/ntfs-core.md` §5.3 & §6.2). **Windows defaults** are active unless explicitly overridden via `-o`:
  - `ro` / `rw` (default: `rw`; auto-fallback or refuse on dirty volume unless `recover` is enabled)
  - `recover` / `norecover` (default: `recover` — replays `$LogFile` before mount)
  - `8dot3=off|on|volume` (default: `volume` / `off` on modern volumes, matching Windows `NtfsDisable8dot3NameCreation=2`)
  - `lastaccess=win|noatime|relatime|strictatime` (default: `win`, matching Windows `NtfsDisableLastAccessUpdate=0x80000002`)
  - `case_sensitive=windows|always|never` (default: `windows` — case-insensitive globally, case-sensitive inside directories with `FILE_CS_FLAG_CASE_SENSITIVE_DIR` at `$STANDARD_INFORMATION` offset `0x28`)
  - `compression=on|off` (default: `on` — honors `FILE_ATTRIBUTE_COMPRESSED` and WOF)
  - `sparse=on|off` (default: `on`)
  - `streams=xattr|windows|none` (default: `xattr` — exposes ADS via `user.ntfs.stream.<name>` / `ntfs.streams.list`)
  - `windows_names` / `posix_names` (default: `windows_names` — enforces Windows forbidden chars/names unless `posix_names` is selected)
  - `permissions=wsl|acl|default`, `uid=N`, `gid=N`, `fmask=OCT`, `dmask=OCT`
  - `writeback=on|off` (default: `on`), `splice=on|off` (default: `on`), `max_write=N`, `debug`
- **`fuse_inode.c`**: Thread-safe hash table mapping `fuse_ino_t` (`FUSE_ROOT_ID = 1` -> MFT #5) to `(mft_no, seq_no, lookup_refcount)`, open file handle table (`ntfs_fh_t`), and per-inode RW locks for parallel reads/dirops.
- **`fuse_ops.c`**: Complete `struct fuse_lowlevel_ops` implementation with `FUSE_CAP_ASYNC_READ`, `FUSE_CAP_WRITEBACK_CACHE`, `FUSE_CAP_SPLICE_READ`, `FUSE_CAP_SPLICE_WRITE`, `FUSE_CAP_PARALLEL_DIROPS`, `FUSE_CAP_CACHE_SYMLINKS`, `FUSE_CAP_POSIX_LOCKS`, `readdirplus` batching, and `fsync`/`flush` wired to `$LogFile` commit.
- **`main.c`**: Signal-safe lifecycle (`SIGINT`/`SIGTERM` -> clean FUSE unmount -> flush dirty caches -> `$LogFile` checkpoint -> clear `$Volume` dirty bit -> close device).

### 4.3 `ntfs-chkdsk` Linux-Compatible Repair Utility (`src/ntfs-chkdsk/`)
Links against `libntfs.a` only (zero FUSE dependency).

- **`cli.c`**: Parses both Windows-style (`/F`, `/R`, `/X`, `/V`, `/I[:n]`, `/C`, `/L[:size]`, `/B`, `/scan`, `/forceofflinefix`, `/perf`, `/spotfix`, `/sdcleanup`, `/offlinescanandfix`, `/freeorphanedchains`, `/markclean`) and Linux-style (`-f`, `-r`, `-x`, `-v`, `-i`, `-c`, `-l [size]`, `-b`, `--dry-run`, `--undo-log=<path>`, `--json`) flags, enforces mutual exclusions (including rejecting FAT-only `/freeorphanedchains` and `/markclean` on NTFS with exit code `3`) and **strict read-only mode unless `/F` (or `/R`/`/B` implying `/F`) is given**, and returns Windows-compatible exit codes per `docs/spec/chkdsk-spec.md` §1.4 (`0` = clean, `1` = errors found & fixed, `2` = minor cleanup performed/skipped, `3` = could not check, unfixable errors, or errors found in read-only mode without `/F`).
- **`undo.c`**: Optional copy-on-write sector undo log (`--undo-log`) enabling atomic rollback of any repair session.
- **`preflight.c`**: `$Boot` validation & backup boot sector recovery, `$MFT`/`$MFTMirr` check & sync, `$LogFile` inspection & replay/reset, `$AttrDef` & `$UpCase` validation.
- **`stage1.c`**: Basic file system structure — FRS headers, USA fixups, attribute ordering, `$ATTRIBUTE_LIST`, data run bounds, cross-linked cluster detection & safe resolution (duplicating shared clusters into free space where possible rather than silently discarding data), orphan extension FRS handling, size invariants.
- **`stage2.c`**: File name linkage — `$I30` B+ tree structural & `$UpCase` sort-order verification/rebuild, `$FILE_NAME` <-> parent bi-directional consistency, cycle detection & breaking, duplicated info sync, orphan recovery into `\found.XXX\fileNNNN.chk`, `/I` and `/C` skip semantics.
- **`stage3.c`**: Security descriptors — `$Secure` (`$SDS`, `$SDH`, `$SII`) verification, index rebuild, `/sdcleanup` unused SD garbage collection, default SD assignment.
- **`stage45.c`**: Bad clusters & free space — `/R` and `/B` surface scan, `$BadClus` (`$Bad`) updates & readable data relocation, `$Bitmap` and `$MFT` `$BITMAP` exact reconstruction, `$UsnJrnl`/`$ObjId`/`$Reparse`/`$Quota` repair, `$Volume` dirty bit clear, `$LogFile` reset/resize (`/L[:size]`).
- **`report.c`**: Progress reporting matching Windows `chkdsk` stages plus optional JSON summary.

---

## 5. Repository Directory Layout & Phase 2 Parallel Ownership

```
H:\NTFS-FUSE2\
├── ARCHITECTURE.md              # (env-arch) This document
├── .gitignore                   # (env-arch)
├── CMakeLists.txt               # Top-level CMake build (libntfs, ntfs-fuse, ntfs-chkdsk, tests)
├── scripts/
│   ├── build.sh                 # Zero-dep GCC fallback & CMake wrapper for WSL2
│   └── setup-wsl-deps.sh        # Installs libfuse3-dev, cmake, ninja-build, pkg-config, ntfs-3g, gdb, valgrind
├── docs/
│   └── spec/                    # Phase 1 clean-room specifications (READ-ONLY in Phase 2)
│       ├── ntfs-core.md         # (re-ntfs-core)
│       ├── ntfs-runtime.md      # (re-ntfs-journal)
│       └── chkdsk-spec.md       # (re-chkdsk)
├── include/
│   └── ntfs/                    # Public C17 headers (contract across all modules)
│       ├── types.h              # On-disk constants, structs, flags
│       ├── err.h                # ntfs_err_t codes & strerror
│       ├── endian.h             # Explicit LE helpers & checked math
│       ├── io.h                 # Block I/O vtable, POSIX/mem/fault backends
│       ├── usa.h                # Multi-sector USA fixups
│       ├── boot.h               # $Boot BPB & geometry
│       ├── name.h               # UTF-16LE/UTF-8, $UpCase, 8.3 names
│       ├── mft.h                # MFT records & $MFTMirr
│       ├── runlist.h            # Mapping pairs / data runs
│       ├── attr.h               # Attributes, $ATTRIBUTE_LIST, ADS, EA
│       ├── index.h              # B+ tree ($I30) & directory ops
│       ├── alloc.h              # $Bitmap allocator & MFT zone
│       ├── journal.h            # $LogFile LFS replay/write/checkpoint
│       ├── compress.h           # LZNT1 & WOF (XPRESS/LZX)
│       ├── security.h           # $Secure ($SDS/$SDH/$SII) & POSIX mapping
│       ├── reparse.h            # Reparse points (symlinks/WSL/WOF)
│       ├── extend.h             # $UsnJrnl, $ObjId, $Reparse, $Quota
│       ├── cache.h              # MFT/MCB/Index/Block LRU caches
│       ├── volume.h             # ntfs_volume_t & mount options
│       └── ops.h                # High-level VFS-ready operations
├── src/
│   ├── libntfs/                 # Static library: libntfs.a
│   │   ├── err.c
│   │   ├── io.c
│   │   ├── usa.c
│   │   ├── boot.c
│   │   ├── name.c
│   │   ├── mft.c
│   │   ├── runlist.c
│   │   ├── attr.c
│   │   ├── index.c
│   │   ├── security.c
│   │   ├── reparse.c
│   │   ├── extend.c
│   │   ├── alloc.c
│   │   ├── journal.c
│   │   ├── compress.c
│   │   ├── cache.c
│   │   ├── volume.c
│   │   └── ops.c
│   ├── ntfs-fuse/               # FUSE3 low-level driver executable
│   │   ├── fuse_opts.h / fuse_opts.c
│   │   ├── fuse_inode.h / fuse_inode.c
│   │   ├── fuse_ops.h / fuse_ops.c
│   │   └── main.c
│   └── ntfs-chkdsk/             # Linux-compatible chkdsk executable
│       ├── chkdsk.h
│       ├── cli.c
│       ├── undo.c
│       ├── preflight.c
│       ├── stage1.c
│       ├── stage2.c
│       ├── stage3.c
│       ├── stage45.c
│       ├── report.c
│       └── main.c
└── tests/
    ├── common/                  # Shared test harness, NTFS image builder, fault injector
    │   ├── test_harness.h
    │   ├── test_img.h / test_img.c
    │   └── fault_io.h / fault_io.c
    ├── unit/                    # Pure C17 unit tests (one file per module)
    ├── chkdsk/                  # Corruption injection & repair verification tests
    ├── interop/                 # Windows / mkntfs image bidirectional interop tests
    ├── fuse/                    # Live WSL2 /dev/fuse mount & POSIX test scripts
    └── bench/                   # Throughput, metadata latency, compression benchmarks
```

### Phase 2 Parallel Worker Ownership Boundaries (Zero File Collisions)
To maximize parallel throughput in Phase 2 without merge conflicts, workers own disjoint file sets and integrate strictly through frozen headers in `include/ntfs/`:

| Phase 2 Worker | Owned Directories / Files | Dependencies |
| --- | --- | --- |
| **Worker A: `libntfs-core`** | `CMakeLists.txt`, `scripts/*`, `include/ntfs/{types,err,endian,io,usa,boot,name,mft,runlist,attr,index,security,reparse,extend}.h`, `src/libntfs/{err,io,usa,boot,name,mft,runlist,attr,index,security,reparse,extend}.c` | `docs/spec/ntfs-core.md` |
| **Worker B: `libntfs-runtime`** | `include/ntfs/{alloc,journal,compress,cache,volume,ops}.h`, `src/libntfs/{alloc,journal,compress,cache,volume,ops}.c` | `docs/spec/ntfs-runtime.md` + Worker A headers |
| **Worker C: `ntfs-fuse`** | `src/ntfs-fuse/*` | `include/ntfs/{volume,ops,reparse,security,err}.h` + `libfuse3` |
| **Worker D: `ntfs-chkdsk`** | `src/ntfs-chkdsk/*` | `docs/spec/chkdsk-spec.md` + `include/ntfs/*.h` |
| **Worker E: `test-suite`** | `tests/*` | Public headers + compiled binaries |

> **Integration Rule**: Before Workers B/C/D begin coding against `libntfs`, Worker A (or a brief Phase 2a header-freeze step) commits the `include/ntfs/*.h` interface contracts so all downstream workers compile cleanly in parallel.

---

## 6. Build & Test Workflow (WSL2 Linux)

All compilation, sanitizer runs, FUSE3 mounts, and tests execute inside WSL2 Ubuntu against `/mnt/h/NTFS-FUSE2` (with build artifacts placed in `/tmp/ntfs-fuse2-build` or `build/` for fast Linux ext4 I/O).

### 6.1 One-Time WSL2 Dependency Setup
```bash
# Run from Windows PowerShell or WSL:
wsl -u root -- bash -lc "apt-get update && apt-get install -y libfuse3-dev cmake ninja-build pkg-config make ntfs-3g gdb valgrind"
```

### 6.2 Standard CMake + Ninja Build (Debug+Sanitizers & Release)
```bash
# Debug build with ASan + UBSan (default for development & CI)
wsl -- bash -lc '
  cmake -S /mnt/h/NTFS-FUSE2 -B /tmp/ntfs-fuse2-debug -G Ninja \
    -DCMAKE_BUILD_TYPE=Debug \
    -DNTFS_ENABLE_ASAN=ON \
    -DNTFS_ENABLE_UBSAN=ON
  cmake --build /tmp/ntfs-fuse2-debug -j
  ctest --test-dir /tmp/ntfs-fuse2-debug --output-on-failure
'

# Release build (LTO + -O3 for performance benchmarks)
wsl -- bash -lc '
  cmake -S /mnt/h/NTFS-FUSE2 -B /tmp/ntfs-fuse2-release -G Ninja \
    -DCMAKE_BUILD_TYPE=Release
  cmake --build /tmp/ntfs-fuse2-release -j
'
```

### 6.3 Zero-Dependency Fallback Build (Pre-`apt` / Minimal WSL)
If `cmake`/`libfuse3-dev` are not yet installed, `scripts/build.sh` compiles `libntfs.a`, `ntfs-chkdsk`, and all unit/chkdsk tests directly with `gcc -std=c17`, and automatically enables `ntfs-fuse` when `pkg-config --exists fuse3` succeeds.

### 6.4 Test Tiers & Verification Gates
1. **Tier 1 — Unit Tests (`ctest -L unit`)**: Runs under ASan + UBSan + GCC `-fanalyzer`. Covers USA fixups, BPB parsing, MFT/extension records, mapping pairs, `$I30` B+ tree split/merge/rebalance, `$UpCase` collation, LZNT1 & WOF decompression/compression, `$LogFile` Analysis/Redo/Undo, `$Secure` hashing, and reparse points.
2. **Tier 2 — Crash & Corruption Recovery (`ctest -L chkdsk`)**: Uses `fault_io` to inject torn writes, power loss mid-operation, cross-linked clusters, directory cycles, orphan files, corrupt `$I30`, broken `$Secure`, bitmap drift, and dirty `$LogFile`. Verifies:
   - Read-only mode (no `/F`) makes **zero byte modifications** (SHA-256 identical).
   - Repair mode (`/F`, `/R`, `/B`, `/sdcleanup`, `/L`) produces a 100% consistent volume with zero silent data loss and proper `\found.XXX` recovery.
3. **Tier 3 — Live FUSE3 Integration (`tests/fuse/run_fuse_tests.sh`)**: Mounts loopback NTFS images via `ntfs-fuse` on `/dev/fuse` using `fusermount3`, runs POSIX file/dir/symlink/hardlink/xattr-ADS/sparse/compressed/concurrent-IO suites, unmounts cleanly, and verifies the resulting image with `ntfs-chkdsk` (and Windows `chkdsk.exe` when cross-checked on host).
4. **Tier 4 — Performance Benchmarks (`tests/bench/`)**: Measures sequential read/write (MB/s), random 4K IOPS, directory enumeration (`readdirplus` on 10,000+ entries), and LZNT1/WOF read throughput against baseline targets.
