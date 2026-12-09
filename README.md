# NTFS-FUSE2

A clean-room, high-performance **Linux NTFS 3.1 FUSE3 low-level driver (`ntfs-fuse`)**, shared C17 core library (**`libntfs`**), and **Linux-compatible Windows `chkdsk` repair utility (`ntfs-chkdsk`)**.

## Overview

NTFS-FUSE2 is engineered from scratch in strict ISO C17 (`-std=c17 -Wall -Wextra -Werror -Wpedantic`) against original clean-room specifications in [`docs/spec/`](docs/spec/) to achieve Windows 11 24H2 NTFS 3.1 compatibility, crash safety, and high throughput on Linux.

### Components
- **`libntfs` (`src/libntfs/`, `include/ntfs/`)**: Zero-FUSE-dependency C17 core library implementing:
  - Block I/O (`POSIX`, in-memory, copy-on-write overlay, and fault-injection backends)
  - Multi-sector 512B-stride USA fixups (`FILE`, `INDX`, `RSTR`, `RCRD`) and `$Boot` + backup boot sector recovery
  - Master File Table (`$MFT`, `$MFTMirr` sync, base/extension FRS, sequence numbers)
  - All 16 NTFS attribute types, `$ATTRIBUTE_LIST`, signed mapping pairs / sparse runs, Alternate Data Streams (ADS), and Valid Data Length (`initialized_size`) anti-leak zeroing
  - Directory `$I30` B+ tree (`$UpCase` collation + POSIX tie-break, split/delete/rebalance, per-directory `FILE_CS_FLAG_CASE_SENSITIVE_DIR`) and view indexes (`$SDH`, `$SII`, `$O`, `$Q`, `$R`)
  - `$Bitmap` binned free-run allocator with `NtfsMftZoneReservation` (12.5% default + dynamic shrink), `$MFT` expansion, and `$BadClus`
  - `$LogFile` (LFS v1.1 & v2.0) 3-pass ARIES recovery (Analysis/Redo/Undo), runtime WAL, periodic checkpoints, and clean-unmount protocol (`RESTART_VOLUME_IS_CLEAN`)
  - Native NTFS LZNT1 compression/decompression + Windows Overlay Filter (WOF / CompactOS `XPRESS4K`/`8K`/`16K`/`LZX`) read & crash-safe decompress-on-write
  - `$Secure` (`$SDS` 256 KiB mirrored stream, `$SDH`, `$SII`), WSL POSIX EAs (`$LXUID`/`$LXGID`/`$LXMOD`/`$LXDEV`), Win32/WSL reparse points, and `$Extend` (`$UsnJrnl`, `$ObjId`, `$Quota`, `$Reparse`)
  - Sharded RW-locked metadata LRU caches
- **`ntfs-fuse` (`src/ntfs-fuse/`)**: Multi-threaded `libfuse3` low-level driver with Windows 11 24H2 defaults, `-o` mount switches, `FUSE_CAP_WRITEBACK_CACHE`, `FUSE_CAP_ASYNC_READ`, `FUSE_CAP_SPLICE_*`, `FUSE_CAP_PARALLEL_DIROPS`, and `readdirplus`.
- **`ntfs-chkdsk` (`src/ntfs-chkdsk/`)**: Full 5-stage NTFS verification & repair utility matching Windows `chkdsk.exe` switches, exit codes (`0`–`3`), strict read-only dry-run default (`O_RDONLY`), copy-on-resolve cross-linked cluster recovery, two-phase orphan recovery (`\found.XXX`), and copy-on-write `--undo-log` / `--rollback`.

### Documentation
- [`ARCHITECTURE.md`](ARCHITECTURE.md) — Environment baseline, language & safety standards, module boundaries, and build workflow.
- [`docs/spec/ntfs-core.md`](docs/spec/ntfs-core.md) — Clean-room NTFS 3.1 on-disk format, `$I30` B+ trees, `$Secure`, reparse points, Windows defaults & FUSE switches.
- [`docs/spec/ntfs-runtime.md`](docs/spec/ntfs-runtime.md) — `$LogFile` (LFS 1.1/2.0) ARIES recovery & WAL, `$Bitmap`/MFT zone allocation, LZNT1 & WOF compression, caching & FUSE3 tuning.
- [`docs/spec/chkdsk-spec.md`](docs/spec/chkdsk-spec.md) — `ntfs-chkdsk` CLI switch matrix, mutual exclusions, exit codes, Stages 1–5 repair pipeline, and data-loss prevention guarantees.

---

## Building (Linux / WSL2)

### Prerequisites (Ubuntu / Debian)
```bash
sudo apt-get update
sudo apt-get install -y gcc libfuse3-dev cmake ninja-build pkg-config ntfs-3g
```

### Debug Build (ASan + UBSan)
```bash
cmake -S . -B /tmp/ntfs-fuse2-debug -G Ninja \
  -DCMAKE_BUILD_TYPE=Debug \
  -DNTFS_ENABLE_ASAN=ON \
  -DNTFS_ENABLE_UBSAN=ON
cmake --build /tmp/ntfs-fuse2-debug -j
```

### Release Build (`-O3`)
```bash
cmake -S . -B /tmp/ntfs-fuse2-release -G Ninja \
  -DCMAKE_BUILD_TYPE=Release
cmake --build /tmp/ntfs-fuse2-release -j
```

CMake presets (`cmake --preset debug` / `cmake --preset release`) are also provided in [`CMakePresets.json`](CMakePresets.json).

### Installing (`mount.ntfs-fuse` & `fsck.ntfs` helpers)
```bash
sudo cmake --install /tmp/ntfs-fuse2-release --prefix /usr
```
This installs:
- `/usr/bin/ntfs-fuse` and `/usr/bin/ntfs-chkdsk`
- `/usr/sbin/mount.ntfs-fuse -> ../bin/ntfs-fuse` (enables `ntfs-fuse` in `/etc/fstab` and `mount -t ntfs-fuse`)
- `/usr/sbin/fsck.ntfs -> ../bin/ntfs-chkdsk` (enables `/etc/fstab` pass-column checking via `fsck`)

Pass `-DNTFS_INSTALL_MOUNT_NTFS=ON` at configure time to also install `/usr/sbin/mount.ntfs -> ../bin/ntfs-fuse`.

---

## Usage

### `ntfs-fuse` (FUSE3 Driver)
```bash
ntfs-fuse <device-or-image> <mountpoint> [-o option1,option2,...]
fusermount3 -u <mountpoint>
```

**Windows-Compatible Defaults & Mount Switches (`-o`):**
| Switch | Default | Values / Description |
| --- | --- | --- |
| `ro` / `rw` | `rw` | Read-only or read-write mount |
| `recover` / `norecover` | `recover` | Replay dirty `$LogFile` before mount |
| `case_sensitive` | `windows` | `windows` (per-dir `FILE_CS_FLAG_CASE_SENSITIVE_DIR`), `always`, `never` |
| `lastaccess` | `win` | `win` (1-hour lazy update), `noatime`, `relatime`, `strictatime` |
| `8dot3` | `off` | `off`, `on`, `volume` |
| `windows_names` / `posix_names` | `windows_names` | Enforce Win32 filename rules vs POSIX namespace |
| `compression` | `on` | `on` / `off` (LZNT1 + WOF support) |
| `sparse` | `on` | `on` / `off` |
| `streams` | `xattr` | `xattr` (`user.ntfs.stream.*`), `windows`, `none` |
| `permissions` | `default` | `permissions` (shorthand for `wsl`), `permissions=default\|wsl\|acl` (`default`: `uid`/`gid`/`fmask`/`dmask`; `wsl`: `$LX*` EAs; `acl`: `$Secure` DACL) |
| `force_exec` | `on` | `on` (default: always enforces `+x` / `0111` on regular files & directories across all permission modes so Linux/WINE executables can launch), `off` / `noforce_exec` |
| `umask` / `fmask` / `dmask` | `0022` | Octal permission masks (`umask` sets both `fmask` and `dmask`) |
| `mft_zone` | `1` | `1` (12.5%), `2` (25%), `3` (37.5%), `4` (50%) |
| `writeback` / `splice` | `on` / `on` | Toggle FUSE3 writeback cache and zero-copy splice (`sync` disables writeback) |
| `max_write` | `1048576` | Max FUSE write payload size (bytes) |

### `/etc/fstab` Integration

`ntfs-fuse` supports standard Linux `mount(8)` / `/etc/fstab` flags (`-n`, `-v`, `defaults`, `auto`/`noauto`, `nofail`, `user`/`users`, `_netdev`, `umask=`, `x-systemd.*`, `x-gvfs-*`, `UUID=`/`LABEL=`/`PARTUUID=`/`PARTLABEL=`), automatically daemonizes unless `-f` is passed, and automatically enables `allow_other` on root-run `mount.ntfs-fuse` mounts (disable with `noallow_other`).

**1. Using `mount.ntfs-fuse` (`ntfs-fuse` filesystem type) with boot-time `fsck.ntfs` check (pass column `2`):**
```fstab
UUID=01D9A1B2C3D4E5F6  /mnt/windows  ntfs-fuse  defaults,nofail,x-systemd.automount,uid=1000,gid=1000,umask=0022,permissions=wsl,8dot3=off,case_sensitive=windows,force_exec=on  0  2
```

**2. Using `mount.fuse3` (`fuse.ntfs-fuse` filesystem type):**
```fstab
UUID=01D9A1B2C3D4E5F6  /mnt/windows  fuse.ntfs-fuse  defaults,nofail,uid=1000,gid=1000,umask=0022,permissions=wsl,force_exec=on,allow_other  0  0
```

**3. Boot-time `fsck.ntfs` (column 6 pass field):**
With `/usr/sbin/fsck.ntfs -> ../bin/ntfs-chkdsk` installed, setting the 6th `/etc/fstab` column to `2` lets `fsck(8)` / `systemd-fsck` invoke `ntfs-chkdsk` with standard Linux `fsck` flags (`-a`, `-p`, `-y`, `-n`, `-T`, `-C`).

### `ntfs-chkdsk` (NTFS Verification & Repair)
```bash
# Strictly read-only dry-run (default — opens device O_RDONLY)
ntfs-chkdsk <device-or-image>

# Repair with copy-on-write rollback safety
ntfs-chkdsk <device-or-image> /F --undo-log=/tmp/repair.undo

# Roll back a repair session bit-for-bit
ntfs-chkdsk <device-or-image> --rollback=/tmp/repair.undo
```

- **Windows & Linux Switches**: `/F` (`-f`, `--fix`), `/R` (`-r`, `--recover`), `/X` (`-x`, `--force-dismount`), `/V` (`-v`, `--verbose`), `/I[:0..50]` (`-i`, `--quick-index`), `/C` (`-c`, `--skip-cycles`), `/L[:size]` (`-l`, `--log-size`), `/B` (`-b`, `--recheck-bad`), `/scan`, `/forceofflinefix`, `/perf`, `/spotfix`, `/sdcleanup`, `/offlinescanandfix`, `--dry-run`, `--undo-log=<path>`, `--rollback=<path>`, `--json`. (FAT-only `/freeorphanedchains` and `/markclean` are rejected on NTFS with exit code `3`.)
- **Exit Codes**:
  - `0` — Volume is clean (no errors found).
  - `1` — Errors found and fixed (requires `/F`).
  - `2` — Minor cleanup performed or skipped.
  - `3` — Could not check, unfixable errors, invalid CLI arguments, or errors found in read-only mode without `/F`.

---

## Testing & Benchmarks

### Run the Full 4-Tier Test Suite
```bash
ctest --test-dir /tmp/ntfs-fuse2-debug --output-on-failure
```
Covers:
1. **Unit tests**: `unit.foundation`, `unit.core`, `unit.index_sec`, `unit.runtime`
2. **Chkdsk E2E corruption & repair**: `chkdsk.e2e` (51 checks including RO SHA-256 invariance, cross-linked cluster preservation, directory cycles, orphans -> `\found.000`, `$Secure`, and `--undo-log`/`--rollback`)
3. **Live FUSE3 integration**: `fuse.live` (16 live `/dev/fuse` checks + post-unmount `ntfs-chkdsk` verification)
4. **Interop**: `interop.ntfs3g` (bidirectional `mkntfs` + `ntfs-fuse` + `ntfs-chkdsk` + `ntfsinfo`)

### Run Release Performance Benchmarks
```bash
bash tests/bench/bench_ntfs.sh /tmp/ntfs-fuse2-release
```
Measures LZNT1 compression/decompression throughput, sequential read/write MB/s, random 4K IOPS, and 1,000-file metadata (`create`, `stat`, `readdir`, `unlink`) latency over live FUSE3.
