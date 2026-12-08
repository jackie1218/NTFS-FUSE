# NTFS Chkdsk (`ntfs-chkdsk`) Clean-Room Engineering Specification

**Target Component:** `ntfs-chkdsk` (Linux-compatible NTFS verification and repair utility)  
**Scope:** Complete behavioral, algorithmic, CLI, and crash-safety specification achieving functional parity with Windows `chkdsk.exe` / `untfs.dll` on NTFS v3.1 volumes with zero additional risk of data loss.  
**Clean-Room Notice:** This is an original engineering specification derived from behavioral analysis and NTFS on-disk invariants. No proprietary source code, disassembly, or copyrighted material is included.

---

## 1. CLI Interface, Switches, Mutual Exclusions & Exit Codes

`ntfs-chkdsk` MUST support both **Linux-style POSIX/GNU flags** (primary interface) and **Windows-style `/SWITCH` flags** (compatibility mode, case-insensitive) so administrators and scripts can invoke it identically across environments.

### 1.1 Synopsis

```text
ntfs-chkdsk <device-or-image> [OPTIONS]
ntfs-chkdsk <device-or-image> [/F] [/V] [/R] [/X] [/I[:passes]] [/C] [/L[:size]]
            [/B] [/scan] [/forceofflinefix] [/perf] [/spotfix] [/sdcleanup]
            [/offlinescanandfix]
```

### 1.2 Complete Switch Matrix & Defaults

**Default Mode (no repair flags):** Strictly **read-only dry-run**. The target block device or image file MUST be opened with `O_RDONLY` at the OS level so that accidental writes are physically impossible without `/F` (`-f` / `--fix`) or a flag that implies it.

| Windows Switch | Linux Equivalent(s) | Default | Implies | NTFS Valid? | Semantics |
| :--- | :--- | :--- | :--- | :--- | :--- |
| *(none)* | `--dry-run`, `-n` | **Yes** | — | Yes | Read-only check; reports detected corruption without modifying disk. |
| `/F` | `-f`, `--fix` | No | — | Yes | Enables repair mode (`O_RDWR`). Fixes detected structural, index, security, and bitmap errors. |
| `/V` | `-v`, `--verbose` | No | — | Yes | Displays cleanup and detailed diagnostic messages (on NTFS, prints minor-inconsistency and cleanup actions rather than every filename). |
| `/R` | `-r`, `--recover` | No | `/F` (unless `/scan` is set) | Yes | Runs Stages 4 & 5: locates bad sectors in user data and free space, recovers readable sectors, relocates affected clusters, and records bad clusters in `$BadClus`. |
| `/X` | `-x`, `--force-dismount` | No | `/F` | Yes | Requests unmount/exclusive lock of the volume before checking (on Linux: checks `/proc/mounts`, optionally unmounts if permitted or refuses if busy). |
| `/I` | `-i`, `--quick-index` | No | — | Yes | Performs a less vigorous Stage 2 index check (skips cross-checking `$FILE_NAME` duplicated info and full index-to-FRS linkage verification to reduce runtime). |
| `/I:<passes>` | `--index-passes=<N>` | `0` (auto) | — | Yes | Splits Stage 2 index verification into `N` memory-bounded passes. Valid integer range: **`0` to `50`** inclusive (`0` = automatic). |
| `/C` | `-c`, `--skip-cycles` | No | — | Yes | Skips directory cycle detection in Stage 2. |
| `/L` | `-l`, `--log-size` | No | — | Yes | Without `:size`, displays current `$LogFile` size (in KiB) and the volume's computed default size, then exits without modifying the volume. |
| `/L:<size>` | `--log-size=<KiB>` | — | — | Yes | Resizes `$LogFile` to `<size>` KiB (must be used with `/F` to modify). Valid range: **`1` to `4,194,303` KiB** (`0x003FFFFF` KiB, ~4 GiB − 1 KiB); values below the minimum supported NTFS log size (2048 KiB) are rejected or clamped per §2.4. |
| `/B` | `-b`, `--recheck-bad` | No | `/R`, `/F` | Yes | Clears existing entries in `$BadClus:$Bad` and re-evaluates all clusters (allocated and free) during Stages 4 & 5. |
| `/scan` | `--scan` | No | — | Yes | Runs an online-style read-only scan (on Linux: against a read-only device or LVM/DM snapshot), logging detected defects to `$Extend\$RmMetadata\$Repair:$Corrupt` if writeback is supported, or reporting defects for `/spotfix`. |
| `/forceofflinefix` | `--force-offline-fix` | No | — | Yes | Valid **only with `/scan`**. Bypasses online self-healing and queues all detected defects for offline `/spotfix`. |
| `/perf` | `--perf` | No | — | Yes | Valid **only with `/scan`**. Uses maximum available system RAM and worker threads instead of throttling I/O and memory. |
| `/spotfix` | `--spotfix` | No | `/F` | Yes | Offline targeted repair: reads queued corruption records from `$Extend\$RmMetadata\$Repair:$Corrupt` and repairs only those items, avoiding a full-volume scan unless `ForceFullChkdsk` is set. |
| `/sdcleanup` | `--sdcleanup` | No | `/F` | Yes | Garbage-collects unreferenced security descriptors in `$Secure` (`$SDS`, `$SDH`, `$SII`) and compacts `$SDS`. |
| `/offlinescanandfix` | `--offline-scan-and-fix` | No | `/F`, `/X` | Yes | Forces a full offline scan and repair (bypassing `/scan` / `/spotfix` shortcuts). |
| `/verify` | `--verify-only` | No | — | Yes | Verifies queued potential corruptions in `$Repair:$Verify` in read-only mode without performing a full scan. |
| `/nologs` | `--no-logs` | No | — | Yes | Suppresses writing chkdsk event/report logs. |
| `/freeorphanedchains` | — | No | — | **No** | FAT/FAT32/exFAT only. MUST be rejected on NTFS with exit code `3`. |
| `/markclean` | — | No | — | **No** | FAT/FAT32/exFAT only. MUST be rejected on NTFS with exit code `3`. |
| *(Linux ext)* | `--undo-log=<file>` | None | — | Yes | Linux safety extension: records pre-images of all modified clusters/sectors into a rollback journal before writing (see §4.4). |
| *(Linux ext)* | `--replay-log` / `--no-replay-log` | Auto | — | Yes | Controls whether dirty `$LogFile` replay runs before Stage 1 (default: replay if valid & repair mode or in-memory overlay in dry-run). |
| *(Linux ext)* | `--json` | No | — | Yes | Emits machine-readable JSON diagnostics in addition to or instead of human-readable progress output. |

### 1.3 Mutual Exclusion & Validation Rules

`ntfs-chkdsk` MUST validate all CLI arguments before touching the device and exit with code **`3`** on any violation:

1. `/F` and `/MARKCLEAN` are mutually exclusive.
2. Bare `/L` (without `:size`) MUST NOT be combined with `/F` (only `/L:<size>` may be used with `/F`).
3. `/L:<size>` MUST satisfy `1 <= size <= 4194303` (KiB). Values `<= 0` or `> 0x3FFFFF` are rejected.
4. `/I` and `/I:<passes>` MUST NOT be specified together.
5. `/I:<passes>` MUST satisfy `0 <= passes <= 50`.
6. `/scan` and `/spotfix` are mutually exclusive.
7. `/verify` is mutually exclusive with `/F`, `/scan`, and `/spotfix`.
8. `/perf` is valid **only** when `/scan` is also specified.
9. `/forceofflinefix` is valid **only** when `/scan` is also specified.
10. `/sdcleanup` MUST NOT be combined with `/R`, `/B`, `/I` (or `/I:<passes>`), or `/C`.
11. `/freeorphanedchains` and `/markclean` are rejected on NTFS volumes.
12. On Linux, `--dry-run` (`-n`) is mutually exclusive with `-f`, `-r`, `-b`, `--spotfix`, `--sdcleanup`, and `--offline-scan-and-fix`.

### 1.4 Exit Codes

`ntfs-chkdsk` MUST return exact Windows `chkdsk.exe` exit codes:

| Exit Code | Constant Name | Meaning |
| :---: | :--- | :--- |
| **`0`** | `CHKDSK_EXIT_SUCCESS` | No errors were found on the volume. |
| **`1`** | `CHKDSK_EXIT_ERRS_FIXED` | Errors were found **and successfully fixed** (only possible when repair mode `/F` is active). |
| **`2`** | `CHKDSK_EXIT_MINOR_ERRS` | Non-corrupting disk cleanup (e.g., unused SD/index cleanup or minor inconsistency cleanup) was performed, OR cleanup was skipped because `/F` was not specified. |
| **`3`** | `CHKDSK_EXIT_COULD_NOT_CHK` | Could not check the volume (I/O error, invalid CLI arguments, locked/mounted volume, unrecoverable boot sector/MFT), errors could not be fixed, **OR errors were found in read-only mode (without `/F`)**. |

> **Important Remapping Rule:** If verification detects corruption (`status == 1`) while running in read-only mode (`fix == false`), `ntfs-chkdsk` MUST remap the exit code from `1` to **`3`** and display an indication that errors were found and cannot be fixed in read-only mode.

---

## 2. Pre-Flight & Volume Boot Verification

Before entering Stage 1, `ntfs-chkdsk` performs pre-flight checks to establish volume geometry, exclusive access, and a trustworthy view of the core NTFS metadata files (FRS 0–10).

### 2.1 Exclusive Access & Mount Safety (Linux)

- **Read-Write Mode (`/F`):**
  1. Inspect `/proc/self/mounts` (resolving symlinks and major:minor device numbers) to verify the target device is **not mounted read-write**.
  2. If mounted:
     - Without `/X`: refuse immediately with exit code `3` and an error stating the volume is mounted.
     - With `/X`: attempt `umount2(mountpoint, 0)` (never lazy-unmount a dirty RW filesystem without flushing); if unmount fails (`EBUSY`), abort with exit code `3`.
  3. Open the block device with `O_RDWR | O_EXCL | O_DIRECT` (falling back from `O_DIRECT` for regular image files) and acquire an advisory `flock(LOCK_EX | LOCK_NB)`.
- **Read-Only Mode (no `/F`):**
  1. Open the block device or image with `O_RDONLY`.
  2. If mounted read-write, emit a warning that results may show transient false positives because the live volume may change during the check (matching Windows read-only non-snapshot behavior).

### 2.2 Boot Sector (`$Boot`, FRS 7) Validation & Backup Fallback

1. **Primary Read:** Read Sector 0 (512 bytes, or logical sector size `L` up to 4096 bytes).
2. **Validation Invariants:** A boot sector is valid if and only if ALL of the following hold:
   - `oem_id == "NTFS    "` (8 bytes at offset `0x03`).
   - `bytes_per_sector` is a power of two in `{512, 1024, 2048, 4096}` and matches (or divides) the device's physical/logical sector size.
   - `sectors_per_cluster` is a power of two (`1, 2, 4, 8, 16, 32, 64, 128`) or valid negative-encoded value (for >32 KiB clusters on modern NTFS: `0xF4`..`0xFF` representing `2^(256 - val)` sectors per cluster, up to 2 MiB clusters), and `cluster_size = bytes_per_sector * sectors_per_cluster` is a power of two in `[512, 2097152]`.
   - `reserved_sectors == 0`, `fats == 0`, `root_entries == 0`, `sectors_16 == 0`, `sectors_per_fat == 0`, `sectors_32 == 0`.
   - `media_descriptor == 0xF8` (fixed disk; reject floppy media).
   - `total_sectors > 0` and `total_sectors <= device_total_sectors` (note: NTFS `total_sectors` is typically `device_sectors - 1` because the backup boot sector occupies the final sector outside the cluster space).
   - `mft_lcn > 0` and `mft_lcn < total_clusters`.
   - `mftmirr_lcn > 0` and `mftmirr_lcn < total_clusters`.
   - `clusters_per_frs` (signed `int8` at `0x40`): if `> 0`, `frs_size = clusters_per_frs * cluster_size`; if `< 0`, `frs_size = 2^(-clusters_per_frs)`. `frs_size` MUST be a power of two in `[512, 4096]` (standard NTFS v3.1 is `1024` or `4096`).
   - `clusters_per_index_block` (signed `int8` at `0x44`): decoded identically; `index_block_size` MUST be a power of two in `[512, 65536]` (standard is `4096`).
   - Boot sector end signature at bytes `[510..511]` (for 512-byte sector layout) is `0x55 0xAA`.
3. **Backup Boot Sector Fallback:**
   - If Sector 0 is unreadable or fails any invariant:
     1. Log that the primary boot sector is unreadable/corrupt and read the **backup boot sector at `device_total_sectors - 1`**.
     2. If that also fails, check the legacy NT 3.51 backup location at `device_total_sectors / 2`.
     3. If all candidates fail, abort immediately with exit code `3`.
   - If the backup boot sector is valid and repair mode (`/F`) is active:
     - Overwrite Sector 0 with the valid backup boot sector and flush.
   - Conversely, if Sector 0 is valid, read the backup boot sector at `device_total_sectors - 1`; if it differs or is corrupt, repair the backup boot sector from Sector 0 in `/F` mode.
4. **`$Boot` File (FRS 7) Consistency:**
   - Verify FRS 7 `$DATA` starts at LCN 0 (cluster 0 MUST be present in `$Boot:$DATA`) and spans at least 8192 bytes (16 sectors of 512 bytes, or 1 cluster if `cluster_size >= 8192`).

### 2.3 `$MFT` (FRS 0) vs `$MFTMirr` (FRS 1) Verification & Recovery

`$MFTMirr` stores an exact byte-for-byte copy of the first `M` File Record Segments of `$MFT`, where `M = max(4, cluster_size / frs_size)` (minimum 4 records: FRS 0 `$MFT`, FRS 1 `$MFTMirr`, FRS 2 `$LogFile`, FRS 3 `$Volume`).

1. **Locate & Read `$MFT` Record 0:**
   - Read `frs_size` bytes at `mft_lcn * cluster_size`.
   - Validate `"FILE"` magic, USA fixup array, `$STANDARD_INFORMATION`, and `$DATA` attribute (which defines the full extent list of `$MFT`).
2. **Fallback to `$MFTMirr` if Critical MFT Records (0–3) are Corrupt/Unreadable:**
   - If FRS 0–3 in `$MFT` are unreadable or fail USA/structural validation:
     - Read the mirror records at `mftmirr_lcn * cluster_size`.
     - Validate `"FILE"` magic and USA fixups on the mirror records.
     - In `/F` mode, copy the valid mirror records back to `$MFT` (and if `$MFT` clusters are unreadable on disk, relocate the bad cluster via hotfixing if possible, or abort if `$MFT` FRS 0 itself cannot be written).
     - In read-only mode, use the mirror records in memory to continue inspection and flag corruption.
3. **`$MFTMirr` Invariants (checked once `$MFT` is loaded):**
   - `$MFTMirr` (FRS 1) MUST have a **non-resident** `$DATA` attribute.
   - Its VCN 0 MUST map to a valid physical LCN (not sparse) and MUST match `boot_sector.mftmirr_lcn` (if mismatched, repair `boot_sector.mftmirr_lcn` and backup boot sector in `/F` mode).
   - Its `$DATA` attribute MUST be contiguous for at least `M * frs_size` bytes, and both `data_size` and `valid_data_length` MUST be `>= M * frs_size`.
   - Its contents MUST match FRS `0..(M-1)` of `$MFT` byte-for-byte (with USA fixups applied on disk). Any mismatch is repaired by copying the verified `$MFT` records to `$MFTMirr` (and again at the end of repair after all metadata updates complete).

### 2.4 `$LogFile` (FRS 2) Inspection, Replay & Reset Policy

1. **Pre-Flight `$LogFile` Replay Decision:**
   - Inspect `$Volume` (`$VOLUME_INFORMATION` flags) and `$LogFile` (`RSTR` restart pages at offset `0` and `page_size`).
   - **When to Replay Before Stage 1:**
     - If `$LogFile` is structurally valid (at least one valid `RSTR` page with valid USA fixup and LFS version 1.1 or 2.0) **and** the restart area indicates uncheckpointed dirty transactions (`restart_area.flags` does not have `RESTART_VOLUME_IS_CLEAN` / `0x0002`, or `last_lsn > checkpoint_lsn` with active transactions):
     - Execute the standard 3-pass LFS recovery algorithm (**Analysis -> Redo -> Undo**, as specified in `ntfs-runtime.md`):
       - In **`/F` mode**: apply Redo/Undo to disk and flush before Stage 1, so uncommitted transactions are rolled back cleanly and committed-but-unflushed metadata updates are applied — preventing `ntfs-chkdsk` from misinterpreting in-flight transactions as corruption and causing unnecessary data loss.
       - In **read-only mode (no `/F`)**: if `--replay-log` is enabled (default), apply Redo/Undo to an **in-memory copy-on-write page overlay** (never writing to disk) so read-only checks see the consistent post-recovery state, while still reporting that the volume is dirty.
   - **When to Skip Replay and Proceed Directly to Repair:**
     - If `$LogFile` is corrupt, unreadable, filled with `0xFF` (already reset), has an `$ATTRIBUTE_LIST` (invalid for `$LogFile`), or its `$DATA` attribute is missing/resident: do NOT replay; proceed to Stage 1 structural repair and reset `$LogFile` during finalization.
     - If `--no-replay-log` is explicitly passed by the user.
2. **`$LogFile` Structural Invariants:**
   - FRS 2 MUST NOT have an `$ATTRIBUTE_LIST` attribute.
   - `$DATA` MUST be non-resident and non-sparse (no bad clusters; if bad clusters exist in `$LogFile`, relocate them).
3. **`$LogFile` Default Size & Reset Formula (matching `untfs.dll`):**
   - Let $V$ be the volume size in bytes (`total_sectors * bytes_per_sector`):
     - If `total_sectors > 0xFFFFFFFF`: default size = **64 MiB** (`67,108,864` bytes).
     - Else if $V \le 400\text{ MiB}$ (`419,430,400` bytes):
       $$\text{size} = \max\left(2\text{ MiB},\ \left\lfloor \frac{V}{100} \right\rfloor\right)$$
     - Else ($V > 400\text{ MiB}$):
       $$\text{size} = \min\left(64\text{ MiB},\ 4\text{ MiB} + \left\lfloor \frac{V - 400\text{ MiB}}{800} \right\rfloor\right)$$
   - Round up to a multiple of `16 KiB` (`0x4000`) and then up to a multiple of `cluster_size`.
   - Minimum supported size: **2 MiB** (`2048` KiB). If `/L:<size>` specifies `< 2048` KiB, report that the specified log size is too small (or clamp only if explicitly documented); if `/L:<size>` exceeds available contiguous/fragmentable free space, report insufficient space and keep the existing size.
   - **Reset Procedure (at end of `/F` run):** Fill the entire `$LogFile:$DATA` stream with `0xFF` bytes (the standard NTFS uninitialized-log sentinel recognized by Windows `Ntfs.sys` and our FUSE driver, which initializes fresh `RSTR` pages on next mount).

### 2.5 `$Volume` (FRS 3), `$AttrDef` (FRS 4) & `$UpCase` (FRS 10) Validation

- **`$Volume` (FRS 3):**
  - Must contain `$VOLUME_INFORMATION` (`0x70`) with valid NTFS version (`major == 3, minor == 1` for NTFS 3.1; also accept `1.2` for legacy read/repair).
  - Read volume flags:
    - `0x0001` `VOLUME_IS_DIRTY`
    - `0x0002` `VOLUME_RESIZE_LOG_FILE`
    - `0x0004` `VOLUME_UPGRADE_ON_MOUNT`
    - `0x0008` `VOLUME_MOUNTED_ON_NT4`
    - `0x0010` `VOLUME_DELETE_USN_UNDERWAY`
    - `0x0020` `VOLUME_REPAIR_OBJECT_ID`
    - `0x4000` `VOLUME_CHKDSK_UNDERWAY` (set at start of offline repair, cleared on clean completion)
    - `0x8000` `VOLUME_MODIFIED_BY_CHKDSK` (set when repairs are written)
  - Note: If `VOLUME_IS_DIRTY` is set in read-only mode, report `"The volume is dirty."`
- **`$AttrDef` (FRS 4):**
  - Must contain a `$DATA` attribute whose length is a multiple of `160` bytes (`sizeof(ATTRIBUTE_DEFINITION_COLUMNS)`), terminated by an all-zero 160-byte entry, and matching standard NTFS 3.1 attribute definitions (type codes `0x10` through `0x100`, min/max lengths, resident/indexed flags).
  - If missing or corrupt: assume the built-in default NTFS 3.1 `$AttrDef` table in memory for validation, and overwrite `$AttrDef:$DATA` with the canonical table in `/F` mode.
- **`$UpCase` (FRS 10):**
  - Must contain a `$DATA` attribute of exact length `131,072` bytes (`65,536 * sizeof(uint16_t)`).
  - Verify contents against the canonical Windows NTFS v3.1 Unicode uppercase table (note: minor historical differences between NT4/Win2K/Win7+ Unicode revisions exist; `ntfs-chkdsk` MUST validate that the table is readable, `131,072` bytes, and structurally sane — e.g., ASCII `'a'..'z'` maps to `'A'..'Z'` — and only overwrite `$UpCase` if corrupt/unreadable/wrong length, or use the built-in canonical table in memory if unreadable in read-only mode, matching Windows read-only fallback behavior).

---

## 3. Exact Multi-Stage Verification & Repair Pipeline

`ntfs-chkdsk` executes the exact 5-stage pipeline of Windows `untfs.dll` (`NTFS_SA::VerifyAndFix`), plus post-Stage-3 system metadata verification. Stages 1–3 always run; Stages 4–5 run only when `/R` or `/B` is specified.

```mermaid
flowchart TD
    Pre["Pre-flight: Boot Sector, $MFT/$MFTMirr, $LogFile Replay, $Volume, $AttrDef, $UpCase"]
    S1["Stage 1: Basic File System Structure\n(FRS, USA, Attrs, $ATTRIBUTE_LIST, Data Runs, Cross-Links)"]
    S2["Stage 2: File Name Linkage\n($I30 B+ Trees, $FILE_NAME Sync, Cycles, Orphan Reconnect & found.XXX)"]
    S3["Stage 3: Security Descriptors\n($Secure $SDS/$SDH/$SII, Mirror Sync, Default SDs, /sdcleanup)"]
    Sys["System Metadata & Bitmaps\n($UsnJrnl, $ObjId, $Reparse, $Quota, $MFT $BITMAP, Volume $Bitmap)"]
    S4["Stage 4 (/R or /B): User File Data Surface Scan\n(Read-verify allocated clusters, relocate & record in $BadClus)"]
    S5["Stage 5 (/R or /B): Free Space Surface Scan\n(Read-verify free clusters, record bad clusters in $BadClus & $Bitmap)"]
    Fin["Finalization\n(Sync $MFTMirr, Reset/Resize $LogFile, Clear Dirty Bit, fsync, Report)"]

    Pre --> S1 --> S2 --> S3 --> Sys
    Sys -->|"/R or /B"| S4 --> S5 --> Fin
    Sys -->|"No /R or /B"| Fin
```

---

### 3.1 Stage 1: Examining Basic File System Structure

**Goal:** Validate every File Record Segment (FRS) in `$MFT`, ensure every attribute and extent list is structurally valid, resolve cross-linked clusters without silent data loss, clean up orphan extension FRSs, and build ground-truth in-memory maps (`mft_bitmap`, `volume_bitmap`, `mft_info` summary table, `cross_link_table`, `security_id_usage`).

#### 3.1.1 FRS Header & USA Fixup Validation
For each FRS index `i` from `0` to `total_mft_records - 1`:
1. **Read & Multi-Sector Fixup (USA):**
   - If the disk read fails (I/O error): mark FRS `i` as unreadable; record its cluster(s) as bad. For critical system files (`0..15`), attempt hotfixing from `$MFTMirr` (if `i < M`) or abort if unrecoverable. For user files, mark the FRS as bad/unusable and record in bad FRS list.
   - Verify magic signature is `"FILE"` (or `"BAAD"` if previously marked bad by `Ntfs.sys` -> treat as corrupt).
   - Verify `usa_offset >= 42` (or `>= 48` for NTFS 3.1 with `mft_record_number` field), `usa_offset` is 2-byte aligned, `usa_count == (frs_size / 512) + 1`, and `usa_offset + usa_count * 2 <= first_attr_offset`.
   - Verify the last 2 bytes of every 512-byte sector in the FRS equal `usa[0]` (the Update Sequence Number). If any sector fails the USN check, the FRS suffered a torn write and is **corrupt** -> delete/mark unused (and if it was a base FRS, its children become orphans; if it was a system FRS `0..15`, reconstruct or abort).
   - Apply USA restoration (replace last 2 bytes of each 512-byte sector with `usa[1..usa_count-1]`).
2. **Header Invariants:**
   - If `(flags & FRS_IN_USE) == 0`: skip (record bit `0` in ground-truth `mft_bitmap`).
   - Verify `bytes_allocated == frs_size`.
   - Verify `first_attr_offset` is 8-byte aligned and `usa_offset + usa_count * 2 <= first_attr_offset < frs_size - 8`.
   - Verify `first_attr_offset <= bytes_in_use <= frs_size`.
   - Verify `sequence_number != 0` (if `0`, fix to `1`).
   - Verify `mft_record_number` (NTFS 3.1 field at offset `0x2C`, when `usa_offset >= 0x30`) equals `i`; if wrong, repair it.
   - Mark bit `1` in ground-truth `mft_bitmap`.

#### 3.1.2 Attribute Record Validation & Ordering
Walk attribute records starting at `first_attr_offset` until terminator `0xFFFFFFFF`:
1. **Record Framing:**
   - `record_length` MUST be `> 0`, 8-byte aligned, `>= 24` (resident) or `>= 64` (non-resident), and `offset + record_length <= frs_size - 4`.
   - If a record is truncated or overflows the FRS, truncate the attribute list at that record and write `0xFFFFFFFF` terminator, updating `bytes_in_use`.
   - After terminator `0xFFFFFFFF`, verify `bytes_in_use == terminator_offset + 8` (padded to 8 bytes); if wrong, correct `bytes_in_use` ("first free byte offset").
2. **Attribute Header & `$AttrDef` Conformance:**
   - `type_code` MUST exist in `$AttrDef`.
   - `form_code` (`non_resident`) MUST be `0` or `1` and permitted by `$AttrDef` (e.g., `$STANDARD_INFORMATION`, `$FILE_NAME`, `$INDEX_ROOT` MUST be resident; `$INDEX_ALLOCATION` MUST be non-resident).
   - `name_length` / `name_offset`: if `name_length > 0`, verify name is allowed for this type, `name_offset` does not overlap header or value/mapping-pairs, `name_offset + name_length * 2 <= record_length`, and name contains **no UTF-16 NUL (`0x0000`)**.
   - `instance_tag`: MUST be `< header.next_attribute_instance` and unique within the FRS. If duplicates or out-of-range instance tags exist, renumber instance tags cleanly and update `next_attribute_instance`.
3. **Sorting & Duplicates:**
   - Attributes within an FRS MUST be sorted in non-decreasing order of `type_code`. If unsorted, sort them in-place.
   - Remove exact duplicate attributes (identical type, name, and VCN/value).
4. **Resident Attribute Invariants:**
   - `value_offset` >= `name_offset + name_length * 2` (no collision with attribute name).
   - `value_offset + value_length <= record_length`.
   - `value_length` within `$AttrDef` `[min_size, max_size]`.
   - For `$STANDARD_INFORMATION` (`0x10`): `value_length` MUST be `48` (NTFS 1.x) or `72` (NTFS 3.x), and it MUST reside in the **base FRS**. If missing from a base FRS, the base FRS is corrupt and deleted.
   - For `$FILE_NAME` (`0x30`): `value_length >= 66 + filename_len * 2`, `filename_len > 0`, no embedded UTF-16 NUL (`0x0000`).
5. **Non-Resident Attribute Invariants:**
   - `mapping_pairs_offset` MUST be 8-byte aligned (quad-aligned), `>= 64` (or `>= 72` when `compression_unit > 0`), `>= name_offset + name_length * 2`, and `< record_length`.
   - Decode mapping pairs (data runs) cleanly before `record_length`; reject malformed run headers or out-of-bounds LCNs (`lcn < 0` or `lcn + run_len > total_clusters`).
   - Verify `highest_vcn == lowest_vcn + total_run_clusters - 1` (or `highest_vcn == -1` if empty).
   - For the first extent (`lowest_vcn == 0`):
     - `allocated_length` MUST be a multiple of `cluster_size`.
     - `0 <= valid_data_length <= data_size <= allocated_length`.
     - If `compression_unit > 0` or `ATTR_FLAG_SPARSE` is set: `total_allocated_size <= allocated_length` and equals `(sum of physical non-sparse clusters) * cluster_size`. If wrong, correct `total_allocated_size`.
     - Verify `FILE_ATTR_SPARSE_FILE` / `FILE_ATTR_ENCRYPTED` / `FILE_ATTR_REPARSE_POINT` flags in `$STANDARD_INFORMATION` match the actual attributes present; fix mismatched flags.
6. **EA & Reparse Point Validation (Windows 10/11 Coexistence):**
   - Validate `$EA_INFORMATION` (`0xD0`) against `$EA` (`0xE0`) (`packed_ea_size`, `need_ea_count`, `unpacked_ea_size`, record framing).
   - **Coexistence Rule:** Unlike legacy NT4/Win2K NTFS, modern Windows 10/11 NTFS v3.1 explicitly allows `$EA_INFORMATION`/`$EA` and `$REPARSE_POINT` (`0xC0`) to coexist on the same file (this is required for WSL metadata EAs `$LXUID`/`$LXGID`/`$LXMOD`/`$LXDEV` stored on `IO_REPARSE_TAG_LX_*` symlinks, FIFOs, sockets, and device nodes). `ntfs-chkdsk` MUST NOT delete valid `$EA`/`$EA_INFORMATION` attributes merely because `$REPARSE_POINT` is present; validate both independently and delete `$EA` only if the EA set itself is structurally corrupt.

#### 3.1.3 `$ATTRIBUTE_LIST` & Extension FRS Validation
1. **Base vs Extension FRS Classification:**
   - If `base_file_record == 0`: this is a **Base FRS**.
   - If `base_file_record != 0`: this is an **Extension (Child) FRS**. Defer orphan check until all base FRSs are scanned.
2. **`$ATTRIBUTE_LIST` (`0x20`) Invariants (for large files):**
   - Must NOT contain an entry for `$ATTRIBUTE_LIST` (`0x20`) itself.
   - Entries MUST be 8-byte aligned, within `data_size`, sorted by `(type_code, name, lowest_vcn)`, with no duplicate `(type_code, name, lowest_vcn)` entries.
   - Must contain `$STANDARD_INFORMATION` pointing to the **base FRS**.
   - For every entry, load the referenced FRS (base or extension):
     - Verify the target FRS is in-use, has matching `sequence_number`, and (if extension) has `base_file_record == base_frs_ref`.
     - Verify the attribute with matching `(type_code, name, instance_tag, lowest_vcn)` exists in the target FRS.
     - For multi-extent non-resident attributes split across FRSs: verify VCN ranges are strictly contiguous starting at `lowest_vcn == 0`, with matching names and flags.
   - If an `$ATTRIBUTE_LIST` entry points to a missing/corrupt child or attribute, delete that entry (and truncate/re-sync the affected attribute's sizes). If the `$ATTRIBUTE_LIST` itself is unreadable or completely corrupt, delete it and retain any valid attributes still in the base FRS.
3. **Orphan Extension FRS Cleanup:**
   - After validating all base FRSs and their `$ATTRIBUTE_LIST`s, any in-use extension FRS (`base_file_record != 0`) that was NOT claimed by its base FRS is an **orphan extension FRS** -> mark it unused (`flags &= ~FRS_IN_USE`) and clear its bit in `mft_bitmap`.
4. **Base FRS Flag Consistency:**
   - Verify `FRS_IS_DIRECTORY` (`0x0002`) is set if and only if an `$I30` `$INDEX_ROOT` is present.
   - Verify `FRS_VIEW_INDEX_PRESENT` (`0x0008`) is set if and only if a non-`$I30` index (`$O`, `$R`, `$Q`, `$SDH`, `$SII`) is present.
   - Verify `FRS_SYSTEM_FILE` (`0x0004`) on system metadata files (`0..15` and `$Extend\*`).

#### 3.1.4 Cross-Linked Cluster Detection & Safe Resolution
As Stage 1 validates every non-resident attribute's data runs, it records each allocated LCN range `[lcn, lcn + len)` into the ground-truth `volume_bitmap`:
- **Detection:** If any cluster in `[lcn, lcn + len)` is **already set** in `volume_bitmap`, a **cross-link** is detected! Record the conflicting cluster range and both claimant `(frs, attr_type, attr_name, vcn)` tuples in `cross_link_table`.
- **Safe Resolution Policy (Zero Silent Data Destruction):**
  1. **Priority Rule:** System metadata files (`$MFT`, `$MFTMirr`, `$LogFile`, `$Boot`, `$Bitmap`, `$BadClus`, `$Secure`, `$UpCase`, `$AttrDef`) ALWAYS take priority over user files. Between two user files, the lower-numbered FRS (first claimant) retains the original clusters, and the second claimant is relocated.
  2. **Copy-on-Resolve (Default):** For every cross-linked extent belonging to the secondary claimant:
     - Allocate fresh free clusters from the finalized `volume_bitmap` (after Stage 1 finishes scanning all extents so the new clusters are guaranteed truly free!).
     - **Copy** the exact bytes from the cross-linked clusters into the newly allocated clusters and verify the write.
     - Update the secondary claimant's mapping pairs to point to the new clusters and flush its FRS.
     - Both files retain 100% of the data that was on disk!
  3. **Disk-Full Fallback:** Only if there is genuinely insufficient free space on the volume to duplicate the cross-linked portion, truncate the secondary claimant's attribute at the cross-linked VCN (and log a prominent warning), never corrupting the primary claimant.

---

### 3.2 Stage 2: Examining File Name Linkage

**Goal:** Verify every directory's `$I30` B+ tree structure and `$UpCase` sort order, enforce bi-directional consistency between `$FILE_NAME` attributes and parent `$I30` entries, break directory cycles, and recover all unindexed (orphan) files without data loss.

#### 3.2.1 `/I`, `/I:<passes>`, and `/C` Semantics
- **Normal Mode (neither `/I` nor `/C`):** Full `$I30` B+ tree validation, `$UpCase` sort-order check, full bi-directional `$FILE_NAME` <-> `$I30` linkage check, duplicated-info sync, cycle detection, and two-phase orphan recovery.
- **`/I` (Quick Index Check):** Skips expensive `$FILE_NAME` <-> `$I30` duplicated-info comparison and skips verifying that every `$FILE_NAME` attribute in every FRS has a corresponding index entry (still validates basic B+ tree structure). Emits a warning that the drive may still contain index inconsistencies.
- **`/I:<passes>` (`1..50`):** Does **NOT** skip checks! Instead, partitions the MFT FRS range into `passes` slices to bound RAM usage during Stage 2 linkage verification (`0` = auto-calculate based on available RAM).
- **`/C` (Skip Cycles):** Skips §3.2.4 directory cycle detection. Emits a warning that directory loops may remain.

#### 3.2.2 `$I30` B+ Tree Structural & Sort-Order Verification
For every base FRS marked as a directory (`FRS_IS_DIRECTORY`):
1. **Index Root (`$INDEX_ROOT`, `$I30`):**
   - Must be resident, `indexed_attr_type == 0x30` (`$FILE_NAME`), `collation_rule == 0x01` (`COLLATION_FILENAME`), `bytes_per_index_block == boot.index_block_size`, `clusters_per_index_block` matching volume geometry.
   - Verify index node header: `entries_offset >= 16` (8-byte aligned), `index_length == allocated_size`, `entries_offset <= index_length <= root_attr_len - 16`.
   - If `flags & INDEX_NODE_LARGE` (`0x01`): both `$INDEX_ALLOCATION` (`$I30`) and `$BITMAP` (`$I30`) MUST exist. If `flags == 0`: neither `$INDEX_ALLOCATION` nor `$BITMAP` should exist (remove stray `$BITMAP` if `$INDEX_ALLOCATION` is absent).
2. **Index Allocation (`$INDEX_ALLOCATION`, `$I30`) & Index `$BITMAP`:**
   - `$INDEX_ALLOCATION` `data_size` and `allocated_length` MUST be multiples of `index_block_size`.
   - Traverse the B+ tree from root using a visited-VCN set (preventing internal B+ tree loops!):
     - Every referenced child VCN must be within `$INDEX_ALLOCATION` bounds, marked `1` in index `$BITMAP`, and not visited twice.
     - Read each `INDX` block: verify `"INDX"` signature, USA fixup array, `vcn` header field equals the traversed VCN, and `entries_offset` / `index_length` / `allocated_size` bounds.
     - Verify **uniform leaf depth**: all leaf entries in the tree MUST be at the same depth, and no non-root block may have a leaf entry before a non-leaf entry.
3. **Entry Validation & `$UpCase` Collation Order:**
   - Walk entries in each node until `INDEX_ENTRY_END` (`0x02`):
     - `entry_length` MUST be 8-byte aligned, `>= 16` (or `>= 24` with subnode VCN), and fit within `index_length`.
     - Non-end entries must have `key_length >= 66 + name_len * 2` and `key_length <= entry_length - 16`.
     - **Strict Sort Order:** Compare consecutive keys `(k_prev, k_curr)` using canonical NTFS `$UpCase` case-insensitive comparison (`NtfsUpcaseCompare` on UTF-16LE code units, with exact case-sensitive tie-break only for POSIX namespace if identical after upcasing). Every key must satisfy `k_prev < k_curr` (no out-of-order or duplicate keys), and every key in a child subnode must be strictly less than its parent separator key.
4. **Repair Action for Corrupt/Mis-ordered Indexes:**
   - If any `INDX` block is corrupt/unreadable, mis-ordered, has a B+ tree cycle, or has depth mismatch: extract all valid `$FILE_NAME` entries from the surviving nodes (and rely on Stage 2 orphan reconnection to recover any entries lost in unreadable `INDX` blocks), then **rebuild the `$I30` B+ tree from scratch** in sorted order and reconstruct the index `$BITMAP` (clearing any VCN bits for unreferenced blocks).
   - If the Root Directory (FRS 5) itself has a missing or completely destroyed `$I30` index, recreate a fresh Root Directory `$I30` index (so all files are reconnected in §3.2.5).

#### 3.2.3 `$FILE_NAME` <-> Parent Directory Bi-Directional Consistency
1. **Index -> FRS Check:** For every entry in directory `D`'s `$I30`:
   - `file_ref.frs_num` MUST be `< total_mft_records`, in-use, a **base FRS**, and have `frs.sequence_number == file_ref.seq_num`. If not -> delete the stale index entry.
   - The target FRS `F` MUST contain a matching `$FILE_NAME` attribute with `parent_directory == D_ref` and identical `(filename, namespace)`. If not -> delete the invalid index entry.
   - **Duplicated Information Sync:** Compare the index entry's `_DUPLICATED_INFORMATION` (`creation_time`, `modification_time`, `mft_change_time`, `access_time`, `allocated_size`, `data_size`, `file_attributes`, `packed_ea_size` / `reparse_tag`) against `F`'s authoritative `$STANDARD_INFORMATION` and unnamed `$DATA` / `$REPARSE_POINT` / `$EA_INFORMATION`. If mismatched -> update the `$I30` index entry (and `F`'s `$FILE_NAME` attribute) to match `F`'s authoritative values.
   - Mark `(F, filename)` as **indexed**.
2. **FRS -> Index Check & Namespace Rules:** For every in-use base FRS `F`:
   - Validate DOS (`0x02`) / Win32 (`0x01`) / Win32+DOS (`0x03`) / POSIX (`0x00`) filename pairing:
     - Within the same parent directory, a file may have at most one DOS-only (`0x02`) name paired with a Win32 (`0x01`) name; a DOS name and Win32 name MUST share the same `parent_directory` and MUST NOT be identical.
     - Remove invalid/corrupt `$FILE_NAME` attributes; if ALL `$FILE_NAME` attributes on `F` are invalid, `F` becomes an orphan and is recovered in §3.2.5.
   - Verify `F`'s `hard_link_count` (`link_count` in FRS header) equals the number of non-DOS-only (`namespace != 0x02`) `$FILE_NAME` attributes (on NTFS, DOS-only 8.3 aliases do NOT increment `link_count`; Win32, Win32+DOS, and POSIX links DO). Fix `link_count` if mismatched.
   - Any `$FILE_NAME` attribute on `F` not marked as indexed during the Index -> FRS pass is queued as an **unindexed file (orphan)**.

#### 3.2.4 Directory Cycle Detection (Skipped if `/C`)
- Build the parent pointer graph of all directories (every directory FRS `D` has a single parent directory from its `$FILE_NAME`, except Root FRS 5 whose parent is FRS 5).
- Perform cycle detection (iterative path-following with 3-color marking: unvisited / visiting / rooted-at-5) across all directory FRSs:
  - If a path reaches FRS 5: mark all nodes on the path as rooted.
  - If a path revisits a `visiting` node `C` (cycle `C -> ... -> P -> C`):
    - **Break the cycle** by deleting the `$I30` index entry for `C` in parent `P` and clearing `C`'s `$FILE_NAME` parent reference.
    - `C` (and its entire intact subtree!) now becomes an orphan directory and is recovered into `\found.XXX` in §3.2.5 — **preserving every file and subdirectory inside the cycle**.

#### 3.2.5 Two-Phase Orphan Recovery
1. **Phase 2a — Orphan Reconnection (Original Directory):**
   - For each unindexed base FRS `F` that has a valid `$FILE_NAME` attribute whose `parent_directory` points to a valid, in-use, rooted directory `P`:
     - Attempt to insert `F`'s `$FILE_NAME` entry back into `P`'s `$I30` index.
     - If a name collision occurs in `P`, leave `F` for Phase 2b (do NOT overwrite the existing file in `P`).
     - Re-verify `P`'s `INDX` sort order and `F`'s `link_count`.
2. **Phase 2b — Lost & Found Recovery (`\found.XXX`):**
   - For all remaining unindexed files and orphan directory subtrees:
     - Locate or create the first unused directory `\found.000` .. `\found.999` in Root Directory (FRS 5).
     - **Preserve Subdirectories & Names:**
       - Recover orphan directory roots first (so their children remain attached inside them rather than being flattened!).
       - If an orphan has a valid original filename that does not collide in `\found.XXX`, **preserve its original name** and update its `$FILE_NAME.parent_directory` to `\found.XXX`.
       - If an orphan has no valid filename (or collides), generate a deterministic name matching Windows `untfs.dll`:
         - Regular files: `file%08X.chk` (fallback `%08Xfile.chk` on collision), using a monotonically increasing counter (starting at `00000000`).
         - Directories: `dir_%08X.chk` (fallback `%08X_dir.chk` on collision).
     - Insert the `$FILE_NAME` entry into `\found.XXX`'s `$I30`, update `F`'s `$FILE_NAME` and `link_count`, and log the recovery path `\found.XXX`.

---

### 3.3 Stage 3: Examining Security Descriptors

**Goal:** Validate `$Secure` (FRS 9: `$SDS` data stream, `$SDH` hash index, `$SII` security-ID index), repair mirror blocks and indexes, assign default security descriptors to files referencing undefined IDs, and optionally compact unused descriptors (`/sdcleanup`).

#### 3.3.1 `$Secure:$SDS` Stream Validation & Mirror Sync
`$SDS` is organized into **256 KiB (`0x40000`) pages** stored in mirrored pairs:
- Page `2k` (offset `0x80000 * k`): **Master block** (256 KiB).
- Page `2k + 1` (offset `0x80000 * k + 0x40000`): **Mirror copy** of Master block `2k`.
- Minimum valid `$SDS` size is `0x40000` (if non-empty, `0x80000` when mirrored).

For each master/mirror pair:
1. If one half is unreadable/corrupt and the other is valid, repair the damaged half from the valid half (`Fixing mirror copy of the security descriptors data stream`).
2. Within each 256 KiB master block, parse 16-byte-aligned `_SECURITY_DESCRIPTOR_HEADER` + self-relative `SECURITY_DESCRIPTOR` entries until an entry with `length == 0` (end of block):
   - Entry header (20 bytes): `hash` (`uint32`), `security_id` (`uint32`), `offset` (`uint64`), `length` (`uint32` = `20 + sd_size`).
   - Verify `offset` equals the exact byte offset in `$SDS`.
   - Verify `length >= 40` (20-byte header + 20-byte minimum self-relative SD), `offset + length` does NOT cross the 256 KiB page boundary.
   - Verify `security_id >= 256` (`0x100`, as IDs `0..255` are reserved) and `security_id` is unique (no duplicates).
   - Verify `hash` equals the NTFS 32-bit rotational hash over the `sd_size` bytes of the security descriptor (padded to 4-byte words):
     ```c
     uint32_t ntfs_sd_hash(const uint8_t *sd, uint32_t len) {
         uint32_t h = 0;
         const uint32_t *w = (const uint32_t *)sd;
         for (uint32_t i = 0; i < len / 4; i++) {
             h = ((h << 3) | (h >> 29)) + le32toh(w[i]);
         }
         return h;
     }
     ```
   - Validate self-relative `SECURITY_DESCRIPTOR` structure (`revision == 1`, `SE_SELF_RELATIVE` set, owner/group/SACL/DACL offsets within `sd_size` and valid ACL/ACE framing).
   - Verify the remaining bytes of the 256 KiB block after the last entry are zero-filled (zero them in `/F` mode if non-zero).
   - Any corrupt entry is cleared/excised and its mirror copy updated.

#### 3.3.2 `$SDH` and `$SII` Index Verification & Rebuild
- **`$SII` Index** (collation rule `0x10` `COLLATION_ULONG`, keyed by `security_id`): must contain exactly one entry for every valid descriptor in `$SDS`, with matching `(hash, security_id, offset, length)`.
- **`$SDH` Index** (collation rule `0x12` `COLLATION_NTOFS_SECURITY_HASH` / `(hash, security_id)`): must contain exactly one entry for every valid descriptor in `$SDS`, sorted by `(hash, security_id)`.
- If either `$SDH` or `$SII` is missing, corrupt, mis-ordered, or disagrees with `$SDS`, **rebuild both B+ trees cleanly from the verified `$SDS` stream**.

#### 3.3.3 Per-File Security ID Verification & Default SD Assignment
- During Stage 1, record the `security_id` from every in-use base FRS's 72-byte `$STANDARD_INFORMATION` (or validate legacy `$SECURITY_DESCRIPTOR` (`0x50`) attribute if NTFS 1.x).
- For every `security_id` referenced by one or more files that does **not** exist in `$SDS` (or is `< 0x100`):
  - If `security_id == 0` (invalid) or `< 0x100`: replace the file's `security_id` with a valid default security ID (`S-1-5-32-544` Administrators + `S-1-5-18` SYSTEM full control, `Everyone` read/execute or standard Windows default canned SD).
  - If `security_id >= 0x100` is undefined in `$SDS`: create a default security descriptor entry under that `security_id` in `$SDS` (and insert into `$SDH`/`$SII`) so all referencing files immediately become valid without rewriting every FRS (matching Windows `MSG 26219`: *"Creating default security descriptor for undefined security ID"*).

#### 3.3.4 `/sdcleanup` Garbage Collection & Compaction
When `/sdcleanup` is specified:
1. Identify all `security_id` entries in `$SDS` with reference count `0` across all in-use base FRSs.
2. Remove unreferenced entries from `$SDS`, `$SDH`, and `$SII`.
3. Compact `$SDS` by rewriting surviving entries sequentially into 256 KiB master/mirror page pairs, updating each entry's `offset` field, rebuilding `$SDH` and `$SII`, and truncating `$SDS` to the new mirrored page count.

---

### 3.4 Post-Stage-3 System Metadata & Bitmap Reconstruction

After Stage 3 completes (before optional Stages 4 & 5), `ntfs-chkdsk` verifies and repairs the extended system metadata files and commits the ground-truth bitmaps:

1. **`$UsnJrnl` (`\$Extend\$UsnJrnl`):**
   - If `VOLUME_DELETE_USN_UNDERWAY` (`0x0010`) is set in `$Volume`, skip USN journal verification.
   - Verify `$Max` stream (32 bytes: `maximum_size`, `allocation_delta`, `usn_id`, `lowest_valid_usn`) and `$J` sparse stream.
   - Validate non-sparse 4 KiB pages of `$J`:
     - Starting offset must be 4 KiB page-aligned.
     - No `USN_RECORD` (`v2`, `v3`, or `v4`) may cross a 4 KiB page boundary; record length must be 8-byte aligned and `>= min_record_size`; `record.usn` MUST equal its byte offset in `$J`; trailing bytes of each page after the last record must be zero.
     - `$J.data_size` must be `>= largest_usn_encountered_in_mft + 8`.
   - If corrupt: repair/zero damaged pages or reset `$J` / recreate `$UsnJrnl` and update `usn` fields in `$STANDARD_INFORMATION` if reset.
2. **`$ObjId` (`\$Extend\$ObjId`, index `$O`):**
   - Verify `$O` B+ tree (collation rule `0x13` `COLLATION_ULONGS` on 16-byte GUID).
   - Enforce 1-to-1 correspondence with `$OBJECT_ID` (`0x40`) attributes across all in-use base FRSs: remove index entries pointing to unused/non-base/unreadable FRSs or files without `$OBJECT_ID`; delete duplicate `$OBJECT_ID` attributes; insert missing `$O` index entries.
3. **`$Reparse` (`\$Extend\$Reparse`, index `$R`):**
   - Verify `$R` B+ tree (collation rule `0x13` on `(reparse_tag, file_ref)`).
   - Validate every `$REPARSE_POINT` (`0xC0`) attribute: `reparse_tag` not reserved (`0`), length within `[8, 16384]` bytes, `reparse_data_length` consistent with attribute length (accounting for 8-byte header for Microsoft tags or 24-byte header with GUID for non-Microsoft tags).
   - Enforce 1-to-1 correspondence between `$R` index entries, `$REPARSE_POINT` attributes, and `FILE_ATTR_REPARSE_POINT` (`0x0400`) in `$STANDARD_INFORMATION`.
4. **`$Quota` (`\$Extend\$Quota`, indexes `$Q` and `$O`):**
   - Verify `$Q` (owner ID -> quota data) and `$O` (SID -> owner ID) indexes exist and are structurally valid; ensure the default quota record (`owner_id == 1`) exists in `$Q`.
   - If any file sizes or ownerships were modified during Stages 1–3, set `QUOTA_FLAG_OUT_OF_DATE` (`0x00000200`) in the default quota record so the NTFS driver recalculates quotas cleanly on next mount.
5. **`$MFT` `$BITMAP` & Volume `$Bitmap` (FRS 6) Exact Reconstruction:**
   - Compare on-disk `$MFT:$BITMAP` against the Stage 1–3 ground-truth `mft_bitmap`:
     - Any FRS marked allocated on disk but actually unused -> clear bit (minor inconsistency, exit code `2` if no other errors).
     - Any FRS in-use on disk but marked free in `$MFT:$BITMAP` -> set bit (corruption, exit code `1`).
   - Compare on-disk `$Bitmap:$DATA` (FRS 6) against the ground-truth `volume_bitmap` (union of all verified non-resident extents + `$BadClus:$Bad`):
     - Unused clusters marked allocated -> clear bits (minor inconsistency).
     - Allocated clusters marked free -> set bits (critical corruption).
   - Write only modified bitmap blocks (or full bitmap if resized) and verify `$Bitmap` size covers `ceil(total_clusters / 8)` bytes.

---

### 3.5 Stage 4 & Stage 5: Bad Clusters & Free Space Surface Scan (`/R` and `/B`)

Stages 4 and 5 execute **only** when `/R` or `/B` is specified.

#### 3.5.1 `/B` Bad Cluster Re-Evaluation Pre-Pass
- If `/B` is specified:
  1. Clear all cluster extents from `$BadClus` (FRS 8, `$Bad` sparse data stream), retaining only its sparse full-volume length (`total_clusters * cluster_size`).
  2. Mark those previously bad clusters as free in `$Bitmap` so Stage 5 re-tests every one of them from scratch.

#### 3.5.2 Stage 4: Looking for Bad Clusters in User File Data
1. Iterate over every in-use base FRS (skipping `$BadClus`) and read every non-sparse cluster of every non-resident data/index attribute using unbuffered I/O (`O_DIRECT` where supported) so the drive actually reads media sectors.
2. **When an I/O Read Error Occurs on Cluster `C`:**
   - **Sector-Level Recovery:** Re-read cluster `C` one physical sector at a time (`bytes_per_sector`) to salvage every readable sector; zero-fill only the unreadable sector(s).
   - **Relocation:**
     - Allocate a fresh free cluster `C_new` from `$Bitmap`.
     - Write the salvaged cluster buffer to `C_new` and read-back verify.
     - Remap the file's data run from `C` to `C_new` and flush the FRS.
     - Add `C` to `$BadClus:$Bad` (marking it non-sparse at `VCN = C, LCN = C`) and keep `C` marked `1` (allocated) in `$Bitmap` so it is never allocated again.
   - **Disk-Full Handling:** If no free cluster is available to relocate `C`, log that there is insufficient disk space to replace bad clusters in the file; do NOT silently zero or delete the file's remaining readable clusters.

#### 3.5.3 Stage 5: Looking for Bad, Free Clusters
1. Scan all clusters marked `0` (free) in `$Bitmap` in large aligned chunks (e.g., 1 MiB) using unbuffered reads.
2. If a chunk read fails, binary-search or iterate cluster-by-cluster within that chunk to pinpoint each unreadable cluster `C`.
3. Add each unreadable free cluster `C` to `$BadClus:$Bad` (`VCN = C, LCN = C`) and set bit `C` to `1` in `$Bitmap`.

#### 3.5.4 Finalization Sequence (End of `/F` Run)
Execute in this exact order:
1. Flush all modified FRSs, index blocks, `$Secure`, `$BadClus`, `$MFT:$BITMAP`, and `$Bitmap`.
2. Re-synchronize `$MFTMirr` (FRS 1) with FRS `0..(M-1)` of `$MFT` (and re-verify backup boot sector).
3. Reset `$LogFile` (FRS 2): resize if `/L:<size>` was specified (or if `VOLUME_RESIZE_LOG_FILE` was set), then fill `$LogFile:$DATA` with `0xFF`.
4. Update `$Volume` (`$VOLUME_INFORMATION` flags):
   - Clear `VOLUME_IS_DIRTY` (`0x0001`), `VOLUME_RESIZE_LOG_FILE` (`0x0002`), and `VOLUME_CHKDSK_UNDERWAY` (`0x4000`).
   - Set `VOLUME_MODIFIED_BY_CHKDSK` (`0x8000`) if any repairs were written.
5. Issue `fsync()` / `BLKFLSBUF` on the block device.
6. Print the volume summary report (total disk space, KB in files, KB in indexes, KB in bad sectors, KB in use by system, KB occupied by log file, KB available on disk, allocation unit size, total/available allocation units).

---

### 3.6 Online Scan (`/scan`) & Targeted Spotfix (`/spotfix`)

To maintain compatibility with modern Windows 8/10/11 NTFS repair workflows:
- **`/scan` (`--scan`):**
  - Runs Stages 1–3 (and 4–5 if `/R` is also passed) in **read-only mode** (on Linux: directly on an unmounted/RO device or a read-only LVM/DM snapshot).
  - Emits structured corruption records (matching Windows `$Extend\$RmMetadata\$Repair:$Corrupt` categories: corrupt FRS, cross-link, bad index, mis-ordered index, directory cycle, missing index entry, orphan file, bad cluster, corrupt `$SDS` entry, invalid security ID, bitmap mismatch).
  - If the volume is in the `ForceFullChkdsk` state or critical `$Boot` / `$Bitmap` corruption is found, aborts `/scan` and directs the user to run offline `/F`.
- **`/spotfix` (`--spotfix`):**
  - Opens the unmounted volume read-write, reads queued corruption records from `$Extend\$RmMetadata\$Repair:$Corrupt`, and applies targeted repairs only to the affected FRSs, indexes, security IDs, or bitmap ranges.
  - Clears processed records from `$Corrupt`, clears `VOLUME_IS_DIRTY`, and resets `$LogFile`.
  - If `ForceFullChkdsk` is set or unexpected corruption is encountered during spotfix, aborts with exit code `3` and directs the user to run full offline `/F`.

---

## 4. Data-Loss Prevention Guarantees

`ntfs-chkdsk` MUST uphold strict data-preservation invariants so that running a check or repair **never** introduces worse data loss than Windows `chkdsk.exe`.

### 4.1 Read-Only Dry-Run Guarantee (Without `/F`)

- When `/F` (or a switch implying `/F`: `/R` without `/scan`, `/B`, `/X`, `/spotfix`, `/sdcleanup`, `/offlinescanandfix`) is **not** specified:
  - The device/image file descriptor MUST be opened with `O_RDONLY`.
  - Any `$LogFile` replay or repair simulation operates strictly on an in-memory copy-on-write block cache.
  - **Zero bytes** are ever written to the underlying storage device.

### 4.2 Preservation vs. Truncation vs. Lost-and-Found Decision Matrix

| Corruption Condition | Mandatory Action in `/F` Mode | Data-Loss Risk |
| :--- | :--- | :--- |
| Primary boot sector corrupt, backup valid | Restore Sector 0 from backup boot sector. | **None** |
| `$MFT` FRS 0–3 corrupt, `$MFTMirr` valid | Restore FRS 0–3 from `$MFTMirr`. | **None** |
| Dirty `$LogFile` with valid `RSTR`/`RCRD` | Replay (Analysis/Redo/Undo) **before** Stage 1. | **None** (prevents false corruption) |
| Cross-linked clusters between two files | **Duplicate** shared clusters to free space for secondary claimant. Truncate secondary **only** if volume has zero free space. | **None** (unless disk full) |
| Corrupt/unsorted `$I30` B+ tree | Salvage valid entries + Stage 2 orphan reconnection; rebuild `$I30` from scratch. | **None** |
| Directory cycle (`A -> B -> A`) | Break one edge; recover disconnected subtree intact into `\found.XXX`. | **None** (files & subdirs preserved) |
| Unindexed (orphan) file with valid parent | Reconnect to original parent directory (Phase 2a). | **None** |
| Unindexed (orphan) file with missing parent | Move to `\found.XXX` preserving original name or `file%08X.chk` / `dir_%08X.chk` (Phase 2b). | **None** |
| Corrupt/missing `$SDH` or `$SII` | Rebuild from `$SDS`. | **None** |
| Undefined `security_id` in file | Synthesize default SD in `$SDS` under that ID. | **None** (file data untouched) |
| Unreadable sector in user file (`/R`) | Salvage readable sectors in the cluster, zero only unreadable sectors, relocate cluster, record bad cluster in `$BadClus`. | **Minimal** (hardware-limited only) |
| Both `$EA` and `$REPARSE_POINT` present | Preserve both if structurally valid (Windows 10/11 NTFS 3.1 / WSL coexistence); delete `$EA` only if the EA set is corrupt. | **None** to valid EAs or file data |
| Torn-write FRS (failed USA fixup) | Mark FRS unused; its clusters are freed unless claimed by another file; cannot salvage unfixable FRS header. | **Unavoidable** (media/power loss) |
| Truncated/corrupt attribute record inside valid FRS | Truncate only from the corrupt attribute onward; preserve all earlier valid attributes. | **Minimal** |
| Non-resident `data_size > allocated_length` | Clamp `data_size` to `allocated_length` and `valid_data_length` to `data_size`. | **None** (no allocated data lost) |

### 4.3 Crash-Safe Write Ordering

If power is lost mid-repair, the volume MUST remain recoverable by a subsequent `ntfs-chkdsk /F` run:

1. **Mark Repair Active First:** Before any structural mutation, ensure `VOLUME_IS_DIRTY | VOLUME_CHKDSK_UNDERWAY` is written to `$Volume` and flushed (`fsync`).
2. **Copy-Before-Remap:** For cross-link resolution and bad-cluster relocation, ALWAYS write and verify the destination clusters **before** updating the FRS mapping pairs to point to them.
3. **Allocate-Before-Reference:** Mark newly allocated clusters in `$Bitmap` (and new FRSs in `$MFT:$BITMAP`) **before** referencing them from any FRS or `$I30` index, and never free old clusters until all references to them have been removed and flushed.
4. **USA Fixups on Every Metadata Write:** Every FRS and `INDX` block written to disk MUST increment its USN (`usa[0]`, skipping `0` and `0xFFFF`), save the original last 2 bytes of every 512-byte sector into `usa[1..N]`, and write `usa[0]` into the end of every sector atomically in a single buffer write.
5. **Mirror & Clean-State Last:** Synchronize `$MFTMirr`, reset `$LogFile` (`0xFF`), clear `VOLUME_IS_DIRTY` / `VOLUME_CHKDSK_UNDERWAY`, and call `fsync()` as the **very final** operations.

### 4.4 Optional Write-Ahead Undo Log (`--undo-log=<path>`)

As a Linux-native safety enhancement beyond Windows `chkdsk.exe`, `ntfs-chkdsk` supports `--undo-log=<file>`:
- **Format:** Binary log file stored on a **different** filesystem (refuse if `<file>` resides on the target volume):
  - Header: Magic `"NTFSCKUD"`, version `1`, target volume UUID/serial, `bytes_per_sector`, `cluster_size`, timestamp, header CRC32C.
  - Records (append-only, `fsync`'d **before** the corresponding target device write):
    `{ uint64_t byte_offset; uint32_t length; uint32_t crc32c; uint8_t original_bytes[length]; }`
  - Commit footer: `"NTFSCKDN"` + total record count + exit code.
- **Rollback Command:** `ntfs-chkdsk --undo <undo-log-file> <device-or-image>` replays records in **reverse order** (last-to-first), restoring every modified sector/cluster to its exact pre-chkdsk byte state and `fsync`ing the device.
