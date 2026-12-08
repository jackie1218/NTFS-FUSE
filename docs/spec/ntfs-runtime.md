# NTFS Runtime Specification: Journaling, Allocation, Compression & Performance

**Document Role:** Clean-room engineering specification for crash-safe, Windows-compatible runtime behavior of the Linux NTFS FUSE3 driver (`ntfs-fuse2`).
**Scope:** `$LogFile` (LFS) journaling and recovery, cluster/MFT allocation and space management, native LZNT1 and WOF/System Compression, and high-performance caching/concurrency architecture translated to FUSE3.
**Cross-References:** On-disk core structures (`$Boot`, MFT `FILE` records, attributes, `$I30` B+ trees, `$Secure`, reparse points) are specified in `ntfs-core.md`. Offline verification and repair are specified in `chkdsk-spec.md`.

---

## 0. Conventions & Empirical Baseline

- **Byte Order:** All multi-byte integers are **little-endian** unless explicitly noted.
- **Types:** `u8`, `u16`, `u32`, `u64` (unsigned); `i64` (signed 64-bit, used for LSNs, VCNs, and LCNs).
- **Dynamic Offsets:** Implementations MUST ALWAYS honor header offset fields (`usa_offset`, `restart_offset`, `client_array_offset`, `log_page_data_offset`, `redo_offset`, `undo_offset`) rather than hardcoding struct sizes, because LFS 1.1 and LFS 2.0 differ in header padding and sector-size alignment.
- **Empirical Verification (Clean-Room):** Behavioral invariants, registry tuning defaults, and subsystem boundaries in this specification were cross-checked against Windows 11 `ntfs.sys` and `wof.sys` metadata/imports (no Windows code or disassembly is included). Key verified runtime behaviors include:
  - LFS version 1.1 / 2.0 coexistence (`NtfsDisableLfsUpgrade`, `NtfsDisableLfsDowngrade`).
  - Cache-Manager-integrated Write-Ahead Logging (WAL) with per-page `OldestLsn` tracking, LSN-ordered cache flushes, and periodic clean checkpoints (`CleanCheckpointStart` / `CleanCheckpointComplete`).
  - Size-binned free-run caching (`NtfsCachedRuns*`) integrated with MFT Zone reservation (`NtfsMftZoneReservation`, default 12.5%).
  - Delayed allocation for native LZNT1 compression (`NtfsDisableCompressionDelayedAllocation`) and cluster-size limits (`NtfsDisableCompressionLimit`).
  - Parallel flush and parallel zeroing workers (`NtfsParallelFlushWorkers`, `NtfsParallelZeroWorkers`) for `initialized_size` (VDL) extension.
  - On-the-fly bad-cluster relocation (`BadClusterHotFix`) into `$BadClus`.
  - WOF filter decompression (`WofCompressedData` ADS + `IO_REPARSE_TAG_WOF`) with transparent decompression-on-write.

---

## 1. `$LogFile` (LFS) & Journaling

NTFS uses a **Write-Ahead Logging (WAL)** engine called the Log File Service (LFS), backed by system file MFT #2 (`$LogFile`). Metadata mutations are logged as redo/undo records in `$LogFile` and flushed to disk **before** the corresponding dirty metadata pages are written to their home locations. User file `$DATA` contents are **not** journaled; crash safety for user data relies on write ordering and `initialized_size` tracking (Section 2.4).

### 1.1 `$LogFile` Physical Architecture & Page Geometry

`$LogFile` is a non-resident, non-sparse, uncompressed `$DATA` stream sized at format time (typically 2 MB to 64 MB, scaling with volume capacity; minimum 256 KB, maximum 4 GB).

The stream is partitioned into fixed-size pages of `log_page_size` bytes:

| Page Index | Byte Offset | Magic | Purpose |
| :--- | :--- | :--- | :--- |
| Page 0 | `0` | `RSTR` / `CHKD` | Primary Restart Page (ping-pong slot A) |
| Page 1 | `1 * system_page_size` | `RSTR` / `CHKD` | Secondary Restart Page (ping-pong slot B) |
| Page 2 | `2 * log_page_size` | `RCRD` | Tail Copy Page A (torn-write protection for active tail) |
| Page 3 | `3 * log_page_size` | `RCRD` | Tail Copy Page B (ping-pong partner for Page 2) |
| Pages `4 .. N-1` | `4 * log_page_size .. file_size` | `RCRD` | Circular Log Record Ring Buffer |

- **`system_page_size`**: Normally `4096` bytes. Governs the stride between Page 0 and Page 1.
- **`log_page_size`**: `4096` bytes on LFS 1.1; `4096` bytes (or physical sector size on 4Kn/large-sector volumes) on LFS 2.0.
- **Tail Copy Pages (Pages 2 & 3):** When flushing a partially filled active tail `RCRD` page, LFS writes the page first to Page 2 or Page 3 (alternating) with `copy.file_offset` set to the target ring-buffer byte offset, flushes, and then writes it into the ring buffer. If power fails mid-write to the ring buffer, recovery detects the newer valid copy in Page 2/3 and restores it before scanning.

### 1.2 `RSTR` — Restart Page Header, Restart Area & Client Record

#### `LFS_RESTART_PAGE_HEADER`

Located at byte 0 of Page 0 and Page 1:

| Offset | Size | Type | Field | Description |
| :--- | :--- | :--- | :--- | :--- |
| `0x00` | 4 | `u8[4]` | `magic` | `"RSTR"` (`0x52545352`) or `"CHKD"` (`0x444B4843` if modified by `chkdsk`) |
| `0x04` | 2 | `u16` | `usa_offset` | Byte offset of Update Sequence Array (`0x1E` in LFS 1.1; `0x28` in LFS 2.0) |
| `0x06` | 2 | `u16` | `usa_count` | Number of `u16` entries in USA: `1 + (system_page_size / 512)` (e.g., `9` for 4 KB) |
| `0x08` | 8 | `i64` | `chkdsk_lsn` | LSN used by `chkdsk` when `magic == "CHKD"`; otherwise `0` |
| `0x10` | 4 | `u32` | `system_page_size` | System page size in bytes (must be power of 2, `>= 512`, typically `4096`) |
| `0x14` | 4 | `u32` | `log_page_size` | Log page size in bytes (must be power of 2, `>= 512`, typically `4096`) |
| `0x18` | 2 | `u16` | `restart_offset` | Byte offset to `LFS_RESTART_AREA` (8-byte aligned; e.g., `0x30` in LFS 1.1, `0x40` in LFS 2.0) |
| `0x1A` | 2 | `u16` | `minor_version` | Minor LFS version (`1` for 1.1, `0` for 2.0) |
| `0x1C` | 2 | `u16` | `major_version` | Major LFS version (`1` for 1.1, `2` for 2.0) |
| `usa_offset` | `2 * usa_count` | `u16[]` | `usa` | `usa[0]` = Update Sequence Number (USN, never `0x0000` or `0xFFFF`); `usa[1..k]` = saved original last 2 bytes of each 512-byte sector |

**USA Fixup Rules (identical for `RSTR` and `RCRD` pages):**
- **Before writing:** Increment USN (skipping `0x0000` and `0xFFFF`). For each 512-byte sector `i` (`1 <= i < usa_count`), save `page[i*512 - 2 .. i*512]` into `usa[i]` and overwrite `page[i*512 - 2 .. i*512]` with `usa[0]`.
- **After reading:** For every sector `i` (`1 <= i < usa_count`), verify `page[i*512 - 2 .. i*512] == usa[0]`. If any mismatch occurs, the page suffered a **torn write** and is invalid. Otherwise restore `usa[i]` into `page[i*512 - 2 .. i*512]`.

#### `LFS_RESTART_AREA`

Located at byte offset `restart_offset` inside the `RSTR` page:

| Offset | Size | Type | Field | Description |
| :--- | :--- | :--- | :--- | :--- |
| `0x00` | 8 | `i64` | `current_lsn` | Highest LSN flushed at the time this restart area was written |
| `0x08` | 2 | `u16` | `log_clients` | Maximum number of log clients (always `1` for NTFS) |
| `0x0A` | 2 | `u16` | `client_free_list` | Index of first free client (`0xFFFF` = none) |
| `0x0C` | 2 | `u16` | `client_in_use_list` | Index of first active client (`0` when NTFS is active, `0xFFFF` if none) |
| `0x0E` | 2 | `u16` | `flags` | Bit `0x0001`: `RESTART_SINGLE_PAGE_IO` (no tail-copy pages); Bit `0x0002`: `RESTART_VOLUME_IS_CLEAN` (LFS 2.0+: `1` = cleanly unmounted, `0` = dirty/mounted) |
| `0x10` | 4 | `u32` | `seq_number_bits` | Number of high bits in an LSN used for the wrap sequence number |
| `0x14` | 2 | `u16` | `restart_area_length` | Total byte length of `LFS_RESTART_AREA` + `LFS_CLIENT_RECORD[log_clients]` |
| `0x16` | 2 | `u16` | `client_array_offset` | Byte offset from start of `LFS_RESTART_AREA` to `LFS_CLIENT_RECORD[0]` (`0x30` in LFS 1.1; `0x40` in LFS 2.0) |
| `0x18` | 8 | `i64` | `file_size` | Usable `$LogFile` size in bytes (multiple of `log_page_size`) |
| `0x20` | 4 | `u32` | `last_lsn_data_length` | Byte length of the client data for `current_lsn` (excluding `LFS_RECORD_HEADER`) |
| `0x24` | 2 | `u16` | `record_header_length` | Size of `LFS_RECORD_HEADER` (`0x30` = 48 bytes) |
| `0x26` | 2 | `u16` | `log_page_data_offset` | Byte offset to first log record within an `RCRD` page (`0x40` for 4 KB pages) |
| `0x28` | 4 | `u32` | `restart_log_open_count` | Monotonic counter incremented on each mount/open |
| `0x2C` | 4 | `u32` | `reserved` | Zero-padded (LFS 2.0 places additional alignment/version fields between `0x30` and `client_array_offset`) |

#### `LFS_CLIENT_RECORD`

Located at `restart_offset + client_array_offset` (160 bytes = `0xA0` per entry):

| Offset | Size | Type | Field | Description |
| :--- | :--- | :--- | :--- | :--- |
| `0x00` | 8 | `i64` | `oldest_lsn` | Oldest LSN still required by this client (lower bound of active log) |
| `0x08` | 8 | `i64` | `client_restart_lsn` | LSN of the latest `NTFS_RESTART_AREA` (`LfsClientRestart`) record; `0` if none |
| `0x10` | 2 | `u16` | `prev_client` | Previous client index (`0xFFFF` = none) |
| `0x12` | 2 | `u16` | `next_client` | Next client index (`0xFFFF` = none) |
| `0x14` | 2 | `u16` | `seq_number` | Client incarnation sequence number |
| `0x16` | 2 | `u16` | `align_word` | Padding (`0`) |
| `0x18` | 4 | `u32` | `align_dword` | Padding (`0`) |
| `0x1C` | 4 | `u32` | `client_name_length` | Byte length of `client_name` (`8` for `"NTFS"`) |
| `0x20` | 128 | `u16[64]` | `client_name` | UTF-16LE client name (`"NTFS"` = `4E 00 54 00 46 00 53 00`) |

#### LFS 1.1 vs LFS 2.0 Compatibility

| Property | LFS 1.1 (Windows XP–7) | LFS 2.0 (Windows 8/10/11) |
| :--- | :--- | :--- |
| `(major_version, minor_version)` | `(1, 1)` | `(2, 0)` |
| `usa_offset` in `RSTR` | `0x1E` | `0x28` |
| `restart_offset` (4 KB page) | `0x30` | `0x40` |
| `client_array_offset` | `0x30` | `0x40` |
| Clean-unmount flag | `client_in_use_list == 0xFFFF` or empty checkpoint tables | Adds `RESTART_VOLUME_IS_CLEAN` (`0x0002`) in `LFS_RESTART_AREA.flags` (`1` = clean, `0` = dirty/mounted) |
| 4Kn sector support | 512-byte sectors assumed | Supports 4096-byte physical sectors |

**Driver Interoperability Rule:**
- The driver MUST support reading both LFS 1.1 and LFS 2.0.
- On mount, preserve the volume's existing LFS version when writing checkpoints/unmount restart pages (do NOT silently upgrade a 1.1 volume to 2.0 or downgrade a 2.0 volume to 1.1, mirroring `NtfsDisableLfsUpgrade` / `NtfsDisableLfsDowngrade`).
- If `$LogFile` is completely filled with `0xFF` (freshly formatted or reset by `chkdsk`), initialize valid LFS 1.1 (for 512-byte sectors) or LFS 2.0 (for 4Kn sectors) restart pages before logging.

#### Ping-Pong Dual Restart Page Selection

When opening `$LogFile`:
1. Read Page 0 and Page 1.
2. If both pages are all `0xFF`, `$LogFile` is virgin/reset (clean, no replay needed).
3. Validate each page independently:
   - `magic` is `"RSTR"` (if `"CHKD"`, treat as reset/checked by `chkdsk`).
   - USA fixup succeeds.
   - `major_version` is `1` (with `minor_version == 1`) or `2` (with `minor_version == 0`).
   - `system_page_size` and `log_page_size` are valid powers of 2.
   - `restart_offset + restart_area_length <= system_page_size`.
   - `file_size <= $LogFile.data_size`.
4. If both Page 0 and Page 1 are valid:
   - Select the page with the **higher `current_lsn`** (breaking ties with higher `restart_log_open_count`).
5. If only one page is valid, select the valid page (the other suffered a torn write).
6. If neither page is valid, refuse RW mount and direct the user to run `ntfs-chkdsk`.

#### LSN Encoding & Circular Wrap-Around

An LSN is a 64-bit signed integer packing a **sequence number** (high `seq_number_bits` bits) and a **file offset divided by 8** (low `64 - seq_number_bits` bits, since all log records are 8-byte aligned):

```
seq_number_bits = 64 - file_size_bits + 3
  where file_size_bits = ceil(log2(file_size))   (smallest b such that 2^b >= file_size)

lsn_to_seq_number(lsn)  = (u64)lsn >> (64 - seq_number_bits)
lsn_to_file_offset(lsn) = ((u64)lsn << seq_number_bits) >> (seq_number_bits - 3)
make_lsn(seq, offset)   = (i64)(((u64)seq << (64 - seq_number_bits)) | ((u64)offset >> 3))
```

**Wrap-Around Rule:**
- The circular ring spans byte offsets `[4 * log_page_size, file_size)`.
- When advancing past the last page (`file_size - log_page_size`), the next page wraps to `4 * log_page_size` and `seq_number` increments by `1`.
- Because `seq_number` increases monotonically on every wrap, `lsn_a < lsn_b` is always a valid chronological comparison across wrap-around boundaries.

### 1.3 `RCRD` — Log Record Pages & Multi-Page Records

#### `LFS_RECORD_PAGE_HEADER`

Located at byte 0 of every `RCRD` page (Pages 2..N-1):

| Offset | Size | Type | Field | Description |
| :--- | :--- | :--- | :--- | :--- |
| `0x00` | 4 | `u8[4]` | `magic` | `"RCRD"` (`0x44524352`) |
| `0x04` | 2 | `u16` | `usa_offset` | Byte offset of USA (`0x28` for standard layout) |
| `0x06` | 2 | `u16` | `usa_count` | `1 + (log_page_size / 512)` (e.g., `9` for 4 KB) |
| `0x08` | 8 | `i64` | `copy.last_lsn` / `copy.file_offset` | On ring pages (Pages `4..N-1`): highest LSN on this page (`last_lsn`). On Tail Copy pages (Pages `2..3`): target byte offset in ring (`file_offset`). |
| `0x10` | 4 | `u32` | `flags` | Bit `0x00000001`: `LOG_PAGE_LOG_RECORD_END` (at least one record ends on this page) |
| `0x14` | 2 | `u16` | `page_count` | Total pages spanned by a multi-page record (`1` for single-page) |
| `0x16` | 2 | `u16` | `page_position` | 1-based index of this page within a multi-page record (`1 .. page_count`) |
| `0x18` | 2 | `u16` | `next_record_offset` | Byte offset of the first free byte (next record start) on this page |
| `0x1A` | 2 | `u16` | `word_align` | Padding (`0`) |
| `0x1C` | 4 | `u32` | `dword_align` | Padding (`0`) |
| `0x20` | 8 | `i64` | `last_end_lsn` | LSN of the last log record that **ends** on this page |
| `usa_offset` | `2 * usa_count` | `u16[]` | `usa` | Update Sequence Array |

Log record payloads begin at `log_page_data_offset` (typically `0x40`) and are 8-byte aligned.

#### Multi-Page Log Records

When a record's `sizeof(LFS_RECORD_HEADER) + client_data_length` exceeds the remaining space on the current page:
1. `LFS_RECORD_HEADER.flags` sets `LOG_RECORD_MULTI_PAGE` (`0x0001`).
2. The payload fills the current page up to `log_page_size`, then continues at byte offset `log_page_data_offset` of the next circular page (wrapping from `file_size - log_page_size` to `4 * log_page_size` with `seq_number + 1`).
3. Intermediate pages that contain only middle bytes of a multi-page record have `LOG_PAGE_LOG_RECORD_END` **cleared** (`0`).
4. The final page where the record terminates sets `LOG_PAGE_LOG_RECORD_END` (`1`), updates `last_end_lsn`, and sets `next_record_offset` to the 8-byte-aligned offset immediately following the record's end.
5. Reassembly during read/recovery concatenates slices `[start_off .. log_page_size)` from the first page, `[log_page_data_offset .. log_page_size)` from intermediate pages, and `[log_page_data_offset .. end_off)` from the final page, **after** applying USA fixups to each page individually.

#### Tail Copy Page Reconciliation During Recovery

Before scanning the ring buffer during recovery (when `RESTART_SINGLE_PAGE_IO` is NOT set):
1. Read Pages 2 and 3. For each page with valid `"RCRD"` magic and valid USA fixup:
   - Let `target_off = page.copy.file_offset`.
   - Verify `target_off` is page-aligned and within `[4 * log_page_size, file_size)`.
   - Read the existing ring page at `target_off`.
   - If the ring page fails USA fixup, OR has a lower `last_end_lsn` than the tail copy page (and the tail copy's `last_end_lsn` has a valid sequence number matching `target_off`), treat the tail copy page as the authoritative contents of `target_off` (and write it back to `target_off` with `copy.last_lsn = last_end_lsn`).

### 1.4 Log Record Header & NTFS Redo/Undo Operation Codes

#### `LFS_RECORD_HEADER` (48 bytes = `0x30`)

| Offset | Size | Type | Field | Description |
| :--- | :--- | :--- | :--- | :--- |
| `0x00` | 8 | `i64` | `this_lsn` | LSN of this log record |
| `0x08` | 8 | `i64` | `client_previous_lsn` | Previous LSN belonging to the same transaction (`0` if first) |
| `0x10` | 8 | `i64` | `client_undo_next_lsn` | Next LSN to undo if transaction aborts (used by CLRs to skip already-undone records) |
| `0x18` | 4 | `u32` | `client_data_length` | Byte length of client payload immediately following this header |
| `0x1C` | 2 | `u16` | `client_seq_number` | Client sequence number (must match `LFS_CLIENT_RECORD.seq_number`) |
| `0x1E` | 2 | `u16` | `client_index` | Client array index (`0` for NTFS) |
| `0x20` | 4 | `u32` | `record_type` | `1` = `LfsClientRecord` (NTFS log op), `2` = `LfsClientRestart` (NTFS checkpoint) |
| `0x24` | 4 | `u32` | `transaction_id` | Byte offset of this transaction's entry in the Transaction Table |
| `0x28` | 2 | `u16` | `flags` | Bit `0x0001`: `LOG_RECORD_MULTI_PAGE` |
| `0x2A` | 6 | `u16[3]` | `reserved` | Alignment padding (`0`) |

#### `NTFS_LOG_RECORD_HEADER` (40 bytes fixed + LCN array)

Immediately follows `LFS_RECORD_HEADER` when `record_type == LfsClientRecord (1)`:

| Offset | Size | Type | Field | Description |
| :--- | :--- | :--- | :--- | :--- |
| `0x00` | 2 | `u16` | `redo_operation` | NTFS redo opcode (see table below) |
| `0x02` | 2 | `u16` | `undo_operation` | NTFS undo opcode (see table below) |
| `0x04` | 2 | `u16` | `redo_offset` | Byte offset from start of `NTFS_LOG_RECORD_HEADER` to redo payload |
| `0x06` | 2 | `u16` | `redo_length` | Byte length of redo payload |
| `0x08` | 2 | `u16` | `undo_offset` | Byte offset from start of `NTFS_LOG_RECORD_HEADER` to undo payload |
| `0x0A` | 2 | `u16` | `undo_length` | Byte length of undo payload |
| `0x0C` | 2 | `u16` | `target_attribute` | Byte offset of target attribute entry in Open Attribute Table (OAT) |
| `0x0E` | 2 | `u16` | `lcns_to_follow` | Number of `i64` LCNs in `lcns_for_page[]` |
| `0x10` | 2 | `u16` | `record_offset` | Byte offset within target FRS or `INDX` block |
| `0x12` | 2 | `u16` | `attribute_offset` | Byte offset within target attribute (or value) |
| `0x14` | 2 | `u16` | `cluster_block_offset` | Offset in 512-byte blocks within the target cluster |
| `0x16` | 2 | `u16` | `target_block_size` | Size of target record/block in 512-byte blocks (e.g., `2` for 1024-byte FRS, `8` for 4096-byte INDX) |
| `0x18` | 8 | `i64` | `target_vcn` | Starting VCN of the target page within `target_attribute` |
| `0x20` | `8 * lcns_to_follow` | `i64[]` | `lcns_for_page` | Physical LCNs backing `target_vcn` (contiguous run count = `lcns_to_follow`) |

#### NTFS Redo / Undo Operation Codes

| Code | Name | Target | Redo / Undo Semantics & Payload |
| :--- | :--- | :--- | :--- |
| `0x00` | `Noop` | None | No operation (used when only redo or only undo is needed). |
| `0x01` | `CompensationLogRecord` | Any | Marks a CLR written during Undo; `undo_operation` is `0x01`, `redo_operation` carries the inverse op applied. |
| `0x02` | `InitializeFileRecordSegment` | `$MFT` | Initializes an FRS at `target_vcn`/`cluster_block_offset` with the `FILE` header and initial attributes in payload. |
| `0x03` | `DeallocateFileRecordSegment` | `$MFT` | Clears `FRS_IN_USE` (`0x0001`) flag in target FRS header. |
| `0x04` | `WriteEndOfFileRecordSegment` | `$MFT` | Overwrites FRS bytes from `record_offset` to end of attribute list (including `0xFFFFFFFF` end marker) and updates `bytes_in_use`. |
| `0x05` | `CreateAttribute` | `$MFT` | Inserts a new attribute record (payload) at `record_offset` in target FRS, shifting subsequent attributes right and updating `bytes_in_use`. |
| `0x06` | `DeleteAttribute` | `$MFT` | Removes attribute at `record_offset` in target FRS, shifting subsequent attributes left and updating `bytes_in_use`. |
| `0x07` | `UpdateResidentValue` | `$MFT` | Overwrites `length` bytes at `record_offset + attribute_offset` inside a resident attribute value (adjusting `value_length` and attribute/FRS size if resized). |
| `0x08` | `UpdateNonresidentValue` | Any non-res | Overwrites `length` bytes at `cluster_block_offset * 512 + attribute_offset` in the target non-resident stream page. |
| `0x09` | `UpdateMappingPairs` | `$MFT` | Replaces mapping pairs (data runlist) at `record_offset + attribute_offset` in a non-resident attribute header, resizing attribute and updating `highest_vcn` if needed. |
| `0x0A` | `DeleteDirtyClusters` | Volume | Payload is array of `{lcn: i64, count: i64}` ranges; removes matching pages from DPT so freed clusters are not replayed over newly allocated data. |
| `0x0B` | `SetNewAttributeSizes` | `$MFT` | Updates `{allocated_size: i64, data_size: i64, initialized_size: i64}` (24 bytes) in non-resident attribute header at `record_offset`. |
| `0x0C` | `AddIndexEntryRoot` | `$MFT` (`$I30`) | Inserts an index entry (payload) at `record_offset + attribute_offset` inside `$INDEX_ROOT`, shifting tail right and updating `index_length` and FRS `bytes_in_use`. |
| `0x0D` | `DeleteIndexEntryRoot` | `$MFT` (`$I30`) | Deletes index entry at `record_offset + attribute_offset` in `$INDEX_ROOT`, shifting tail left. |
| `0x0E` | `AddIndexEntryAllocation` | `$I30` `INDX` | Inserts an index entry (payload) at `record_offset` inside an `INDX` buffer, shifting tail right and updating `INDX` `index_length`. |
| `0x0F` | `DeleteIndexEntryAllocation` | `$I30` `INDX` | Deletes index entry at `record_offset` in an `INDX` buffer, shifting tail left. |
| `0x10` | `WriteEndOfIndexBuffer` | `$I30` `INDX` | Overwrites `INDX` buffer from `record_offset` to end of entries and updates `index_length`. |
| `0x11` | `SetIndexEntryVcnRoot` | `$MFT` (`$I30`) | Updates the 8-byte sub-node VCN at the end of an `$INDEX_ROOT` entry. |
| `0x12` | `SetIndexEntryVcnAllocation` | `$I30` `INDX` | Updates the 8-byte sub-node VCN at the end of an `INDX` entry. |
| `0x13` | `UpdateFileNameRoot` | `$MFT` (`$I30`) | Updates duplicated file metadata (timestamps, sizes, flags) inside an `$INDEX_ROOT` `$FILE_NAME` entry. |
| `0x14` | `UpdateFileNameAllocation` | `$I30` `INDX` | Updates duplicated file metadata inside an `INDX` `$FILE_NAME` entry. |
| `0x15` | `SetBitsInNonresidentBitMap` | `$Bitmap` / `$MFT:$BITMAP` | Payload: `{start_bit: u32, bit_count: u32}` (relative to `target_vcn` page). Sets `bit_count` bits starting at `start_bit` to `1`. |
| `0x16` | `ClearBitsInNonresidentBitMap` | `$Bitmap` / `$MFT:$BITMAP` | Payload: `{start_bit: u32, bit_count: u32}`. Clears `bit_count` bits starting at `start_bit` to `0`. |
| `0x17` | `HotFix` | Any | Records relocation of bad cluster(s) in `lcns_for_page` to replacement cluster(s). |
| `0x18` | `EndTopLevelAction` | Txn | Marks end of an atomic sub-action (nested top-level action); sets `client_undo_next_lsn` to bypass intermediate undos on rollback. |
| `0x19` | `PrepareTransaction` | Txn | Transitions transaction state to `TransactionPrepared (2)`. |
| `0x1A` | `CommitTransaction` | Txn | Transitions transaction state to `TransactionCommitted (3)`. |
| `0x1B` | `ForgetTransaction` | Txn | Removes completed transaction from the Transaction Table. |
| `0x1C` | `OpenNonresidentAttribute` | OAT | Registers an attribute in the Open Attribute Table (OAT) at index `target_attribute`. |
| `0x1D` | `OpenAttributeTableDump` | Checkpoint | Full serialized OAT (`RESTART_TABLE`) written during a checkpoint. |
| `0x1E` | `AttributeNamesDump` | Checkpoint | Serialized list of `{oat_index: u16, name_len: u16, name_utf16[]}` for named attributes in OAT. |
| `0x1F` | `DirtyPageTableDump` | Checkpoint | Full serialized DPT (`RESTART_TABLE`) written during a checkpoint. |
| `0x20` | `TransactionTableDump` | Checkpoint | Full serialized TT (`RESTART_TABLE`) written during a checkpoint. |
| `0x21` | `UpdateRecordDataRoot` | `$MFT` | Updates data payload of a non-filename index entry (e.g., `$SII`, `$SDH`, `$O`, `$R`) in `$INDEX_ROOT`. |
| `0x22` | `UpdateRecordDataAllocation` | `INDX` | Updates data payload of a non-filename index entry in an `INDX` allocation block. |
| `0x23` | `UpdateRelativeDataInIndex` | `$MFT`/`INDX` | NTFS 3.1+ relative-offset update inside an index entry. |
| `0x24` | `UpdateRelativeDataInIndex2` | `$MFT`/`INDX` | NTFS 3.1+ secondary relative-offset index update. |
| `0x25` | `ZeroEndOfFileRecord` | `$MFT` | Zeros unused tail bytes of an FRS from `record_offset` to `bytes_allocated`. |

### 1.5 Checkpoint Records (`NTFS_RESTART_AREA`) & Runtime Tables

Every periodic or unmount checkpoint writes up to four dump records (`0x1D`, `0x1E`, `0x1F`, `0x20`) followed by a `LfsClientRestart` (`record_type = 2`) record containing `NTFS_RESTART_AREA`:

| Offset | Size | Type | Field | Description |
| :--- | :--- | :--- | :--- | :--- |
| `0x00` | 4 | `u32` | `major_version` | `0` (NTFS 3.0/3.1 standard) or `1` (with USN fields) |
| `0x04` | 4 | `u32` | `minor_version` | `0` |
| `0x08` | 8 | `i64` | `start_of_checkpoint` | LSN at which the checkpoint began (Analysis Pass start LSN) |
| `0x10` | 8 | `i64` | `open_attribute_table_lsn` | LSN of `OpenAttributeTableDump` (`0` if empty) |
| `0x18` | 8 | `i64` | `attribute_names_lsn` | LSN of `AttributeNamesDump` (`0` if empty) |
| `0x20` | 8 | `i64` | `dirty_page_table_lsn` | LSN of `DirtyPageTableDump` (`0` if empty) |
| `0x28` | 8 | `i64` | `transaction_table_lsn` | LSN of `TransactionTableDump` (`0` if empty) |
| `0x30` | 4 | `u32` | `open_attribute_table_length` | Byte length of OAT dump |
| `0x34` | 4 | `u32` | `attribute_names_length` | Byte length of Attribute Names dump |
| `0x38` | 4 | `u32` | `dirty_page_table_length` | Byte length of DPT dump |
| `0x3C` | 4 | `u32` | `transaction_table_length` | Byte length of TT dump |
| `0x40` | 8 | `u64` | `usn_journal_reference` | (v1.0+) MFT file reference of `$UsnJrnl` (`0` if absent) |
| `0x48` | 8 | `i64` | `lowest_open_usn` | (v1.0+) Lowest active USN |

#### `RESTART_TABLE` Common Header (24 bytes = `0x18`)

All three tables (OAT, DPT, TT) begin with this header followed by `number_entries` fixed-size slots of `entry_size` bytes:

| Offset | Size | Type | Field |
| :--- | :--- | :--- | :--- |
| `0x00` | 2 | `u16` | `entry_size` |
| `0x02` | 2 | `u16` | `number_entries` |
| `0x04` | 2 | `u16` | `number_allocated` |
| `0x06` | 6 | `u16[3]` | `reserved` |
| `0x0C` | 4 | `u32` | `free_goal` |
| `0x10` | 4 | `u32` | `first_free` (`0` = none; else byte offset from start of table) |
| `0x14` | 4 | `u32` | `last_free` |

An entry slot is **allocated** if its first `u32` (`allocated_or_next_free`) equals `0xFFFFFFFF` (`RESTART_ENTRY_ALLOCATED`).

- **Open Attribute Table (OAT) Entry** (`entry_size = 0x28` on 32-bit / NTFS 3.0 or `0x2C` on NTFS 3.1+):
  - `allocated_or_next_free: u32`, `bytes_per_index_buffer: u32`, `attribute_type_code: u32`, `dirty_pages_seen: u8`, `reserved[3]`, `file_reference: u64`, `lsn_of_open_record: i64`, `attribute_name_len/ptr` (resolved via `AttributeNamesDump`).
- **Dirty Page Table (DPT) Entry** (`entry_size = 0x28` + LCN array):
  - `allocated_or_next_free: u32`, `target_attribute: u32` (OAT offset), `length_of_transfer: u32`, `lcns_to_follow: u32`, `reserved: u32`, `vcn: i64`, `oldest_lsn: i64`, `lcns_for_page[lcns_to_follow]: i64[]`.
- **Transaction Table (TT) Entry** (`entry_size = 0x28`):
  - `allocated_or_next_free: u32`, `transaction_state: u8` (`0=Uninitialized`, `1=Active`, `2=Prepared`, `3=Committed`), `reserved[3]`, `first_lsn: i64`, `previous_lsn: i64`, `undo_next_lsn: i64`, `undo_records: u32`, `undo_bytes: u32`.

### 1.6 Dirty-Volume Recovery Algorithm (3-Pass ARIES)

When mounting a volume whose `$LogFile` is **dirty** (active client with non-zero `client_restart_lsn` and non-empty DPT/TT, or `RESTART_VOLUME_IS_CLEAN` (`0x0002`) cleared on LFS 2.0+, or `VOLUME_IS_DIRTY` set in `$Volume`):

1. **Pre-Flight:**
   - Select the authoritative `RSTR` page (Section 1.2) and reconcile Tail Copy pages 2 & 3 (Section 1.3).
   - Locate the `"NTFS"` client record. If `client_restart_lsn == 0`, the log is empty/clean; skip recovery.
   - Read the `LfsClientRestart` record at `client_restart_lsn` to obtain `NTFS_RESTART_AREA`.
   - If all four table LSNs are `0` AND no log records exist after `start_of_checkpoint` (and on LFS 2.0+, `RESTART_VOLUME_IS_CLEAN` (`0x0002`) is set), the volume is **clean**.

2. **Pass 1 — Analysis Pass:**
   - Load OAT, Attribute Names, DPT, and TT from their checkpoint LSNs (if non-zero).
   - Scan forward sequentially from `start_of_checkpoint` reading each `LfsClientRecord` until the end of the valid log (stop when a page fails USA fixup, has a mismatched sequence number for its offset, or `this_lsn` is not strictly increasing).
   - For each record with `transaction_id`:
     - If not in TT, insert as `TransactionActive`, `first_lsn = this_lsn`.
     - Update `previous_lsn = this_lsn`, `undo_next_lsn = (record.undo_operation == CLR) ? record.client_undo_next_lsn : this_lsn`.
     - If `redo_operation == PrepareTransaction (0x19)`: set state to `TransactionPrepared`.
     - If `redo_operation == CommitTransaction (0x1A)`: set state to `TransactionCommitted`.
     - If `redo_operation == ForgetTransaction (0x1B)`: remove entry from TT.
   - If `redo_operation == OpenNonresidentAttribute (0x1C)`: populate/update OAT entry at `target_attribute`.
   - If `redo_operation == DeleteDirtyClusters (0x0A)`: remove any DPT entries whose `lcns_for_page` intersect the deleted LCN ranges.
   - For any record modifying a page (`lcns_to_follow > 0` and `redo_operation != Noop`):
     - Look up `(target_attribute, target_vcn)` in DPT. If absent, insert with `oldest_lsn = this_lsn` and `lcns_for_page`.
   - Compute `redo_start_lsn = min(entry.oldest_lsn for entry in DPT)` (or end-of-log if DPT is empty).

3. **Pass 2 — Redo Pass:**
   - Scan forward from `redo_start_lsn` to end-of-log.
   - For each `LfsClientRecord` where `redo_operation != Noop`:
     - Ignore transaction-control and dump opcodes (`0x18..0x20`).
     - Look up `(target_attribute, target_vcn)` in DPT. Skip if not present OR if `this_lsn < dpt_entry.oldest_lsn`.
     - Read the target on-disk page using `lcns_for_page` (or OAT runlist for `$MFT` / `$Bitmap`). Verify and restore USA fixup (for `FILE` and `INDX` pages).
     - **Idempotency Guard:** For USA-protected pages (`FILE` and `INDX`), read the 8-byte `lsn` field at offset `0x08`. If `page.lsn >= this_lsn`, **skip** (already applied on disk).
     - Apply `redo_operation` to the in-memory page.
     - Update `page.lsn = this_lsn` (for `FILE`/`INDX` pages), mark page dirty.
   - Flush all dirtied metadata pages (with fresh USA fixups) to disk.

4. **Pass 3 — Undo Pass:**
   - Collect all TT entries whose state is `TransactionActive` or `TransactionPrepared` (i.e., uncommitted).
   - Initialize a max-heap of `(undo_next_lsn, txn_id)` across all uncommitted transactions.
   - While the heap is non-empty:
     - Pop the largest `lsn` (`txn_id`).
     - Read the log record at `lsn`.
     - If `record.undo_operation != Noop` and `record.undo_operation != CompensationLogRecord (0x01)`:
       - Apply `record.undo_operation` to the target page.
       - Append a Compensation Log Record (CLR) to `$LogFile` (`redo_operation = record.undo_operation`, `undo_operation = 0x01`, `client_undo_next_lsn = record.client_previous_lsn`) and set `page.lsn = clr_lsn`.
     - Determine `next_undo = (record.undo_operation == 0x01) ? record.client_undo_next_lsn : record.client_previous_lsn`.
     - If `next_undo > 0`, push `(next_undo, txn_id)` back onto the heap.
     - Else append `ForgetTransaction (0x1B)` for `txn_id` and remove from TT.
   - Flush `$LogFile`, flush all modified metadata pages to disk, write a **clean checkpoint** (Section 1.7), and clear `VOLUME_IS_DIRTY` in `$Volume` if no unrecoverable errors occurred.

### 1.7 Clean Unmount & Checkpointing Protocol (Windows Interoperability)

To guarantee that Windows 10/11 mounts a volume modified by `ntfs-fuse2` cleanly without triggering `chkdsk`:

#### Runtime Periodic Checkpointing
Trigger a checkpoint whenever:
- Active `$LogFile` usage (`current_lsn - oldest_lsn`) exceeds **25% of `file_size`**, OR
- A periodic timer (every **5 seconds** of write activity) expires, OR
- Before any `$LogFile` wrap-around would overwrite `oldest_lsn` (preventing `LogFileFull`).

Checkpoint sequence:
1. Flush dirty metadata pages whose `oldest_lsn` is near the log tail (`flush_to_lsn`).
2. Record `start_of_checkpoint = current_lsn`.
3. Write `OpenAttributeTableDump`, `AttributeNamesDump`, `DirtyPageTableDump`, and `TransactionTableDump` (omitting empty tables).
4. Write `LfsClientRestart` (`NTFS_RESTART_AREA`) referencing those dump LSNs.
5. Flush `$LogFile` to disk (`fdatasync`).
6. Advance `LFS_CLIENT_RECORD.client_restart_lsn` and `oldest_lsn`, write the next alternating `RSTR` page (Page 0 or Page 1) with valid USA fixup, and flush.

#### Clean Unmount Sequence
1. **Quiesce:** Stop accepting new mutating FUSE requests; drain all in-flight transactions.
2. **Flush Data:** Flush all dirty user `$DATA` streams to the block device (`fdatasync`).
3. **Flush Metadata:** Flush all dirty metadata pages (`$MFT`, `$MFTMirr`, `$Bitmap`, `$I30` `INDX` blocks, `$Secure`, `$UsnJrnl`) with valid USA fixups to disk; `fdatasync`.
4. **Write Clean Checkpoint:** Append an empty `LfsClientRestart` (`NTFS_RESTART_AREA` with `open_attribute_table_lsn = 0`, `attribute_names_lsn = 0`, `dirty_page_table_lsn = 0`, `transaction_table_lsn = 0`, `start_of_checkpoint = current_lsn`). Flush `$LogFile`.
5. **Commit Both `RSTR` Pages:** Update `LFS_RESTART_AREA`:
   - `current_lsn = clean_restart_lsn`
   - `client.client_restart_lsn = clean_restart_lsn`
   - `client.oldest_lsn = clean_restart_lsn`
   - **Set** `RESTART_VOLUME_IS_CLEAN` (`0x0002`) in `flags` (for LFS 2.0+; clear `0x0002` while mounted RW).
   - Write **both** Page 0 and Page 1 with valid USA fixups and `fdatasync`.
6. **Clear Dirty Flag:** Clear `VOLUME_IS_DIRTY` (`0x0001`) in `$Volume` (MFT #3) `$VOLUME_INFORMATION` if set, mirror MFT #3 to `$MFTMirr`, and perform final `fsync` on the block device.

---

## 2. Allocation & Space Management

### 2.1 `$Bitmap` Cluster Allocation Strategies

Volume cluster allocation is tracked by MFT #6 (`$Bitmap`), whose unnamed `$DATA` stream contains 1 bit per volume cluster:
- Bit index `c` is bit `(c & 7)` of byte `(c >> 3)` (LSB-first).
- `1` = allocated; `0` = free.
- **Tail padding invariant:** Bits from `total_clusters` through the end of the last allocated byte (and up to `data_size * 8`) MUST be set to `1` so the allocator never allocates clusters beyond the volume boundary.

#### MFT Zone Reservation (`NtfsMftZoneReservation`)

To prevent `$MFT` fragmentation, `Ntfs.sys` reserves a contiguous cluster region immediately following `$MFT` called the **MFT Zone**:

| `NtfsMftZoneReservation` Value | Reserved Fraction of Volume |
| :--- | :--- |
| `0` (unset) or `1` (Windows Default, Tier 1) | **12.5%** (1/8 of volume) |
| `2` (Tier 2) | **25.0%** (1/4 of volume) |
| `3` (Tier 3) | **37.5%** (3/8 of volume) |
| `4` (Tier 4) | **50.0%** (1/2 of volume) |

- **Placement:** Initially `[mft_zone_start, mft_zone_end)` begins right after the end of `$MFT`'s initial run (`mft_start_lcn + mft_initial_clusters`), clamped to `total_clusters`.
- **Policy:**
  - General file/directory allocations MUST exclude `[mft_zone_start, mft_zone_end)` whenever sufficient free clusters exist outside the zone.
  - `$MFT` expansion allocates **preferentially** from `[mft_zone_start, mft_zone_end)`.
- **Dynamic Shrink & Re-Establishment:**
  - When general allocation cannot be satisfied outside the MFT zone, shrink the MFT zone by **half** (releasing the upper half to general allocation) and retry; repeat until the zone reaches `0` if the volume is nearly full.
  - When clusters are freed and free space outside the zone recovers above the threshold, relocate/re-establish the MFT zone over the largest contiguous free run (preferring proximity to `$MFT`'s end).

#### Binned Free-Run Cache (`CachedRuns`) & Locality Heuristics

Mirroring `Ntfs.sys`'s `CachedRuns` architecture, the driver maintains an in-memory free-extent index built from `$Bitmap` (organized as a dual-indexed structure: an RB-tree by `lcn` for O(log N) coalescing on free, and size-binned buckets / RB-tree by `(length, lcn)` for fast best-fit lookup):

1. **Contiguous Extension (Priority 1):** When appending to an existing non-resident stream, check if the cluster immediately following the stream's last run (`last_lcn + last_len`) is free (and outside the MFT zone for non-MFT files). Extending in place avoids adding new mapping pairs.
2. **Locality Hint (Priority 2):** For new files or directories, start searching near a locality hint (parent directory's first LCN, or the volume's rolling allocation cursor) outside the MFT zone.
3. **Best-Fit / Contiguous Run (Priority 3):** Search the size-binned free-run cache for a single contiguous run of length `>= requested_clusters` (minimizing fragmentation).
4. **Multi-Extent Fallback (Priority 4):** If no single run suffices, greedily allocate the largest available contiguous runs outside the MFT zone until `requested_clusters` is met.
5. **MFT Zone Shrink Fallback (Priority 5):** Only if total free space outside the MFT zone is insufficient, shrink the MFT zone as described above and allocate.

#### Deallocation & TRIM Safety
- Setting/clearing bits in `$Bitmap` is logged via `SetBitsInNonresidentBitMap (0x15)` / `ClearBitsInNonresidentBitMap (0x16)`.
- **TRIM (`BLKDISCARD`) Ordering Rule:** Never issue `BLKDISCARD` for freed clusters until the freeing transaction is **committed and checkpointed** (or flushed in a clean state). Otherwise, a crash and undo pass could resurrect a file pointing to discarded/zeroed blocks. Batch TRIM ranges (configurable threshold, e.g., >= 1 MB) asynchronously.

### 2.2 `$MFT` Expansion & `$MFT` `$BITMAP`

MFT record allocation is tracked by the `$BITMAP` attribute (`0xB0`) on MFT #0 (`$MFT`):
- 1 bit per MFT record (`1` = in use, `0` = free).
- **Reserved System Records:** Records `0..15` (and `16..23` on NTFS 3.1 volumes) are reserved for system metadata files and MUST NEVER be allocated to user files. User file allocation starts at record `24`.

#### Expansion Protocol
When no free bit exists in `$MFT:$BITMAP`:
1. **Chunk Size:** Extend `$MFT` by a multiple of 16 MFT records (minimum 16 records = 16 KB for 1024-byte FRS; recommended 64–256 records = 64–256 KB per extension to amortize metadata updates).
2. **Cluster Allocation:** Allocate contiguous clusters from the **MFT Zone** (falling back to general free space if the zone is exhausted).
3. **Zero / Initialize New FRS Slots:** Write zeroed (or valid unused `FILE` records with `FRS_IN_USE = 0` and valid USA) blocks to the newly allocated clusters on disk **before** exposing them in `$MFT:$DATA`.
4. **Update `$MFT:$DATA`:** Append the new run(s) to `$MFT:$DATA`'s mapping pairs and advance `allocated_size`, `data_size`, and `initialized_size`.
5. **Expand `$MFT:$BITMAP`:** If the new record count exceeds `$MFT:$BITMAP`'s byte capacity (`data_size * 8`), extend `$MFT:$BITMAP` in 8-byte (64-record) increments, zero-initializing the newly added bitmap bytes.
6. **Self-Referencing Bootstrap Invariant:** If `$MFT` becomes heavily fragmented and requires an `$ATTRIBUTE_LIST` (`0x20`), the first `$DATA` attribute extent (covering MFT #0 itself and the `$ATTRIBUTE_LIST` clusters) MUST remain resident in MFT #0's base FRS so the volume can be bootstrapped without circular lookup.
7. **`$MFTMirr` Synchronization:** Whenever any record in `0 .. max(4, cluster_size / frs_size) - 1` (`$MFT`, `$MFTMirr`, `$LogFile`, `$Volume`) is modified, synchronously mirror the updated FRS bytes to `$MFTMirr` (MFT #1).

### 2.3 `$BadClus` Handling

MFT #8 (`$BadClus`) prevents NTFS from reusing physically damaged disk sectors:
- Contains a named `$DATA` stream `"$Bad"` (and an empty unnamed `$DATA` stream).
- `"$Bad"` is a **sparse** non-resident stream whose `data_size` and `allocated_size` equal `total_clusters * cluster_size`.
- Healthy clusters are unmapped (sparse holes). Every bad cluster at physical `LCN` is mapped as an allocated run at **`VCN == LCN`**, and its bit in `$Bitmap` is permanently set to `1`.
- **Runtime I/O Failure (`EIO`) Hot-Fix:**
  1. Mark the failing cluster(s) as `1` in `$Bitmap`.
  2. Insert run(s) at `VCN = LCN` into `$BadClus:$Bad` (updating its mapping pairs).
  3. If the failure occurred on a write (or a partially readable block), allocate healthy replacement cluster(s), write the data there, and update the owning file's mapping pairs (logging `HotFix (0x17)`). If unreadable on read, return `-EIO` to the caller.

### 2.4 Safe Write Ordering & Crash Consistency

#### Ordering Invariants
1. **Metadata WAL Ordering:** For any metadata update, the corresponding `$LogFile` record MUST be flushed to disk (`fdatasync`) before the modified metadata page is written to its home location.
2. **Data-Before-Metadata (Anti-Leak):** When allocating new clusters and writing user file data, flush the user data blocks to disk **before** committing the metadata update that advances `initialized_size` (VDL). This ensures a crash never exposes stale data from previously deleted files.

#### `allocated_size` vs `data_size` vs `initialized_size` (VDL) Semantics

Every non-resident attribute header stores three 64-bit size fields satisfying:
`0 <= initialized_size <= data_size <= allocated_size`

| Field | Semantics |
| :--- | :--- |
| `allocated_size` | Total backing space in bytes (multiple of `cluster_size`, or compression unit size for compressed/sparse attributes). |
| `data_size` | Logical end-of-file (EOF) returned by `stat()` / `getattr()`. |
| `initialized_size` | Valid Data Length (VDL): highest byte offset known to have been written on disk. |

**Mandatory Rules:**
- **Reads in `[initialized_size, data_size)`:** MUST return all-zero bytes directly from memory without reading uninitialized disk sectors.
- **Reads past `data_size`:** Return EOF (0 bytes).
- **Writes starting at `offset > initialized_size`:**
  1. Explicitly write zeros to disk for the gap `[initialized_size, offset)` (aligned to cluster/sector boundaries, using parallel zeroing workers for large gaps >= 1 MB).
  2. Flush the zeroed gap and the new write data `[offset, offset + len)`.
  3. Only then advance `initialized_size = max(initialized_size, offset + len)` and `data_size = max(data_size, offset + len)` in the attribute header (and update `$FILE_NAME` duplicated sizes on close/sync).
- **Truncate Down (`new_size < data_size`):**
  1. Clamp `initialized_size = min(initialized_size, new_size)`.
  2. Zero the tail bytes `[new_size, ceil_cluster(new_size))` in the new last cluster so a future extension cannot resurrect old tail bytes.
  3. Truncate excess runs from the mapping pairs, update `allocated_size`, and free the released clusters in `$Bitmap` within a single metadata transaction.

---

## 3. Compression

### 3.1 Native NTFS LZNT1 Compression

Native NTFS compression applies per-stream (typically the unnamed `$DATA` stream) when `ATTR_IS_COMPRESSED` (`0x0001`) is set in the attribute header `flags` (and `FILE_ATTRIBUTE_COMPRESSED = 0x00000800` in `$STANDARD_INFORMATION` for newly created/inherited streams).

- **Cluster Size Limit:** Standard Windows NTFS only supports native LZNT1 compression on volumes with `cluster_size <= 4096` bytes. Volumes with larger clusters reject `FSCTL_SET_COMPRESSION` (using WOF instead).
- **Non-Resident Header Extension:** When `compression_unit > 0`, the non-resident attribute header is **72 bytes** (`0x48`) instead of 64 bytes (`0x40`), adding `compressed_size: u64` at offset `0x40` (total on-disk allocated bytes across all non-sparse runs).

#### Compression Unit (CU) Geometry & Runlist Encoding

- `cu_clusters = 1 << compression_unit` (Windows default: `compression_unit = 4` -> **16 clusters per CU** = 64 KB on 4 KB clusters).
- `cu_bytes = cu_clusters * cluster_size`.
- Every CU occupies exactly `cu_clusters` VCNs in the runlist and takes one of three forms:
  1. **All-Zero (Sparse) CU:** A single sparse run of `cu_clusters` VCNs (no physical LCN). Reading returns `cu_bytes` of zeros.
  2. **Compressed CU:** One or more allocated physical runs totaling `k` clusters (`1 <= k < cu_clusters`), immediately followed by a sparse run of `cu_clusters - k` VCNs. The `k` allocated clusters contain an LZNT1-compressed stream.
  3. **Uncompressed (Raw) CU:** One or more allocated physical runs totaling `cu_clusters` clusters with **no** trailing sparse run. Stored as raw uncompressed bytes (NOT LZNT1-framed). Used whenever LZNT1 cannot save at least 1 full cluster.

#### LZNT1 Bitstream Format (4096-Byte Chunks)

A compressed CU encodes `cu_bytes / 4096` sequential 4096-byte chunks (e.g., 16 chunks for a 64 KB CU):

1. **Chunk Header (`u16` little-endian):**
   - If `header == 0x0000`: **End-of-CU terminator**. All remaining chunks in the CU are implicitly all-zero.
   - `payload_len = (header & 0x0FFF) + 1` (so total bytes consumed including 2-byte header = `payload_len + 2`).
   - `signature = (header >> 12) & 0x7`: MUST equal `0b011` (`3`).
   - `is_compressed = (header >> 15) & 0x1`:
     - `0`: **Uncompressed chunk** — copy `payload_len` bytes (typically `4096`, `header == 0x3FFF`) directly to output; zero-pad to 4096 if `payload_len < 4096`.
     - `1`: **Compressed chunk** — decode LZNT1 token stream until `payload_len` input bytes are consumed (or 4096 output bytes produced).

2. **Compressed Chunk Token Stream:**
   - Consists of repeating blocks: 1-byte `flag_byte` followed by up to 8 tokens (processed from bit 0 = LSB to bit 7 = MSB; stop immediately when input reaches `payload_len`).
   - **Flag bit == `0` (Literal):** Copy 1 byte from input to `out[out_pos++]`.
   - **Flag bit == `1` (Back-Reference Match):** Read 2-byte `token` (`u16` LE). The split between displacement bits and length bits varies dynamically with `out_pos` (current output offset within the 4096-byte chunk):

   | `out_pos` Range | `disp_bits` | `len_bits` | `l_mask` |
   | :--- | :--- | :--- | :--- |
   | `1 .. 16` | 4 | 12 | `0x0FFF` |
   | `17 .. 32` | 5 | 11 | `0x07FF` |
   | `33 .. 64` | 6 | 10 | `0x03FF` |
   | `65 .. 128` | 7 | 9 | `0x01FF` |
   | `129 .. 256` | 8 | 8 | `0x00FF` |
   | `257 .. 512` | 9 | 7 | `0x007F` |
   | `513 .. 1024` | 10 | 6 | `0x003F` |
   | `1025 .. 2048` | 11 | 5 | `0x001F` |
   | `2049 .. 4096` | 12 | 4 | `0x000F` |

   - `displacement = (token >> len_bits) + 1`
   - `length = (token & l_mask) + 3`
   - **Bounds Check:** Reject corrupt stream (`-EIO`) if `displacement > out_pos` or `out_pos + length > 4096`.
   - **Overlapping Copy Semantics:** Copy **byte-by-byte** (`for i in 0..length: out[out_pos + i] = out[out_pos + i - displacement]`) because `displacement < length` is valid and used heavily for run-length encoding (e.g., all-zero runs).

#### Read, Write & Partial-Overwrite Rules
- **Read:** Compute `cu_idx = offset / cu_bytes`. Inspect runlist for VCN `[cu_idx * cu_clusters, (cu_idx + 1) * cu_clusters)`:
  - All-sparse -> zero-fill.
  - Full `cu_clusters` allocated -> read raw clusters directly at exact offset.
  - `k < cu_clusters` allocated + trailing sparse -> read `k` clusters, decompress LZNT1 chunks up to needed chunk(s), slice requested range.
- **Write / Partial Overwrite (Delayed Allocation):**
  1. Buffer writes per-CU (64 KB) in memory before allocating clusters (matching `Ntfs.sys` delayed compression allocation).
  2. On partial overwrite of an existing CU, decompress the full CU into a 64 KB buffer, apply the write at `offset % cu_bytes`, and re-compress.
  3. If the entire 64 KB buffer is zero: encode as an all-sparse CU (freeing any previously allocated clusters for that CU).
  4. Else run LZNT1 across the 4 KB chunks (appending `0x0000` terminator if space permits). Let `k = ceil(compressed_bytes / cluster_size)`.
  5. If `k < cu_clusters`: allocate `k` clusters, write compressed bytes (zero-padding final cluster), encode runlist as `k` allocated + `cu_clusters - k` sparse.
  6. Else (`k >= cu_clusters`): allocate `cu_clusters` clusters, write raw uncompressed bytes, encode runlist as `cu_clusters` allocated (no sparse tail).
  7. Update `compressed_size` (sum of all allocated run bytes) and `data_size`/`initialized_size` atomically.

### 3.2 WOF / System Compression (Windows 10/11 CompactOS)

Windows 10/11 CompactOS and `compact /c /exe:*` compress files using the **Windows Overlay Filter (`wof.sys`)** rather than native LZNT1.

#### On-Disk Representation
A WOF-compressed file has three coordinated attributes in its MFT record:
1. **Unnamed `$DATA` stream:** Sparse (0 allocated clusters), with `data_size = uncompressed_file_size` and `allocated_size = 0`.
2. **Named `$DATA` ADS `"WofCompressedData"`:** Holds the chunk offset table + compressed chunks.
3. **`$REPARSE_POINT` (`0xC0`) with tag `IO_REPARSE_TAG_WOF` (`0x80000017`):**

| Offset | Size | Type | Field | Description |
| :--- | :--- | :--- | :--- | :--- |
| `0x00` | 4 | `u32` | `reparse_tag` | `0x80000017` (`IO_REPARSE_TAG_WOF`) |
| `0x04` | 2 | `u16` | `reparse_data_length` | Length of payload following `reserved` (typically `16` or `20` bytes) |
| `0x06` | 2 | `u16` | `reserved` | `0` |
| `0x08` | 4 | `u32` | `wof_version` | `1` (`WOF_CURRENT_VERSION`) |
| `0x0C` | 4 | `u32` | `wof_provider` | `2` (`WOF_PROVIDER_FILE`); `1` = `WOF_PROVIDER_WIM` (WIMBoot, external backing) |
| `0x10` | 4 | `u32` | `file_provider_version` | `1` (`FILE_PROVIDER_CURRENT_VERSION`) |
| `0x14` | 4 | `u32` | `algorithm` | Compression algorithm ID (see table below) |
| `0x18` | 4 | `u32` | `flags` | Optional (`0` if `reparse_data_length >= 20`) |

| Algorithm ID | Constant | Format | Chunk Size |
| :--- | :--- | :--- | :--- |
| `0` | `FILE_PROVIDER_COMPRESSION_XPRESS4K` | MS-XCA XPRESS Huffman | 4,096 bytes (4 KB) |
| `1` | `FILE_PROVIDER_COMPRESSION_LZX` | MS-XCA LZX | 32,768 bytes (32 KB) |
| `2` | `FILE_PROVIDER_COMPRESSION_XPRESS8K` | MS-XCA XPRESS Huffman | 8,192 bytes (8 KB) |
| `3` | `FILE_PROVIDER_COMPRESSION_XPRESS16K` | MS-XCA XPRESS Huffman | 16,384 bytes (16 KB) |

#### `WofCompressedData` Stream Layout

Let `U = unnamed_$DATA.data_size` (uncompressed size), `C = chunk_size`, and `N = ceil(U / C)` (number of chunks):
- If `U == 0`: no chunks, stream is empty.
- **Chunk Offset Table** at byte `0` of `WofCompressedData`:
  - Contains `N - 1` entries (`0` entries if `N == 1`).
  - **Entry Width:** `u32` (4 bytes) if `U <= 0xFFFFFFFF` (4 GB - 1); `u64` (8 bytes) if `U > 0xFFFFFFFF`.
  - `table_size = (N - 1) * entry_width`.
  - Entry `table[i]` (`0 <= i < N - 1`) stores the **end offset** of chunk `i` relative to `table_size` (the start of compressed chunk data).
  - For chunk `i` (`0 <= i < N`):
    - `start = (i == 0) ? 0 : table[i - 1]`
    - `end = (i == N - 1) ? (wof_stream_size - table_size) : table[i]`
    - `comp_len = end - start`, located at byte `table_size + start` in `WofCompressedData`.
    - `uncomp_len = (i == N - 1 && (U % C) != 0) ? (U % C) : C`.
  - **Uncompressed Chunk Rule:** If `comp_len == uncomp_len`, the chunk is stored **raw** (uncompressed) and copied verbatim without invoking the decompressor.
  - **Decompression Formats:**
    - **XPRESS Huffman (`0, 2, 3`):** Standard MS-XCA XPRESS Huffman stream: 256-byte header containing 512 4-bit canonical Huffman code lengths (symbols `0..255` = literals, `256..511` = LZ77 match tokens encoding `(log2_offset << 4) | len_nibble`), followed by 16-bit-word MSB-first bitstream.
    - **LZX (`1`):** Standard MS-XCA LZX stream (32 KB window, block types 1=verbatim, 2=aligned-offset, 3=uncompressed; E8 jump translation is **not** applied to WOF streams).

#### Read & Write (Decompression-on-Write) Semantics
- **Read:** Transparently intercept reads on any file with `IO_REPARSE_TAG_WOF` (`provider == 2`). Report `st_size = U` in `getattr()`. Decompress only the chunks intersecting `[offset, offset + len)` and cache decompressed chunks in the page cache.
- **Write / Truncate / Decompression-on-Write (Matching `wof.sys`):**
  WOF-compressed files do **not** support in-place compressed writes. On the first mutating operation (`write`, `truncate`, `fallocate`, or writable `open` followed by write):
  1. Decompress the entire `WofCompressedData` stream into newly allocated clusters on the unnamed `$DATA` stream and flush the uncompressed data to disk (`fdatasync`).
  2. In a single journaled metadata transaction:
     - Commit the unnamed `$DATA` runlist and `initialized_size = data_size = U`.
     - Delete the `$REPARSE_POINT` attribute and clear `FILE_ATTRIBUTE_REPARSE_POINT` (`0x0400`) in `$STANDARD_INFORMATION` and `$FILE_NAME` index entries.
     - Delete the `"WofCompressedData"` `$DATA` ADS and free its clusters in `$Bitmap`.
  3. Proceed with the user's write or truncate operation normally.
  - **Crash Safety:** Because step 1 writes and flushes the uncompressed data before step 2 removes the reparse point and `WofCompressedData`, a crash during decompression leaves the original WOF file intact; a crash after step 2 leaves the fully decompressed file intact.

---

## 4. Performance & Caching Architecture

### 4.1 `Ntfs.sys` Performance Architecture

`Ntfs.sys` achieves near-raw-disk throughput and low metadata latency through six cooperating subsystems:

1. **MFT Record Cache:** `$MFT` is cached as a regular kernel stream (`CcMapData` / `CcPinRead` in 256 KB views). Fast-path `stat`/metadata queries (`NtfsFillStatInfoFromMftRecord`) read `$STANDARD_INFORMATION` and `$DATA` sizes directly from the cached base FRS without opening full FCBs whenever no `$ATTRIBUTE_LIST` or non-resident reparse point is present.
2. **Runlist / MCB Extent Cache:** Non-resident mapping pairs are decoded once on open into an in-memory sorted `(VCN -> LCN, length)` array (`FsRtlLargeMcb`) supporting O(log E) binary search and O(1) sequential-access cursor hits.
3. **Directory `$I30` B+ Tree Cache:** `$INDEX_ROOT` stays cached with the directory FCB; `$INDEX_ALLOCATION` `INDX` blocks are cached in a page cache keyed by `(dir_mft_no, vcn)` so repeated path lookups avoid disk I/O.
4. **`$Bitmap` Free-Extent Cache:** Rather than linearly scanning `$Bitmap` on every allocation, `Ntfs.sys` caches free runs in size-binned tables (`CachedRuns`), maintaining separate awareness of the MFT zone.
5. **Read-Ahead & Write-Back Coalescing:** Sequential reads trigger asynchronous read-ahead (`CcSetReadAheadGranularity` scaling up to 256 KB–1 MB); small writes coalesce in the page cache and flush asynchronously via parallel flush workers (`NtfsParallelFlushWorkers`). Large VDL zero-fills are offloaded to parallel zeroing workers (`NtfsParallelZeroWorkers`).
6. **Fine-Grained Locking:**
   - Volume-level `VCB` rwlock: acquired **shared** for normal file/dir operations, **exclusive** only for mount, unmount, and volume-wide checkpoint/freeze.
   - Per-file two-level locking: `MainResource` (namespace, attributes, extent mutations) + `PagingIoResource` (data I/O and truncation serialization) to prevent deadlocks between flush and metadata operations.
   - Dedicated locks for `$Bitmap`, `$MFT` allocation, and `$LogFile` tail append.

### 4.2 Translation to FUSE3 Low-Level Driver (`fuse_lowlevel_ops`)

To achieve Windows-comparable throughput on Linux, the driver MUST use the **FUSE3 low-level API** (`fuse_lowlevel.h`), mapping `fuse_ino_t` directly to the 48-bit MFT record number (`FUSE_ROOT_ID (1)` mapped to MFT #5 root directory).

#### FUSE3 Capabilities & `fuse_conn_info` Negotiation

| Capability / Parameter | Setting | Rationale |
| :--- | :--- | :--- |
| `FUSE_CAP_WRITEBACK_CACHE` | **Enable** (RW mounts) | Coalesces small writes in the Linux kernel page cache before issuing large `write()` calls to userspace; dramatically reduces FUSE context switches. Requires strict handling of `FUSE_SETATTR_SIZE`, `O_APPEND`, and `mtime`/`ctime` updates from kernel. |
| `FUSE_CAP_ASYNC_READ` | **Enable** | Allows the kernel to issue multiple concurrent read-ahead requests in parallel. |
| `FUSE_CAP_SPLICE_WRITE` / `SPLICE_READ` / `SPLICE_MOVE` | **Enable** (when kernel supports) | Zero-copy transfer between `/dev/fuse` and pipe/buffer pools, avoiding user-space `memcpy` on large I/O. |
| `FUSE_CAP_PARALLEL_DIROPS` | **Enable** | Enables concurrent `lookup`, `create`, `unlink`, and `rename` within the same directory (backed by per-directory rwlocks). |
| `FUSE_CAP_READDIRPLUS` + `FUSE_CAP_READDIRPLUS_AUTO` | **Enable** | Populates kernel dentry and inode caches during `readdir` in a single pass, eliminating N+1 `lookup`/`getattr` round-trips for `ls -l` and `find`. |
| `FUSE_CAP_ATOMIC_O_TRUNC` | **Enable** | Handles `O_TRUNC` atomically inside `open()` without a separate `setattr` round-trip. |
| `FUSE_CAP_AUTO_INVAL_DATA` | **Enable** | Keeps kernel page cache coherent when `mtime` or `size` changes. |
| `max_write` | **1,048,576** (1 MB, or kernel max `FUSE_MAX_MAX_PAGES * PAGE_SIZE`) | Maximizes payload per FUSE write request (replaces deprecated FUSE2 `FUSE_CAP_BIG_WRITES`). |
| `max_readahead` | **1,048,576 – 4,194,304** (1–4 MB) | Enables deep sequential read-ahead on NVMe/SSD/HDD. |
| `max_background` / `congestion_threshold` | **64–128** / **48–96** | Sustains high queue depth for concurrent async I/O. |

#### Kernel Dentry, Attribute & Page Caching
- **Exclusive Block Device Assumption:** For a locally mounted NTFS block device (no external writers), set `attr_timeout = 30.0s`, `entry_timeout = 30.0s`, and `negative_timeout = 5.0s` (configurable via mount options, `0.0s` if strict cache-disable is requested).
- **Persistent Page Cache (`fi->keep_cache = 1`):** Set `keep_cache = 1` on `open()` whenever the inode's `mtime`/`size` has not changed since last close, allowing repeated reads of the same file to hit the Linux kernel page cache at memory speed with zero FUSE round-trips.
- **Direct I/O Pass-Through:** Honor `O_DIRECT` by setting `fi->direct_io = 1` when requested by the application (except on compressed/WOF streams where chunk buffering is required).

#### Userspace Cache & Concurrency Design

1. **Sharded MFT Record Cache (LRU):**
   - Keyed by 48-bit MFT record number; 16–64 hash shards to eliminate global lock contention.
   - Each entry holds the fixup-restored FRS bytes, `dirty` flag, `oldest_lsn`, and `newest_lsn` for WAL checkpointing.
   - Default budget: 16 MB–64 MB (16,384–65,536 FRS entries at 1 KB each).
2. **Per-Inode Extent (Runlist) Cache:**
   - Parsed contiguous array of `{vcn, lcn, len}` (with `lcn == -1` for sparse holes) attached to each active in-memory inode.
   - Supports O(log E) binary search plus a cached last-lookup index for O(1) sequential streaming.
3. **Directory `$I30` B+ Tree Block Cache:**
   - Sharded LRU cache of fixup-restored `INDX` blocks keyed by `(dir_mft_no, vcn)`, avoiding repeated `$I30` reads during path traversal.
4. **Block Device I/O Layer:**
   - Use `pread`/`pwrite` (or `io_uring` for batched async I/O) on the block device fd, with aligned bounce buffers if `O_DIRECT` is enabled.
   - Enforce WAL durability barriers with `fdatasync()` strictly at log flush and checkpoint boundaries (never per-record unless `O_SYNC`/`fsync` is requested by the caller).
5. **Strict Lock Hierarchy (Deadlock Freedom):**
   Every worker thread in `fuse_session_loop_mt` MUST acquire locks strictly in this order:
   1. `volume_rwlock` (shared for normal ops; exclusive for unmount/checkpoint)
   2. `parent_dir_inode_rwlock` (ordered by MFT record number when locking two directories during `rename`)
   3. `child_inode_rwlock` (`metadata_lock` before `io_lock`)
   4. `mft_alloc_lock` -> `bitmap_lock`
   5. `logfile_lock` (leaf lock — never acquires any other lock while held)
