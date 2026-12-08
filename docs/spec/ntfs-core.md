# NTFS Core On-Disk Format & Behavioral Specification

**Document ID:** `SPEC-NTFS-CORE-001`  
**Target:** Clean-Room Linux NTFS FUSE Driver & `libntfs` Core (`H:\NTFS-FUSE2`)  
**Reference Baseline:** NTFS 3.1 (Windows 11 24H2, `ntfs.sys` 10.0.26100.10068 behavior & defaults)  
**Clean-Room Status:** Original engineering specification derived from public NTFS specifications, behavioral observation, and read-only metadata/parameter verification. Contains zero copied code or disassembly.

---

## Conventions & Primitive Types

Unless explicitly noted otherwise:
- **Byte Order:** All multi-byte integer fields on disk are **little-endian** (`le16`, `le32`, `le64`, `s8`, `sle64`).
- **Timestamps (`FILETIME`):** 64-bit signed/unsigned integer representing the number of **100-nanosecond intervals since 1601-01-01 00:00:00 UTC**.
  - Conversion to Unix epoch (`1970-01-01 00:00:00 UTC`): subtract `116444736000000000ULL` (`11644473600 * 10^7`).
  - `unix_sec = (filetime - 116444736000000000ULL) / 10000000ULL`
  - `unix_nsec = ((filetime - 116444736000000000ULL) % 10000000ULL) * 100ULL`
- **Strings:** All on-disk filenames, stream names, and volume labels are **UTF-16LE** without a trailing NUL terminator; lengths are stored explicitly in UTF-16 code units (2 bytes each). Extended Attribute (`$EA`) names are 8-bit ASCII/OEM with a trailing NUL.
- **Addressing Units:**
  - **Sector:** Logical sector of size `bytes_per_sector` (512..4096 bytes).
  - **Cluster (LCN):** Logical Cluster Number, 0-based index of size `bytes_per_cluster = bytes_per_sector * sectors_per_cluster`.
  - **VCN:** Virtual Cluster Number, 0-based cluster offset within a non-resident attribute's logical byte stream.
  - **MFT Reference (`MFT_REF`, `le64`):** 48-bit MFT record index (bits `0..47`) + 16-bit sequence number (bits `48..63`).
    ```
    mft_record_no = ref & 0x0000FFFFFFFFFFFFULL
    sequence_no   = (uint16_t)(ref >> 48)
    ```
- **Alignment:** All NTFS structures inside MFT records and index blocks are **8-byte aligned** unless explicitly specified (e.g., `$EA` entries are 4-byte aligned; `$SDS` entries are 16-byte aligned).

---

## 1. Volume Layout & Boot Sector (`$Boot`)

### 1.1 Volume Layout Overview

An NTFS volume consists of a contiguous array of logical sectors `[0 .. total_sectors]`.

| Region | Location | Description |
|---|---|---|
| Primary Boot Sector | Sector `0` (LCN `0`) | First sector of `$Boot` (MFT record 7). Contains BPB and bootstrap jump. |
| `$Boot` Bootstrap Code | Sectors `1 .. N-1` | Remaining sectors of `$Boot` (typically 16 sectors = 8 KiB on 512B volumes, or 1 cluster). |
| Data & Metadata Clusters | LCN `0 .. total_clusters - 1` | Contains `$MFT`, `$MFTMirr`, `$LogFile`, `$Bitmap`, user files, and directories. |
| Backup Boot Sector | **Last sector of volume** (LBA = `bpb.total_sectors`) | Exact copy of Sector `0`. **Not counted** in `bpb.total_sectors` and not addressable by cluster allocations. |

> **Critical Invariant:** `bpb.total_sectors` stores the number of addressable volume sectors **excluding** the backup boot sector. Therefore:
> - Total partition size in sectors = `bpb.total_sectors + 1`.
> - Backup boot sector byte offset = `bpb.total_sectors * bpb.bytes_per_sector`.
> - Total addressable clusters = `bpb.total_sectors / sectors_per_cluster`.

### 1.2 Boot Sector (`$Boot`) Binary Layout

Total size: 512 bytes (padded to `bytes_per_sector` if > 512).

| Offset | Size | Type | Field | Required / Valid Values |
|---|---|---|---|---|
| `0x00` | 3 | `u8[3]` | `jump` | x86 jump instruction (`EB 52 90`, `EB 76 90`, or `E9 xx xx`) |
| `0x03` | 8 | `char[8]` | `oem_id` | Exact ASCII `"NTFS    "` (`4E 54 46 53 20 20 20 20`) |
| `0x0B` | 2 | `le16` | `bytes_per_sector` | Power of 2: `512`, `1024`, `2048`, or `4096` |
| `0x0D` | 1 | `u8` | `sectors_per_cluster` | Power of 2 (`1, 2, 4, 8, 16, 32, 64, 128`) OR large-cluster encoding `0xF4..0xFF` (see §1.3) |
| `0x0E` | 2 | `le16` | `reserved_sectors` | Must be `0` |
| `0x10` | 3 | `u8[3]` | `zero_1` | Must be `0, 0, 0` (legacy FAT count/root entries) |
| `0x13` | 2 | `le16` | `zero_2` | Must be `0` |
| `0x15` | 1 | `u8` | `media_descriptor` | `0xF8` (fixed disk) or `0xF0` (removable) |
| `0x16` | 2 | `le16` | `zero_3` | Must be `0` (legacy sectors per FAT) |
| `0x18` | 2 | `le16` | `sectors_per_track` | Legacy CHS geometry (informational) |
| `0x1A` | 2 | `le16` | `number_of_heads` | Legacy CHS geometry (informational) |
| `0x1C` | 4 | `le32` | `hidden_sectors` | Partition starting LBA (informational) |
| `0x20` | 4 | `le32` | `zero_4` | Must be `0` |
| `0x24` | 4 | `le32` | `unused_drive_flags` | Typically `0x00800080` (not validated strictly) |
| `0x28` | 8 | `le64` | `total_sectors` | Total volume sectors minus 1 (must be `> 0`) |
| `0x30` | 8 | `le64` | `mft_lcn` | Starting LCN of `$MFT` (`0 < mft_lcn < total_clusters`) |
| `0x38` | 8 | `le64` | `mftmirr_lcn` | Starting LCN of `$MFTMirr` (`0 < mftmirr_lcn < total_clusters`) |
| `0x40` | 1 | `s8` | `clusters_per_mft_record` | Signed sizing field (see §1.3) |
| `0x41` | 3 | `u8[3]` | `reserved_1` | Padding (ignored) |
| `0x44` | 1 | `s8` | `clusters_per_index_block` | Signed sizing field (see §1.3) |
| `0x45` | 3 | `u8[3]` | `reserved_2` | Padding (ignored) |
| `0x48` | 8 | `le64` | `volume_serial_number` | 64-bit volume serial number |
| `0x50` | 4 | `le32` | `checksum` | Legacy checksum (`0` on modern Windows; not enforced) |
| `0x54` | 426 | `u8[426]` | `bootstrap_code` | x86 boot code |
| `0x1FE` | 2 | `le16` | `end_of_sector_marker` | Must be `0xAA55` (`55 AA` on disk) |

### 1.3 Sector, Cluster, MFT Record & Index Block Sizing Rules

1. **Cluster Size (`bytes_per_cluster`):**
   - If `sectors_per_cluster` (`u8`) is in `{1, 2, 4, 8, 16, 32, 64, 128}`:
     `actual_spc = sectors_per_cluster`.
   - If `sectors_per_cluster >= 0x81` (signed negative, introduced in Windows 10 1709 / Server 2019 for large clusters > 64 KiB):
     `actual_spc = 1ULL << (256 - sectors_per_cluster)`.
   - `bytes_per_cluster = bytes_per_sector * actual_spc`.
   - **Valid range:** `512` bytes to `2,097,152` bytes (2 MiB).
   - **Standard default:** `4096` bytes (4 KiB).
   - **Compression limit:** Native LZNT1 compression is only supported when `bytes_per_cluster <= 4096` (unless `NtfsDisableCompressionLimit` is enabled; standard Windows forbids LZNT1 on >4 KiB clusters).

2. **MFT Record Size (`mft_record_size`):**
   - Decoded from signed 8-bit `clusters_per_mft_record`:
     - If `clusters_per_mft_record > 0`: `mft_record_size = clusters_per_mft_record * bytes_per_cluster`.
     - If `clusters_per_mft_record < 0`: `mft_record_size = 1U << (-clusters_per_mft_record)`.
     - `0` is invalid.
   - **Valid values:** Power of 2, `>= 512` and `>= bytes_per_sector`, typically `1024` (`-10` = `0xF6`) or `4096` (`-12` = `0xF4`). Maximum practical value is `65536`.

3. **Index Block Size (`index_block_size`):**
   - Decoded from signed 8-bit `clusters_per_index_block` using the exact same rule as `clusters_per_mft_record`.
   - **Standard default:** `4096` bytes (`1` when cluster size is 4 KiB; `-12` = `0xF4` when cluster size differs).
   - **Valid values:** Power of 2, `>= 512` and `<= 65536`.

4. **Boot Sector Validation & Backup Fallback:**
   - A mount MUST validate:
     - `oem_id == "NTFS    "`
     - `end_of_sector_marker == 0xAA55`
     - `bytes_per_sector` is a power of 2 in `[512, 4096]`
     - `bytes_per_cluster` is a power of 2 in `[bytes_per_sector, 2 MiB]`
     - `reserved_sectors == 0`, `zero_1 == {0,0,0}`, `zero_2 == 0`, `zero_3 == 0`, `zero_4 == 0`
     - `total_sectors > 0` and `(total_sectors + 1) * bytes_per_sector <= device_size_bytes`
     - `mft_lcn < total_clusters` and `mftmirr_lcn < total_clusters`
     - `mft_record_size` and `index_block_size` are valid powers of 2
   - If primary Sector `0` fails validation, the driver (in read-only mode) or `chkdsk` MUST attempt to read the last sector of the block device (`device_size_bytes - 512`, or `- logical_sector_size`) and re-validate. If the backup boot sector is valid, read-only mount may proceed with a warning; `chkdsk /F` repairs Sector `0` from the backup.

### 1.4 Multi-Sector Update Sequence Array (USA) Fixup Mechanism

NTFS protects multi-sector metadata structures (`FILE`, `INDX`, `RCRD`, `RSTR`) against torn writes using a **512-byte stride** Update Sequence Array (USA).

> **Critical Invariant:** The USA stride is **ALWAYS 512 bytes** (`USA_STRIDE = 512`), even on 4096-byte physical sector (4Kn) disks or when `bytes_per_sector == 4096`.

#### On-Disk Structure
Every USA-protected header contains:
- `usa_offset` (`le16` at offset `0x04`): Byte offset from start of record to the USA array.
- `usa_count` (`le16` at offset `0x06`): Number of `le16` entries in the USA array.
  - `usa_count` MUST equal `1 + (record_size / 512)`.
  - For a 1024-byte MFT record: `usa_count = 3` (`usa[0]` = USN, `usa[1]` = sector 0 tail, `usa[2]` = sector 1 tail).
  - For a 4096-byte `INDX` block: `usa_count = 9`.

#### Validation & Application on Read (Unfixup)
Given raw buffer `buf` of length `record_size` (multiple of 512):
1. Check `usa_offset >= min_header_size` (e.g., `0x2A` for `FILE`, `0x28` for `INDX`), `usa_offset` is 2-byte aligned, `usa_count == 1 + (record_size / 512)`, and `usa_offset + 2 * usa_count <= record_size`.
2. Read `usn = le16(buf + usa_offset)`.
3. For each sector index `i` from `1` to `usa_count - 1`:
   - `tail_off = i * 512 - 2`
   - Read `disk_tail = le16(buf + tail_off)`.
   - If `disk_tail != usn`: **FAIL with torn-write / corruption error** (do not parse record).
4. Once ALL sectors match `usn`, restore original bytes:
   - For each `i` from `1` to `usa_count - 1`:
     - `le16(buf + i * 512 - 2) = le16(buf + usa_offset + i * 2)`.

#### Generation on Write (Fixup)
Before writing `buf` of length `record_size` to disk (always operate on a copy or re-unfixup in-memory cache after write):
1. Read current `usn = le16(buf + usa_offset)`.
2. Increment: `usn = (usn == 0xFFFF || usn == 0xFFFE) ? 1 : (uint16_t)(usn + 1)`. If `usn == 0`, set `usn = 1`.
   - Values `0x0000` and `0xFFFF` are never written as a valid USN.
3. Store `le16(buf + usa_offset) = usn`.
4. For each `i` from `1` to `usa_count - 1`:
   - `tail_off = i * 512 - 2`
   - Save original tail: `le16(buf + usa_offset + i * 2) = le16(buf + tail_off)`.
   - Stamp USN: `le16(buf + tail_off) = usn`.

---

## 2. Master File Table (`$MFT`) & System Files

### 2.1 MFT Record (`FILE_RECORD_SEGMENT`) Header Layout

Every file and directory on an NTFS volume is represented by one (base) or more (base + extension) fixed-size MFT records (`mft_record_size`, typically 1024 bytes).

| Offset | Size | Type | Field | Description |
|---|---|---|---|---|
| `0x00` | 4 | `char[4]` | `magic` | `"FILE"` (`0x454C4946`), `"BAAD"` (`0x44414142`, multi-sector error), or `0` (never used) |
| `0x04` | 2 | `le16` | `usa_offset` | Offset to Update Sequence Array (typically `0x30` in NTFS 3.1) |
| `0x06` | 2 | `le16` | `usa_count` | Number of `le16` entries in USA (`1 + mft_record_size / 512`) |
| `0x08` | 8 | `le64` | `lsn` | `$LogFile` Sequence Number of last modification |
| `0x10` | 2 | `le16` | `sequence_number` | Reuse counter; incremented when record is freed or allocated; never `0` for in-use records |
| `0x12` | 2 | `le16` | `link_count` | Number of hard links (directory `$I30` entries) pointing to this file (see §2.2) |
| `0x14` | 2 | `le16` | `attrs_offset` | Byte offset to first attribute (8-byte aligned; must be `>= usa_offset + 2*usa_count`) |
| `0x16` | 2 | `le16` | `flags` | Bitmask of `MFT_RECORD_*` flags (see below) |
| `0x18` | 4 | `le32` | `bytes_in_use` | Used bytes in record including `0xFFFFFFFF` end marker (8-byte aligned, `<= bytes_allocated`) |
| `0x1C` | 4 | `le32` | `bytes_allocated` | Must equal volume `mft_record_size` |
| `0x20` | 8 | `le64` | `base_mft_record` | `0` for base records; `MFT_REF` of base record for extension records |
| `0x28` | 2 | `le16` | `next_attr_instance` | Next attribute `instance` ID to allocate (starts at `0`, increments per attribute added) |
| `0x2A` | 2 | `le16` | `reserved` | Alignment padding (NTFS 3.1; `0`) |
| `0x2C` | 4 | `le32` | `mft_record_number` | Low 32 bits of this record's MFT index (NTFS 3.1; `0` in NTFS 1.2) |

#### MFT Record Flags (`0x16`)
| Bit | Name | Meaning |
|---|---|---|
| `0x0001` | `MFT_RECORD_IN_USE` | Record is allocated and in use. Clear (`0`) means free/deleted. |
| `0x0002` | `MFT_RECORD_IS_DIRECTORY` | Record represents a directory (contains `$I30` index). |
| `0x0004` | `MFT_RECORD_IS_4` | Set on certain system/metadata records (e.g., `$Extend` children). |
| `0x0008` | `MFT_RECORD_IS_VIEW_INDEX` | Record contains a non-`$I30` view index (e.g., `$Secure`, `$Quota`, `$ObjId`, `$Reparse`). |

### 2.2 Sequence Numbers & `link_count` Rules

- **Sequence Number Lifecycle:**
  - When a free MFT record is allocated, if `sequence_number == 0`, set it to `1`.
  - When an MFT record is freed (deleted), clear `MFT_RECORD_IN_USE` and increment `sequence_number` (`seq = (seq == 0xFFFF) ? 1 : seq + 1`).
  - When dereferencing an `MFT_REF` (e.g., from a directory entry or `$ATTRIBUTE_LIST`), if `ref.sequence_no != 0` and `ref.sequence_no != record.sequence_number`, the reference is **stale/corrupt** and MUST be rejected (`ESTALE` / corruption).
- **`link_count` Rules:**
  - `link_count` equals the number of distinct hard links to the file.
  - Each `FILE_NAME_POSIX` (`0`), `FILE_NAME_WIN32` (`1`), and `FILE_NAME_WIN32_AND_DOS` (`3`) `$FILE_NAME` attribute increments `link_count` by 1.
  - A `FILE_NAME_DOS` (`2`) 8.3 alias paired with a `FILE_NAME_WIN32` (`1`) name does **NOT** increment `link_count` (the Win32+DOS pair counts as 1 link).
  - For extension records, `link_count` is always `0`.
  - When `link_count` reaches `0` (and no open handles remain), the file's clusters and MFT record(s) are deallocated.

### 2.3 Base vs. Extension MFT Records

When a file's attributes exceed the available space in a single MFT record (e.g., heavily fragmented `$DATA`, many hard links, many Alternate Data Streams, large EAs):
1. The **base record** (`base_mft_record == 0`) MUST retain:
   - `$STANDARD_INFORMATION` (`0x10`)
   - `$ATTRIBUTE_LIST` (`0x20`) — lists **all** attributes of the file (except `$ATTRIBUTE_LIST` itself), including those remaining in the base record and those moved to extension records.
2. **Extension records** (`base_mft_record == MFT_REF(base_no, base_seq)`):
   - Have `MFT_RECORD_IN_USE` set, `link_count == 0`, and `MFT_RECORD_IS_DIRECTORY` matching the base record (optional; Windows sets `IN_USE`).
   - MUST NOT contain `$STANDARD_INFORMATION` or `$ATTRIBUTE_LIST`.
   - Hold migrated attributes or non-resident attribute extents (`lowest_vcn > 0`).
3. **Self-Contained `$MFT` Rule:**
   - The base record of `$MFT` (record `0`) MUST contain enough of its own `$DATA` mapping pairs to locate any extension records of `$MFT` and any non-resident `$ATTRIBUTE_LIST` of `$MFT` (bootstrapping invariant).

### 2.4 `$MFT` and `$MFTMirr` Synchronization Rules

- `$MFTMirr` (MFT record `1`) is a redundant copy of the first `K` records of `$MFT`:
  - `K = max(4, bytes_per_cluster / mft_record_size)` (e.g., 4 records on 4 KiB clusters / 1024B records; 16 records on 16 KiB clusters).
  - At minimum, records `0` (`$MFT`), `1` (`$MFTMirr`), `2` (`$LogFile`), and `3` (`$Volume`) are mirrored.
- **Synchronization Invariant:** Every write that modifies any MFT record `0 .. K-1` in `$MFT` MUST write the exact same fixed-up bytes to the corresponding offset in `$MFTMirr` before completing the transaction/sync.
- On mount, if `$MFT` record `0` fails USA fixup or validation, a read-only mount or `chkdsk` may fall back to `$MFTMirr` at `bpb.mftmirr_lcn`.

### 2.5 System Files (MFT Records 0–15) & `$Extend` Metadata

Records `0..15` are reserved for NTFS core metadata. Records `16..23` are reserved for future/expansion use (allocated in `$MFT` `$BITMAP` on format, unused by user files). User files start at record `24` (`0x18`).

| MFT # | Name | Role & Key Attributes |
|---|---|---|
| `0` | `$MFT` | Master File Table itself. `$DATA` (array of all MFT records), `$BITMAP` (1 bit per MFT record: 1=in-use, 0=free). |
| `1` | `$MFTMirr` | Mirror of first `max(4, cluster_size / mft_record_size)` records of `$MFT`. |
| `2` | `$LogFile` | NTFS LFS transaction journal (`RSTR` / `RCRD` pages; see `ntfs-runtime.md`). |
| `3` | `$Volume` | `$VOLUME_NAME` (`0x60`), `$VOLUME_INFORMATION` (`0x70`: NTFS version & dirty/state flags), optional `$OBJECT_ID`. |
| `4` | `$AttrDef` | Attribute Definition Table (`$DATA`): array of 160-byte `ATTR_DEF` structs defining all supported attribute types, min/max sizes, and flags. |
| `5` | `.` (Root Dir) | Root directory of the volume (`$INDEX_ROOT` `$I30`, optional `$INDEX_ALLOCATION` `$I30` + `$BITMAP`). |
| `6` | `$Bitmap` | Volume cluster allocation bitmap (`$DATA`, 1 bit per LCN, LSB-first: 1=allocated, 0=free). |
| `7` | `$Boot` | Boot sector & bootstrap code (`$DATA` starting at LCN 0). |
| `8` | `$BadClus` | Bad cluster list. Named `$DATA` stream `$Bad` (sparse non-resident stream whose allocated runs mark unreadable clusters). |
| `9` | `$Secure` | Centralized Security Descriptors (NTFS 3.0+). `$DATA` stream `$SDS`, view indexes `$SDH` and `$SII` (see §5.5). |
| `10` | `$UpCase` | 128 KiB (`65536 * 2` bytes) UTF-16LE uppercase mapping table (`$DATA`). |
| `11` | `$Extend` | Metadata directory (`$I30`) holding NTFS 3.0+ optional/extended system files. |
| `12–15` | *(Reserved)* | Reserved for system use (marked allocated in `$MFT` `$BITMAP`). |

#### `$Extend` Directory System Files
| Path | Key Streams / Indexes | Purpose |
|---|---|---|
| `\$Extend\$ObjId` | Index `$O` | Maps 16-byte Object IDs to MFT file references (distributed link tracking). |
| `\$Extend\$Quota` | Indexes `$O` (Owner ID -> SID) and `$Q` (Owner ID -> Quota limits/usage) | Per-user disk quotas. |
| `\$Extend\$Reparse` | Index `$R` | Indexes all reparse points on the volume by `(reparse_tag, mft_ref)`. |
| `\$Extend\$UsnJrnl` | `$DATA` streams `$Max` and `$J` | Change journal (Update Sequence Number journal; see §5.6). |
| `\$Extend\$RmMetadata` | Subdirectory (`$Repair`, `$Txf`, `$TxfLog`, `$Tops`) | Transactional NTFS (TxF) & online self-healing metadata. |
| `\$Extend\$Deleted` | Directory | Staging directory for POSIX unlink-while-open semantics on Windows. |

---

## 3. NTFS Attributes & On-Disk Encodings

### 3.1 Attribute Record Header

Attributes inside an MFT record are contiguous, 8-byte aligned, and terminated by a 4-byte `0xFFFFFFFF` (`AT_END`) marker.

#### Common Header (16 bytes, `0x00..0x0F`)
| Offset | Size | Type | Field | Description |
|---|---|---|---|---|
| `0x00` | 4 | `le32` | `type` | Attribute type code (`0x10..0x100`, or `0xFFFFFFFF` end marker) |
| `0x04` | 4 | `le32` | `length` | Total byte length of this attribute record (8-byte aligned, `>= 24`) |
| `0x08` | 1 | `u8` | `non_resident` | `0` = resident (value inline in MFT record), `1` = non-resident (extents on disk) |
| `0x09` | 1 | `u8` | `name_length` | Length of attribute name in UTF-16LE code units (`0` if unnamed) |
| `0x0A` | 2 | `le16` | `name_offset` | Byte offset to UTF-16LE name from start of attribute header |
| `0x0C` | 2 | `le16` | `flags` | `0x0001` = `ATTR_IS_COMPRESSED`, `0x4000` = `ATTR_IS_ENCRYPTED`, `0x8000` = `ATTR_IS_SPARSE` |
| `0x0E` | 2 | `le16` | `instance` | Unique ID within the base file record |

#### Resident Extension (`non_resident == 0`, `0x10..0x17`)
| Offset | Size | Type | Field | Description |
|---|---|---|---|---|
| `0x10` | 4 | `le32` | `value_length` | Exact byte length of resident payload |
| `0x14` | 2 | `le16` | `value_offset` | Byte offset from attribute start to payload (8-byte aligned; after name) |
| `0x16` | 1 | `u8` | `resident_flags` | `0x01` = `RESIDENT_ATTR_IS_INDEXED` (e.g., `$FILE_NAME` indexed in `$I30`) |
| `0x17` | 1 | `u8` | `reserved` | `0` |

#### Non-Resident Extension (`non_resident == 1`, `0x10..0x3F` or `0x10..0x47`)
| Offset | Size | Type | Field | Description |
|---|---|---|---|---|
| `0x10` | 8 | `sle64` | `lowest_vcn` | First VCN covered by this attribute extent (`0` for first/only extent) |
| `0x18` | 8 | `sle64` | `highest_vcn` | Last VCN covered by this extent (`-1` if 0 clusters allocated) |
| `0x20` | 2 | `le16` | `mapping_pairs_offset` | Byte offset from attribute start to data runs (after name) |
| `0x22` | 1 | `u8` | `compression_unit` | Log2 of clusters per compression unit (`0` = uncompressed; `4` = 16 clusters for LZNT1) |
| `0x23` | 5 | `u8[5]` | `reserved` | `0` |
| `0x28` | 8 | `le64` | `allocated_size` | Valid only when `lowest_vcn == 0`. Logical allocated size (multiple of cluster size, or compression unit size if compressed). |
| `0x30` | 8 | `le64` | `data_size` | Valid only when `lowest_vcn == 0`. Logical file/stream size (EOF). |
| `0x38` | 8 | `le64` | `initialized_size` | Valid only when `lowest_vcn == 0`. Valid Data Length (VDL): bytes `[initialized_size, data_size)` MUST read as `0x00`. |
| `0x40` | 8 | `le64` | `compressed_size` | **Present ONLY when `lowest_vcn == 0` AND (`compression_unit > 0` OR `flags & (COMPRESSED | SPARSE)`).** Actual physical on-disk bytes allocated. |

> **Size Invariants (when `lowest_vcn == 0`):**
> - `0 <= initialized_size <= data_size <= allocated_size` (Note: for sparse/compressed files, `compressed_size <= allocated_size` and may be `< data_size`).
> - `allocated_size` MUST be a multiple of `bytes_per_cluster` (and for compressed streams, a multiple of `bytes_per_cluster << compression_unit`).
> - For continuation extents (`lowest_vcn > 0`), `allocated_size`, `data_size`, and `initialized_size` are `0` and ignored; `compressed_size` is absent (`mapping_pairs_offset` starts at `0x40 + 2 * name_length`).

#### Attribute Ordering Invariant
Within an MFT record (and in `$ATTRIBUTE_LIST`), attributes MUST be sorted ascending by:
1. `type` (ascending `u32`)
2. `name` (unnamed `<` named; named compared case-insensitively via `$UpCase`)
3. `lowest_vcn` (ascending `sle64`, for multi-extent non-resident attributes)

### 3.2 Mapping Pairs (Data Runs) Encoding & Decoding

Non-resident attributes map VCN ranges to LCN ranges via a compact variable-length byte stream starting at `mapping_pairs_offset`.

#### Format
Repeated until a header byte of `0x00`:
1. **Header byte `H`:**
   - `len_size = H & 0x0F` (number of bytes for run length, `1..8`)
   - `off_size = (H >> 4) & 0x0F` (number of bytes for signed LCN delta, `0..8`)
2. **Run Length (`len_size` bytes):** Unsigned little-endian integer `run_clusters` (`> 0`).
3. **LCN Delta (`off_size` bytes):** Signed two's-complement little-endian integer `lcn_delta`.
   - **If `off_size == 0` (Sparse Run):** This run is a hole (unallocated). Reads return zero bytes. **`prev_lcn` is NOT modified.**
   - **If `off_size > 0` (Allocated Run):** Sign-extend `lcn_delta` from bit `(off_size * 8 - 1)`. Compute `curr_lcn = prev_lcn + lcn_delta`. Update `prev_lcn = curr_lcn`.

#### Validation Rules
- `len_size` MUST be in `1..8`; `off_size` MUST be in `0..8`.
- `run_clusters > 0` and must not overflow `vcn`.
- For non-sparse runs: `curr_lcn >= 0` and `curr_lcn + run_clusters <= total_clusters`.
- Total sum of `run_clusters` across all runs in the extent MUST equal `(highest_vcn - lowest_vcn + 1)` (or `0` when `highest_vcn == -1`).
- Runs MUST NOT overrun `attr->length`.

#### Minimal Encoding Rules (Write)
- For `run_clusters` (unsigned): use the smallest `len_size` in `1..8` such that `run_clusters < (1ULL << (8 * len_size))`.
- For `lcn_delta` (signed, when not sparse): use the smallest `off_size` in `1..8` such that `-(1LL << (8 * off_size - 1)) <= lcn_delta < (1LL << (8 * off_size - 1))`.
  - Example: `lcn_delta = +0x80` (`+128`) requires `off_size = 2` (`80 00`), because 1-byte `0x80` sign-extends to `-128`.
  - Example: `lcn_delta = -0x80` (`-128`) fits in `off_size = 1` (`80`).
- Terminate the list with `0x00`, and zero-pad the attribute record to an 8-byte boundary.

#### Concrete Example
Bytes: `31 10 00 20 01 01 04 11 08 F8 00`
1. `H = 0x31` (`len_size=1`, `off_size=3`): `run_clusters = 0x10` (16), `lcn_delta = +0x012000` -> VCN `[0..15]` at LCN `0x12000`. (`prev_lcn = 0x12000`)
2. `H = 0x01` (`len_size=1`, `off_size=0`): `run_clusters = 0x04` (4), sparse -> VCN `[16..19]` is a hole. (`prev_lcn` stays `0x12000`)
3. `H = 0x11` (`len_size=1`, `off_size=1`): `run_clusters = 0x08` (8), `lcn_delta = -8` (`0xF8`) -> VCN `[20..27]` at LCN `0x11FF8`. (`prev_lcn = 0x11FF8`)
4. `H = 0x00`: end of mapping pairs.

### 3.3 Complete Attribute Type Reference

| Type | Name | Res / Non-Res | Named? | Summary |
|---|---|---|---|---|
| `0x10` | `$STANDARD_INFORMATION` | Resident only | No | Timestamps, DOS attributes, Security ID, Owner ID, Quota, USN, Dir Case-Sensitivity |
| `0x20` | `$ATTRIBUTE_LIST` | Both | No | Directory of all attributes when file spans multiple MFT records |
| `0x30` | `$FILE_NAME` | Resident only | No | Parent ref, name, namespace, cached timestamps/sizes |
| `0x40` | `$OBJECT_ID` | Resident only | No | 16–64 byte GUIDs for distributed link tracking |
| `0x50` | `$SECURITY_DESCRIPTOR` | Both | No | Legacy NTFS 1.2 inline ACL/SD (superseded by `$Secure` in 3.0+) |
| `0x60` | `$VOLUME_NAME` | Resident only | No | Volume label (UTF-16LE, on `$Volume` MFT #3) |
| `0x70` | `$VOLUME_INFORMATION` | Resident only | No | NTFS version & volume flags (on `$Volume` MFT #3) |
| `0x80` | `$DATA` | Both | Optional | Unnamed default file data + named Alternate Data Streams (ADS) |
| `0x90` | `$INDEX_ROOT` | Resident only | Yes | Root node of B+ tree index (e.g., `$I30`, `$SDH`, `$SII`, `$O`, `$Q`, `$R`) |
| `0xA0` | `$INDEX_ALLOCATION` | Non-res only | Yes | Array of `INDX` subnodes for B+ tree index |
| `0xB0` | `$BITMAP` | Both | Optional | Bit array for `$MFT` records or `$INDEX_ALLOCATION` VCNs |
| `0xC0` | `$REPARSE_POINT` | Both (usually res) | No | Symlink, junction, WSL special file, WOF, cloud placeholder |
| `0xD0` | `$EA_INFORMATION` | Resident only | No | Summary sizes & `NEED_EA` count for `$EA` |
| `0xE0` | `$EA` | Both | No | Extended attributes (`$LXUID`, `$LXGID`, `$LXMOD`, `$LXDEV`, user EAs) |
| `0xF0` | `$PROPERTY_SET` | Both | Optional | Legacy OLE property set (obsolete/unused) |
| `0x100` | `$LOGGED_UTILITY_STREAM` | Both | Yes | Logged metadata streams (`$EFS`, `$TXF_DATA`) |

---

#### 3.3.1 `$STANDARD_INFORMATION` (`0x10`)
Always resident, unnamed, present in every base MFT record. Length is `48` bytes (NTFS 1.2) or `72` bytes (NTFS 3.0+).

| Offset | Size | Type | Field | Description |
|---|---|---|---|---|
| `0x00` | 8 | `le64` | `creation_time` | File creation time (`FILETIME`) |
| `0x08` | 8 | `le64` | `last_data_change_time` | Last data modification time (`mtime`) |
| `0x10` | 8 | `le64` | `last_mft_change_time` | Last metadata/MFT change time (`ctime`) |
| `0x18` | 8 | `le64` | `last_access_time` | Last access time (`atime`) |
| `0x20` | 4 | `le32` | `file_attributes` | DOS/Win32 `FILE_ATTRIBUTE_*` bitmask (see table below) |
| `0x24` | 4 | `le32` | `maximum_versions` | `0` (versioning disabled) |
| `0x28` | 4 | `le32` | `version_number` / `dir_flags` | `0` on files; on directories in Windows 10 1803+, bit `0x00000001` = `FILE_CS_FLAG_CASE_SENSITIVE_DIR` |
| `0x2C` | 4 | `le32` | `class_id` | `0` |
| `0x30` | 4 | `le32` | `owner_id` | *(NTFS 3.0+)* Quota owner ID (`$Extend\$Quota` `$O`/`$Q` key; `0` if quotas disabled) |
| `0x34` | 4 | `le32` | `security_id` | *(NTFS 3.0+)* Index into `$Secure` (`$SII`); `0` if using legacy `$SECURITY_DESCRIPTOR` |
| `0x38` | 8 | `le64` | `quota_charged` | *(NTFS 3.0+)* Bytes charged to `owner_id` |
| `0x40` | 8 | `le64` | `usn` | *(NTFS 3.0+)* Last Update Sequence Number written to `$UsnJrnl` (`0` if disabled) |

**`FILE_ATTRIBUTE_*` Bitmask (`0x20`):**
- `0x00000001` `READONLY`, `0x00000002` `HIDDEN`, `0x00000004` `SYSTEM`, `0x00000020` `ARCHIVE`, `0x00000040` `DEVICE`, `0x00000080` `NORMAL`, `0x00000100` `TEMPORARY`, `0x00000200` `SPARSE_FILE`, `0x00000400` `REPARSE_POINT`, `0x00000800` `COMPRESSED`, `0x00001000` `OFFLINE`, `0x00002000` `NOT_CONTENT_INDEXED`, `0x00004000` `ENCRYPTED`, `0x00008000` `INTEGRITY_STREAM`, `0x00020000` `NO_SCRUB_DATA`, `0x00040000` `EA` / `RECALL_ON_OPEN`, `0x00080000` `PINNED`, `0x00100000` `UNPINNED`, `0x00400000` `RECALL_ON_DATA_ACCESS`.
- *(Duplicated in `$FILE_NAME` only, NOT stored in `$STANDARD_INFORMATION`)*: `0x10000000` `DUP_FILE_NAME_INDEX_PRESENT` (directory), `0x20000000` `DUP_VIEW_INDEX_PRESENT`.

---

#### 3.3.2 `$ATTRIBUTE_LIST` (`0x20`)
Resident or non-resident, unnamed, present only in base MFT records that spill into extension records. Contains a packed sequence of variable-length `ATTR_LIST_ENTRY` records (8-byte aligned):

| Offset | Size | Type | Field | Description |
|---|---|---|---|---|
| `0x00` | 4 | `le32` | `type` | Attribute type code |
| `0x04` | 2 | `le16` | `length` | Total byte length of this entry (8-byte aligned) |
| `0x06` | 1 | `u8` | `name_length` | Attribute name length in UTF-16LE code units |
| `0x07` | 1 | `u8` | `name_offset` | Offset to name (always `0x1A` = 26) |
| `0x08` | 8 | `sle64` | `lowest_vcn` | Lowest VCN (`0` for resident or first extent) |
| `0x10` | 8 | `le64` | `mft_reference` | `MFT_REF` of the record holding this attribute |
| `0x18` | 2 | `le16` | `instance` | Attribute `instance` ID within `mft_reference` |
| `0x1A` | `2*name_length` | `le16[]` | `name` | UTF-16LE attribute name (if `name_length > 0`) |

---

#### 3.3.3 `$FILE_NAME` (`0x30`)
Always resident, unnamed, `RESIDENT_ATTR_IS_INDEXED` set. Also stored verbatim as the key inside parent directory `$I30` B+ tree entries.

| Offset | Size | Type | Field | Description |
|---|---|---|---|---|
| `0x00` | 8 | `le64` | `parent_directory` | `MFT_REF` of parent directory |
| `0x08` | 8 | `le64` | `creation_time` | Duplicated creation time |
| `0x10` | 8 | `le64` | `last_data_change_time` | Duplicated mtime |
| `0x18` | 8 | `le64` | `last_mft_change_time` | Duplicated ctime |
| `0x20` | 8 | `le64` | `last_access_time` | Duplicated atime |
| `0x28` | 8 | `le64` | `allocated_size` | Duplicated allocated size of unnamed `$DATA` (`0` for directories) |
| `0x30` | 8 | `le64` | `data_size` | Duplicated logical size of unnamed `$DATA` (`0` for directories) |
| `0x38` | 4 | `le32` | `file_attributes` | Duplicated DOS flags + `0x10000000` (if directory) / `0x20000000` (if view index) |
| `0x3C` | 4 | `le32` | `packed_ea_size` / `reparse_tag` | If `FILE_ATTRIBUTE_REPARSE_POINT` is set: 32-bit reparse tag. Otherwise: low 16 bits = packed EA size, high 16 bits = reserved (`0`). |
| `0x40` | 1 | `u8` | `file_name_length` | Length of filename in UTF-16LE code units (`1..255`) |
| `0x41` | 1 | `u8` | `file_name_type` | Namespace (see below) |
| `0x42` | `2*N` | `le16[]` | `file_name` | UTF-16LE filename (no NUL) |

**Namespaces (`file_name_type` at `0x41`):**
- `0` (`FILE_NAME_POSIX`): Case-sensitive, allows all Unicode chars except `/` and `\0`.
- `1` (`FILE_NAME_WIN32`): Case-insensitive long name; paired with a `FILE_NAME_DOS` (`2`) attribute in the same directory when 8.3 names are enabled. Disallows `< > : " / \ | ? *` and `0x00..0x1F`, trailing space/dot.
- `2` (`FILE_NAME_DOS`): 8.3 short alias (uppercase ASCII/OEM, max 8.3). Does **not** increment `link_count`. Hidden from POSIX `readdir()`.
- `3` (`FILE_NAME_WIN32_AND_DOS`): Single name that already satisfies both Win32 and 8.3 rules (or when 8.3 creation is disabled on the volume — modern Windows writes `FILE_NAME_WIN32` (`1`) or `FILE_NAME_WIN32_AND_DOS` (`3`) without a `DOS` sibling).

> **Duplicated Info Rule:** `$STANDARD_INFORMATION` and unnamed `$DATA` are the authoritative sources for timestamps and sizes. On directory enumeration (`readdir` / `FindFirstFile`), Windows reads the cached `$FILE_NAME` inside `$I30`. Our driver MUST keep the `$FILE_NAME` copy in `$I30` synchronized on file close/flush/resize/rename for the active link.

---

#### 3.3.4 `$OBJECT_ID` (`0x40`)
Always resident, unnamed. Length is `16`, `32`, `48`, or `64` bytes:
- `0x00` (16B): `object_id` (GUID, unique within volume)
- `0x10` (16B, optional): `birth_volume_id`
- `0x20` (16B, optional): `birth_object_id`
- `0x30` (16B, optional): `domain_id`

#### 3.3.5 `$SECURITY_DESCRIPTOR` (`0x50`)
Legacy NTFS 1.2 inline self-relative Windows `SECURITY_DESCRIPTOR`. In NTFS 3.0+, files reference `$Secure` via `$STANDARD_INFORMATION.security_id` instead. Drivers MUST support reading `$SECURITY_DESCRIPTOR` if `security_id == 0`, and write new descriptors into `$Secure`.

#### 3.3.6 `$VOLUME_NAME` (`0x60`)
Resident, unnamed, on `$Volume` (MFT #3). Raw UTF-16LE volume label (0 to 128 code units, no NUL).

#### 3.3.7 `$VOLUME_INFORMATION` (`0x70`)
Resident, unnamed, on `$Volume` (MFT #3), 12 bytes:

| Offset | Size | Type | Field | Description |
|---|---|---|---|---|
| `0x00` | 8 | `le64` | `reserved` | `0` |
| `0x08` | 1 | `u8` | `major_ver` | `3` (NTFS 3.x) |
| `0x09` | 1 | `u8` | `minor_ver` | `1` (NTFS 3.1, Windows XP through Windows 11 24H2) |
| `0x0A` | 2 | `le16` | `flags` | Volume state bitmask (see below) |

**Volume Flags (`0x0A`):**
- `0x0001` `VOLUME_IS_DIRTY`: Volume is dirty; Windows runs `chkdsk` on mount.
- `0x0002` `VOLUME_RESIZE_LOG_FILE`: Resize `$LogFile` on next mount.
- `0x0004` `VOLUME_UPGRADE_ON_MOUNT`: Upgrade volume on next mount.
- `0x0008` `VOLUME_MOUNTED_ON_NT4`: Mounted on legacy NT4.
- `0x0010` `VOLUME_DELETE_USN_UNDERWAY`: `$UsnJrnl` deletion in progress.
- `0x0020` `VOLUME_REPAIR_OBJECT_ID`: Repair `$ObjId` index on next mount.
- `0x4000` `VOLUME_CHKDSK_UNDERWAY`: `chkdsk` currently executing.
- `0x8000` `VOLUME_MODIFIED_BY_CHKDSK`: Volume was repaired by `chkdsk`.

#### 3.3.8 `$DATA` (`0x80`) & Alternate Data Streams (ADS)
- **Unnamed `$DATA`** (`name_length == 0`): Default file content.
- **Named `$DATA`** (`name_length > 0`): Alternate Data Streams (e.g., `Zone.Identifier`, `WofCompressedData`). A file or directory may have arbitrarily many named `$DATA` streams, distinguished case-insensitively via `$UpCase`.
- **Resident <-> Non-Resident Promotion/Demotion:**
  - Small streams (typically `<= ~700` bytes, fitting inside the MFT record) are stored **resident**.
  - When a write causes the resident payload to no longer fit in the MFT record, the driver promotes it to **non-resident** (allocating clusters in `$Bitmap`, copying the bytes, updating header to `non_resident = 1`).
  - On truncation to `0`, the driver MAY demote a non-resident uncompressed, non-sparse stream back to resident (`value_length = 0`) and free its clusters.

#### 3.3.9 `$INDEX_ROOT` (`0x90`), `$INDEX_ALLOCATION` (`0xA0`), `$BITMAP` (`0xB0`)
Detailed in Section 4 (`$I30` B+ Tree). Key non-obvious rule for `$INDEX_ALLOCATION`:
- **Index Block VCN Unit Rule:**
  - If `index_block_size >= bytes_per_cluster`: subnode VCNs in `INDEX_ENTRY` and `INDEX_BLOCK.index_block_vcn` are in **clusters** (`byte_offset = vcn * bytes_per_cluster`).
  - If `index_block_size < bytes_per_cluster` (e.g., 4 KiB index blocks on a 64 KiB cluster volume): subnode VCNs are in **512-byte sectors** (`byte_offset = vcn * 512`), while `$BITMAP` still uses 1 bit per `index_block_size` block (`bit_index = byte_offset / index_block_size`).

#### 3.3.10 `$REPARSE_POINT` (`0xC0`)
Detailed in Section 5.4.

#### 3.3.11 `$EA_INFORMATION` (`0xD0`) & `$EA` (`0xE0`)
- **`$EA_INFORMATION` (`0xD0`, resident, 8 bytes):**
  - `0x00` (`le16`): `ea_length` — packed size of EAs needed for OS/2 / DOS query (`$FILE_NAME.packed_ea_size` mirrors this).
  - `0x02` (`le16`): `need_ea_count` — count of EAs with `FILE_NEED_EA` (`0x80`) flag set.
  - `0x04` (`le32`): `ea_query_length` — exact buffer size required to return all EAs via `NtQueryEaFile`.
- **`$EA` (`0xE0`, resident or non-resident):** Packed list of `FILE_FULL_EA_INFORMATION` entries (each 4-byte aligned, total `<= 64 KiB`):
  - `0x00` (`le32`): `next_entry_offset` (relative offset to next entry, or `0` for last entry — NOTE: on disk in NTFS `$EA`, `next_entry_offset` is the exact entry size including padding, even on the last entry or `0` depending on creator; readers MUST bound by attribute `data_size` and stop if `next_entry_offset == 0` or offset reaches `data_size`).
  - `0x04` (`u8`): `flags` (`0x80` = `FILE_NEED_EA`).
  - `0x05` (`u8`): `ea_name_length` (bytes, excluding NUL).
  - `0x06` (`le16`): `ea_value_length` (bytes).
  - `0x08`: `ea_name[ea_name_length]` (ASCII) + `0x00` (1-byte NUL) + `ea_value[ea_value_length]` + 0..3 bytes zero padding to 4-byte alignment.
- **WSL POSIX Metadata EAs (verified in `ntfs.sys` 10.0.26100.10068):**
  - `$LXUID` (`le32` UID), `$LXGID` (`le32` GID), `$LXMOD` (`le32` POSIX `mode_t` including file type bits), `$LXDEV` (`le64` or `le32+le32` major/minor device numbers for char/block nodes).
  - Kernel-protected EA prefixes: `$Kernel.` and `$Kernel.Purge.` (the latter is automatically purged by Windows if the file's data is modified).

#### 3.3.12 `$LOGGED_UTILITY_STREAM` (`0x100`)
Identical to `$DATA` except all modifications are logged via `$LogFile` as metadata. Used by EFS (`$EFS`) and TxF (`$TXF_DATA`). Our driver MUST preserve unknown `$LOGGED_UTILITY_STREAM` attributes untouched on rename/chmod/stat and refuse writes to EFS-encrypted files (`EACCES` / `EOPNOTSUPP`) rather than corrupting ciphertext.

---

## 4. Directory B+ Tree (`$I30`)

### 4.1 On-Disk Structures

#### `$INDEX_ROOT` (`0x90`, named `"$I30"`, always resident)
| Offset | Size | Type | Field | Description |
|---|---|---|---|---|
| `0x00` | 4 | `le32` | `attr_type` | `0x30` (`$FILE_NAME`) for `$I30` |
| `0x04` | 4 | `le32` | `collation_rule` | `0x01` (`COLLATION_FILENAME`) for `$I30` |
| `0x08` | 4 | `le32` | `index_block_size` | Byte size of each `INDX` block (matches BPB `index_block_size`, e.g. `4096`) |
| `0x0C` | 1 | `s8` | `clusters_per_index_block` | Same signed encoding as BPB |
| `0x0D` | 3 | `u8[3]` | `reserved` | `0` |
| `0x10` | 16 | `INDEX_HEADER` | `header` | Index node header (relative to `0x10`) |
| `0x20` | var | `INDEX_ENTRY[]` | `entries` | Sorted entries terminated by `INDEX_ENTRY_END` |

#### `INDEX_BLOCK` (in `$INDEX_ALLOCATION` `0xA0`, named `"$I30"`)
| Offset | Size | Type | Field | Description |
|---|---|---|---|---|
| `0x00` | 4 | `char[4]` | `magic` | `"INDX"` (`0x58444E49`) |
| `0x04` | 2 | `le16` | `usa_offset` | Typically `0x28` |
| `0x06` | 2 | `le16` | `usa_count` | `1 + index_block_size / 512` |
| `0x08` | 8 | `le64` | `lsn` | `$LogFile` LSN |
| `0x10` | 8 | `le64` | `index_block_vcn` | VCN of this block (clusters if `index_block_size >= cluster_size`, else 512B sectors) |
| `0x18` | 16 | `INDEX_HEADER` | `header` | Index node header (relative to `0x18`) |
| `0x28` | var | `le16[]` | `usa` | Update Sequence Array, followed by 8-byte aligned `entries` |

#### `INDEX_HEADER` (16 bytes)
| Offset | Size | Type | Field | Description |
|---|---|---|---|---|
| `0x00` | 4 | `le32` | `entries_offset` | Offset from start of `INDEX_HEADER` to first `INDEX_ENTRY` (8-byte aligned) |
| `0x04` | 4 | `le32` | `index_length` | Offset from start of `INDEX_HEADER` to end of last `INDEX_ENTRY` (including `INDEX_ENTRY_END`) |
| `0x08` | 4 | `le32` | `allocated_size` | Allocated byte size from start of `INDEX_HEADER` (`index_block_size - 0x18` for `INDX`; equals `index_length` for `$INDEX_ROOT`) |
| `0x0C` | 1 | `u8` | `flags` | `0x00` = `SMALL_INDEX` (leaf / resident only), `0x01` = `LARGE_INDEX` (has `$INDEX_ALLOCATION` subnodes) |
| `0x0D` | 3 | `u8[3]` | `reserved` | `0` |

#### `INDEX_ENTRY` (for `$I30`, 8-byte aligned)
| Offset | Size | Type | Field | Description |
|---|---|---|---|---|
| `0x00` | 8 | `le64` | `indexed_file` | `MFT_REF` of target file (`0` for `INDEX_ENTRY_END`) |
| `0x08` | 2 | `le16` | `length` | Total byte length of this entry (8-byte aligned, `>= 16`) |
| `0x0A` | 2 | `le16` | `key_length` | Byte length of `$FILE_NAME` key (`0` for `INDEX_ENTRY_END`) |
| `0x0C` | 2 | `le16` | `flags` | `0x01` = `INDEX_ENTRY_NODE` (has subnode VCN), `0x02` = `INDEX_ENTRY_END` (sentinel) |
| `0x0E` | 2 | `le16` | `reserved` | `0` |
| `0x10` | `key_length` | `FILE_NAME` | `key` | Full `$FILE_NAME` attribute payload (absent when `INDEX_ENTRY_END`) |
| `length - 8` | 8 | `le64` | `subnode_vcn` | **Present ONLY when `flags & INDEX_ENTRY_NODE` (`0x01`).** VCN of child `INDX` block containing all keys `< this.key` (or all keys `> previous` for `INDEX_ENTRY_END`). |

### 4.2 Collation Using `$UpCase`

`$UpCase` (MFT #10) is a 128 KiB (`65,536 * le16`) lookup table mapping every UTF-16 code unit `0x0000..0xFFFF` to its uppercase code unit. The driver MUST load `$UpCase` from the mounted volume (not hardcode a table, because Windows versions differ slightly in Unicode case-folding tables; a volume's `$I30` B+ trees are sorted strictly by **that volume's** `$UpCase`).

#### Exact `$I30` Comparison Function (`ntfs_collate_filename`)
Given two UTF-16LE names `(A, lenA)` and `(B, lenB)`:
1. **Primary Comparison (Case-Insensitive via `$UpCase`):**
   ```
   n = min(lenA, lenB)
   for i in 0 .. n-1:
       ua = upcase[A[i]]
       ub = upcase[B[i]]
       if ua != ub:
           return (ua < ub) ? -1 : +1
   if lenA != lenB:
       return (lenA < lenB) ? -1 : +1
   ```
2. **Secondary Tie-Break (Case-Sensitive / POSIX Order):**
   If primary comparison returns `0` (case-equivalent names, possible in POSIX namespace or case-sensitive directories):
   ```
   for i in 0 .. lenA-1:
       if A[i] != B[i]:
           return (A[i] < B[i]) ? -1 : +1
   return 0
   ```
   > **Key Invariant:** Because primary ordering is case-insensitive (`$UpCase`), all case-colliding entries (e.g., `"Foo"`, `"foo"`, `"FOO"`) are **adjacent** in the B+ tree, ordered among themselves by raw UTF-16LE code unit value.

### 4.3 Lookup Algorithm

1. Start at `$INDEX_ROOT` (`$I30`).
2. Scan entries in the current node:
   - If `entry.flags & INDEX_ENTRY_END`:
     - If `entry.flags & INDEX_ENTRY_NODE`: descend to `entry.subnode_vcn` (validate VCN is allocated in `$BITMAP` and guard against cycles via max depth `<= 32`).
     - Else: **NOT FOUND**.
   - Compute `cmp = primary_case_insensitive_cmp(target, entry.key.file_name)`:
     - If `cmp < 0`:
       - If `entry.flags & INDEX_ENTRY_NODE`: descend to `entry.subnode_vcn`.
       - Else: **NOT FOUND**.
     - If `cmp > 0`: advance to next entry.
     - If `cmp == 0`:
       - **In case-insensitive mode:** Match found! (Prefer exact case match if multiple case-colliding entries exist in the adjacent run; otherwise return first match).
       - **In case-sensitive mode:** Check raw UTF-16LE tie-break `raw_cmp`:
         - If `raw_cmp == 0`: **EXACT MATCH FOUND**.
         - If `raw_cmp < 0`: if `INDEX_ENTRY_NODE`, descend to `entry.subnode_vcn`; else **NOT FOUND**.
         - If `raw_cmp > 0`: advance to next entry (to inspect remaining adjacent case-colliding entries).

### 4.4 Insertion & Node Split Algorithm

1. Perform lookup to locate the target leaf node and insertion point (reject with `EEXIST` if an exact match exists, or if a case-insensitive match exists in a case-insensitive directory).
2. Construct the new `INDEX_ENTRY` (`new_len = align8(16 + key_len)`).
3. **Case A — Fits in current leaf:**
   - For `$INDEX_ROOT`: fits if `mft_record.bytes_in_use + new_len <= mft_record.bytes_allocated`.
   - For `INDX` block: fits if `header.index_length + new_len <= header.allocated_size`.
   - Shift trailing entries right by `new_len`, copy new entry, increment `header.index_length` (and for `$INDEX_ROOT`, update `header.allocated_size`, attribute `value_length`/`length`, and `mft_record.bytes_in_use`).
4. **Case B — Leaf is `$INDEX_ROOT` and overflows MFT record:**
   - If `$INDEX_ALLOCATION` does not yet exist:
     - Create `$BITMAP` (`$I30`, initially 8 bytes = 64 bits) and non-resident `$INDEX_ALLOCATION` (`$I30`, 1 `INDX` block at VCN 0). Mark bit 0 in `$BITMAP`.
     - Move all entries from `$INDEX_ROOT` into VCN 0 (plus the new entry), set `INDEX_ROOT.header.flags = LARGE_INDEX` (`0x01`), replace `$INDEX_ROOT` entries with a single `INDEX_ENTRY_END | INDEX_ENTRY_NODE` (24 bytes) pointing to `subnode_vcn = 0`.
   - If `$INDEX_ALLOCATION` already exists (`$INDEX_ROOT` is an internal root that overflowed due to a promoted split key):
     - Allocate a new `INDX` block `V_new` from `$BITMAP`, copy all current `$INDEX_ROOT` entries into `V_new`, and reset `$INDEX_ROOT` to a single `INDEX_ENTRY_END | INDEX_ENTRY_NODE` pointing to `V_new` (tree height increases by 1). Then retry inserting the promoted key into `V_new` (which will split `V_new`).
5. **Case C — `INDX` block overflows (Node Split):**
   - Temporarily materialize the sorted sequence of entries (existing + new entry) in a scratch buffer.
   - Choose the **median entry `M`** (entry straddling the byte midpoint `total_entries_bytes / 2`, ensuring both left and right halves fit in `index_block_size - 0x28 - 24`).
   - Allocate a new `INDX` block `V_left` (or `V_right`) from `$BITMAP` (extending `$INDEX_ALLOCATION` and `$BITMAP` if all bits are set).
   - **Left block (`V_left`):** Contains all entries strictly `< M`, followed by `INDEX_ENTRY_END` (if splitting an internal node, `INDEX_ENTRY_END` inherits `M.subnode_vcn`!).
   - **Right block (original block `V_orig`):** Contains all entries strictly `> M`, followed by the original `INDEX_ENTRY_END`.
   - **Promoted entry `P`:** Copy of `M` with `INDEX_ENTRY_NODE` set and `P.subnode_vcn = V_left` (length increased by 8 if `M` was a leaf entry).
   - Insert `P` into the parent node (before the entry whose `subnode_vcn` was `V_orig`). If the parent overflows, recursively split the parent up to `$INDEX_ROOT`.

### 4.5 Deletion, Rebalance & Edge Cases

1. Locate target entry `E` in node `N`.
2. **Case A — `E` is in a leaf node (`!(E.flags & INDEX_ENTRY_NODE)`):**
   - Remove `E` by shifting subsequent entries left by `E.length` and decrementing `header.index_length`.
   - **Empty `INDX` block reclamation:** If `N` is an `INDX` block and now contains ONLY `INDEX_ENTRY_END` (no keys):
     - Clear `N`'s bit in `$BITMAP`.
     - In parent `P`, find the entry `PE` whose `subnode_vcn == N.vcn`:
       - If `PE` is NOT `INDEX_ENTRY_END`: clear `INDEX_ENTRY_NODE` on `PE` (`PE.flags &= ~INDEX_ENTRY_NODE`) and shrink `PE.length` by 8 bytes (removing the dead `subnode_vcn` while preserving `PE` as a key entry in `P`).
       - If `PE` IS `INDEX_ENTRY_END` and `P` has a preceding entry `PE_prev`: `PE` cannot be removed directly without demoting `PE_prev` or reclaiming `P` if `P` is also empty. If `P` now has only `INDEX_ENTRY_END` with `PE.subnode_vcn == N.vcn` (and `N` is empty), clear `PE`'s `INDEX_ENTRY_NODE` flag and recursively reclaim `P` if `P` is an `INDX` block.
3. **Case B — `E` is in an internal node (`E.flags & INDEX_ENTRY_NODE`):**
   - Find the **in-order successor `S`**: descend into the child immediately to the right of `E` (i.e., the next entry's `subnode_vcn`), then follow the leftmost `subnode_vcn` until reaching a leaf node; `S` is the first entry in that leaf.
   - Remove `S` from its leaf node (handling empty-leaf reclamation if needed).
   - Replace `E`'s key and `indexed_file` with `S`'s key and `indexed_file`, **keeping `E`'s original `subnode_vcn`**.
   - **Critical Edge Case (Split-During-Delete):** Because `S.key_length` may be **larger** than `E.key_length`, replacing `E` with `S` can cause internal node `N` to overflow! The implementation MUST check `header.index_length - E.length + S_internal_len <= header.allocated_size`; if it overflows, perform a standard Node Split (§4.4 Case C) on `N`.
4. **Slack Space Handling:**
   - Bytes between `header_start + header.index_length` and `header_start + header.allocated_size` in an `INDX` block are slack space. Readers MUST ignore slack space; writers SHOULD zero slack space on block initialization/shrink to avoid leaking deleted filenames.
5. **Root Collapse:**
   - If `$INDEX_ROOT` has only `INDEX_ENTRY_END | INDEX_ENTRY_NODE` pointing to a single leaf `INDX` block whose entries fit back inside the MFT record, the driver MAY collapse the tree back to resident `$INDEX_ROOT` and delete `$INDEX_ALLOCATION` and `$BITMAP` (optional; Windows does this when a directory becomes empty).

---

## 5. Advanced NTFS Semantics

### 5.1 Hard Links
- Implemented by adding an additional `$FILE_NAME` attribute (referencing the new parent directory and name) to the target file's MFT record, inserting a matching entry into the parent's `$I30` index, and incrementing `mft_record.link_count`.
- **Limits:** Default Windows maximum is **1023** hard links per file (`1024` total `$FILE_NAME` entries including the primary link; raised when `NtfsAllowMaximumSupportedHardLinks = 1`).
- **Directories:** Hard links to directories are forbidden (`EPERM`).
- **Deletion (`unlink`):** Removes the `$I30` entry, removes the corresponding `$FILE_NAME` attribute (and its paired `FILE_NAME_DOS` attribute if one exists in the same parent), and decrements `link_count`. File data and MFT record(s) are freed only when `link_count == 0` and all open handles are closed.

### 5.2 8.3 Short Name Generation (`RtlGenerate8dot3Name`) & Windows Default
- **Windows 11 24H2 Default (`NtfsDisable8dot3NameCreation = 2`):** Per-volume setting. On modern Windows, non-system volumes have 8.3 short name creation **disabled by default**; system volumes may have it enabled or disabled depending on format/policy.
  - `0` = enabled on all volumes
  - `1` = disabled on all volumes
  - `2` = per-volume setting (default)
  - `3` = disabled on all non-system volumes
- **When a short name is required (if enabled):** A filename requires a separate `FILE_NAME_DOS` (`2`) sibling if it violates 8.3 rules (base > 8 chars, extension > 3 chars, multiple dots, spaces, invalid DOS chars `+ , ; = [ ]`, or mixed case not representable as pure uppercase/lowercase).
- **Generation Algorithm:**
  1. Strip spaces and leading/multiple dots (keep only the last dot for extension).
  2. Replace invalid 8.3 chars (`+ , ; = [ ]`) with `_`, map non-ASCII per OEM codepage (or `_`), and uppercase.
  3. Truncate base to up to 6 characters and extension to up to 3 characters.
  4. Try `BASE~1.EXT` through `BASE~4.EXT` (checking `$I30` for collisions).
  5. After 4 collisions, compute a 16-bit checksum of the original long filename, format as 4 uppercase hex digits `HHHH`, and try `BAHHHH~1.EXT` through `BAHHHH~9.EXT` (re-hashing if needed).
  6. Store the long name with `file_name_type = FILE_NAME_WIN32` (`1`) and the short name with `file_name_type = FILE_NAME_DOS` (`2`) in both the MFT record and `$I30`.

### 5.3 Per-Directory Case Sensitivity
- **Windows 11 24H2 Default (`NtfsEnableDirCaseSensitivity = 3`):** Enabled.
- **On-Disk Representation:** Stored in `$STANDARD_INFORMATION` at offset `0x28` (`version_number` / `dir_flags`): bit `0x00000001` = `FILE_CS_FLAG_CASE_SENSITIVE_DIR`.
- **Behavioral Rules:**
  - Setting `FILE_CS_FLAG_CASE_SENSITIVE_DIR` on a directory requires the directory to be **empty** (or no case-conflicting children when disabling).
  - Inside a case-sensitive directory, filenames are created with `FILE_NAME_POSIX` (`0`) or `FILE_NAME_WIN32` (`1`) and lookups require **exact UTF-16LE code-unit equality** (after locating the adjacent `$UpCase` run in `$I30`).
  - Not automatically inherited by newly created Win32 subdirectories (WSL/Linux callers may opt to inherit or set via `system.wsl_case_sensitive` extended attribute with ASCII value `"1"` or `"0"`).

### 5.4 Reparse Points (`$REPARSE_POINT` `0xC0` & `$Extend\$Reparse`)

#### On-Disk Header
- **Bit 31 (`0x80000000`):** `1` = Microsoft-owned tag (`REPARSE_DATA_BUFFER`, 8-byte header). `0` = 3rd-party tag (`REPARSE_GUID_DATA_BUFFER`, 24-byte header including 16-byte GUID).
- **Bit 29 (`0x20000000`):** `1` = Name surrogate (reparse point represents another named entity, e.g., symlink or mount point).
- **Bit 28 (`0x10000000`):** `1` = Valid on non-empty directories (e.g., cloud sync roots).

**Microsoft `REPARSE_DATA_BUFFER` Header (8 bytes):**
| Offset | Size | Type | Field |
|---|---|---|---|
| `0x00` | 4 | `le32` | `reparse_tag` |
| `0x04` | 2 | `le16` | `reparse_data_length` (bytes following `0x08`) |
| `0x06` | 2 | `le16` | `reserved` (`0`) |

#### Supported Reparse Tags & Payloads

1. **`IO_REPARSE_TAG_SYMLINK` (`0xA000000C`) — Windows Symbolic Link:**
   - `0x08` (`le16`): `substitute_name_offset` (relative to `0x14`)
   - `0x0A` (`le16`): `substitute_name_length` (bytes)
   - `0x0C` (`le16`): `print_name_offset` (relative to `0x14`)
   - `0x0E` (`le16`): `print_name_length` (bytes)
   - `0x10` (`le32`): `flags` (`0x00000000` = absolute NT path e.g. `\??\C:\foo`, `0x00000001` = `SYMLINK_FLAG_RELATIVE` e.g. `..\foo`)
   - `0x14` (`u8[]`): UTF-16LE `path_buffer`
   - *Linux translation:* Convert `\` to `/`; for relative links, emit directly; for absolute links, map `\??\X:\...` or strip drive prefix per mount config.

2. **`IO_REPARSE_TAG_MOUNT_POINT` (`0xA0000003`) — Junction / Volume Mount Point:**
   - `0x08` (`le16`): `substitute_name_offset` (relative to `0x10`)
   - `0x0A` (`le16`): `substitute_name_length` (bytes)
   - `0x0C` (`le16`): `print_name_offset` (relative to `0x10`)
   - `0x0E` (`le16`): `print_name_length` (bytes)
   - `0x10` (`u8[]`): UTF-16LE `path_buffer` (always absolute, e.g., `\??\D:\target` or `\??\Volume{GUID}\`).

3. **`IO_REPARSE_TAG_LX_SYMLINK` (`0xA000001D`) — WSL Symbolic Link:**
   - `0x08` (`le32`): `version` (must be `2`)
   - `0x0C` (`u8[reparse_data_length - 4]`): Raw **UTF-8** POSIX symlink target (no NUL terminator).

4. **WSL Special Files (empty payload, `reparse_data_length == 0`):**
   - `IO_REPARSE_TAG_AF_UNIX` (`0x80000023`): Unix domain socket (`S_IFSOCK`)
   - `IO_REPARSE_TAG_LX_FIFO` (`0x80000024`): Named pipe (`S_IFIFO`)
   - `IO_REPARSE_TAG_LX_CHR` (`0x80000025`): Character device (`S_IFCHR`, major/minor in `$EA` `$LXDEV`)
   - `IO_REPARSE_TAG_LX_BLK` (`0x80000026`): Block device (`S_IFBLK`, major/minor in `$EA` `$LXDEV`)

5. **`IO_REPARSE_TAG_WOF` (`0x80000017`) — Windows Overlay Filter (System Compression):**
   - `0x08` (`le32`): `wof_version` (`1`)
   - `0x0C` (`le32`): `wof_provider` (`2` = `WOF_PROVIDER_FILE` for compact OS; `1` = `WOF_PROVIDER_WIM`)
   - `0x10` (`le32`): `file_provider_version` (`1`)
   - `0x14` (`le32`): `compression_format` (`0`=XPRESS4K, `1`=LZX, `2`=XPRESS8K, `3`=XPRESS16K)
   - Compressed data resides in named `$DATA` stream `WofCompressedData` (see `ntfs-runtime.md`).

6. **Cloud / Placeholder Tags (`IO_REPARSE_TAG_CLOUD` `0x9000001A`, `CLOUD_1..CLOUD_F` `0x9000101A..0x9000F01A`), Dedup (`0x80000013`), AppExecLink (`0x8000001B`):**
   - Unhydrated cloud placeholders (`FILE_ATTRIBUTE_OFFLINE` / `RECALL_ON_DATA_ACCESS`) MUST NOT be silently overwritten; return `EOPNOTSUPP` / `ENODATA` on read of offline data unless hydrated.

#### `$Extend\$Reparse` (`$R` Index) Maintenance
- Whenever a `$REPARSE_POINT` attribute is created, modified, or deleted on any file:
  1. Set/clear `FILE_ATTRIBUTE_REPARSE_POINT` (`0x0400`) in `$STANDARD_INFORMATION` and all `$FILE_NAME` attributes, and copy `reparse_tag` into `$FILE_NAME.reparse_tag` (`0x3C`).
  2. Insert/update/delete the entry in `\$Extend\$Reparse` view index `$R` with key `(le32 reparse_tag, le64 mft_ref)` (12 bytes, `COLLATION_NTOFS_ULONGS` = `0x13`).

### 5.5 `$Secure` (MFT #9: `$SDS`, `$SDH`, `$SII`)

NTFS 3.0+ deduplicates security descriptors in `$Secure`:
- **`$SDS` (`$DATA` stream):** Stores all unique security descriptors in **256 KiB (`0x40000`) mirrored chunks**.
  - Every descriptor written at offset `O` within chunk `2*k` (`O % 0x80000 < 0x40000`) is written **identically** at `O + 0x40000` (the mirror half of the 512 KiB pair).
  - Entries are **16-byte aligned** and never straddle a 256 KiB chunk boundary (if an entry does not fit in the remaining bytes of the current 256 KiB half, zero-pad to the next `0x80000` boundary).
  - **20-byte `SECURITY_DESCRIPTOR_HEADER`:**
    - `0x00` (`le32`): `hash`
    - `0x04` (`le32`): `security_id` (starts at `0x100` = 256; monotonically allocated)
    - `0x08` (`le64`): `offset` (byte offset in `$SDS`)
    - `0x10` (`le32`): `length` (`20 + sd_byte_length`)
    - `0x14`: Self-relative Windows `SECURITY_DESCRIPTOR` (`sd_byte_length` bytes).
- **Exact `$SDH` Hash Algorithm:**
  ```c
  uint32_t ntfs_sd_hash(const uint8_t *sd, uint32_t sd_len) {
      uint32_t hash = 0;
      uint32_t words = sd_len / 4;
      for (uint32_t i = 0; i < words; i++) {
          uint32_t w = le32_read(sd + i * 4);
          hash = ((hash << 3) | (hash >> 29)) + w;
      }
      return hash;
  }
  ```
- **`$SDH` View Index:** Key = `(le32 hash, le32 security_id)` (`COLLATION_NTOFS_SECURITY_HASH` = `0x12`), Data = 20-byte `SECURITY_DESCRIPTOR_HEADER` (+ 4 bytes `"II\0\0"` padding in Windows). Used to deduplicate descriptors on creation: look up by `hash`, byte-compare SDs in `$SDS`, reuse `security_id` if identical; otherwise append to `$SDS` (and its mirror) and insert into both `$SDH` and `$SII`.
- **`$SII` View Index:** Key = `le32 security_id` (`COLLATION_NTOFS_ULONG` = `0x10`), Data = 20-byte `SECURITY_DESCRIPTOR_HEADER`. Used to resolve `$STANDARD_INFORMATION.security_id` to `$SDS` offset/length.

### 5.6 `$UsnJrnl` (`$Max` and `$J`), `$Quota`, `$ObjId`, and `$Volume` Dirty Bit

- **`$Extend\$UsnJrnl`:**
  - **`$Max` (`$DATA`, 32 bytes):** `0x00` `maximum_size` (`le64`), `0x08` `allocation_delta` (`le64`), `0x10` `usn_id` (`le64`, creation FILETIME), `0x18` `lowest_valid_usn` (`le64`).
  - **`$J` (`$DATA`, sparse):** Append-only stream of 8-byte aligned `USN_RECORD_V2` (60B header + UTF-16LE filename) or `USN_RECORD_V3` (76B header, 128-bit file ref). A record's `usn` equals its byte offset in `$J`. Records never cross a 4 KiB page boundary (zero-filled to next page). When `$J` exceeds `maximum_size + allocation_delta`, the leading `allocation_delta` bytes are punched sparse and `lowest_valid_usn` is advanced.
  - *Driver policy:* If `$UsnJrnl` is active on a volume, our driver MUST either append valid `USN_RECORD_V2` entries and update `$STANDARD_INFORMATION.usn`, or (if `usn=off` / unsupported) preserve `$Max`/`$J` cleanly or follow the configured mount switch without corrupting `$J`.
- **`$Extend\$ObjId` (`$O` index):** Key = 16-byte `object_id` (`COLLATION_NTOFS_ULONGS` = `0x13`), Data = 64 bytes (`MFT_REF` + `birth_volume_id` + `birth_object_id` + `domain_id`). When deleting a file with `$OBJECT_ID`, remove its `$O` entry.
- **`$Extend\$Quota` (`$O` & `$Q` indexes):** `$O` maps SID -> `owner_id`; `$Q` maps `owner_id` -> quota limits/usage (`flags`, `change_time`, `quota_used`, `quota_threshold`, `quota_limit`, `exceeded_time`, `sid`). If quotas are active (`$Q` default entry flags bit `0x00000010` = `QUOTA_FLAG_TRACKING_ENABLED`), update `quota_used` or set `QUOTA_FLAG_OUT_OF_DATE` (`0x00000200`) so Windows reconciles on next mount.
- **`$Volume` Dirty Bit (`VOLUME_IS_DIRTY = 0x0001`):**
  - On read-write mount: if `VOLUME_IS_DIRTY` is already set, refuse RW mount unless `recover` succeeds (or user forces); do **not** silently clear `VOLUME_IS_DIRTY` unless full `$LogFile` recovery succeeded cleanly.
  - On any unrecoverable metadata error during RW operation: immediately set `VOLUME_IS_DIRTY` in `$Volume` (`$VOLUME_INFORMATION`), flush `$Volume` + `$MFTMirr`, and remount read-only so Windows `chkdsk` will inspect the volume.
  - On clean unmount: flush all dirty data/metadata, write clean `$LogFile` checkpoint (see `ntfs-runtime.md`), and ensure `VOLUME_IS_DIRTY` is clear.

---

## 6. Windows Default NTFS Settings & Linux FUSE Mount Switches

### 6.1 Verified Windows 11 24H2 Defaults (`ntfs.sys` 10.0.26100.10068)

Extracted and verified from `C:\Windows\System32\drivers\ntfs.sys` parameter definitions and `HKLM\SYSTEM\CurrentControlSet\Control\FileSystem` / `fsutil behavior query`:

| Registry Parameter | Windows 11 24H2 Default | Effective Behavior |
|---|---|---|
| `NtfsDisableLastAccessUpdate` | `0x80000002` (System Managed, Enabled on <=128 GiB; Disabled on larger volumes via `NtfsLastAccessUpdatePolicyVolumeSizeThreshold`) | Lazy/batched `atime` updates (1-hour granularity when enabled) |
| `NtfsDisable8dot3NameCreation` | `2` (Per-volume setting) | Disabled by default on non-system volumes; per-volume policy |
| `NtfsEnableDirCaseSensitivity` | `3` | Per-directory case sensitivity (`FILE_CS_FLAG_CASE_SENSITIVE_DIR`) enabled |
| `NtfsMftZoneReservation` | `0` (Tier 1) | 12.5% of volume (200 MiB minimum) reserved for `$MFT` growth |
| `NtfsDisableCompression` | `0` | Native LZNT1 compression enabled (on `<= 4 KiB` clusters) |
| `NtfsDisableEncryption` | `0` | EFS enabled (driver preserves EFS streams, refuses plaintext overwrite) |
| `DisableDeleteNotification` | `0` | TRIM / UNMAP enabled for freed clusters |
| `NtfsAllowMaximumSupportedHardLinks` | `0` | Default max 1023 hard links per file |
| `NtfsLimitPhysicalSectorSize` | `1` | Caps reported physical sector size at 4096 bytes |
| `NtfsQuotaNotifyRate` | `3600` (seconds) | Quota notification interval |
| `NtfsTrimListLengthThreshold` | `100000` | Max queued extents for batched TRIM |
| `SymlinkLocalToLocalEvaluation` | `1` | Local-to-local symlinks evaluated |
| `SymlinkLocalToRemoteEvaluation` | `1` | Local-to-remote symlinks evaluated |
| `LongPathsEnabled` | `1` | Paths > 260 chars allowed (NTFS native max: 32,767 UTF-16 code units) |

### 6.2 Recommended Linux FUSE Mount Switches

Every Windows default above is mirrored as the driver's default behavior, with an explicit FUSE mount switch to override it:

| Mount Option | Default (Windows-Compatible) | Override Values & Semantics |
|---|---|---|
| `lastaccess` / `atime` | `lastaccess=win` (matches `relatime` / 1-hour lazy update) | `noatime` (disable), `strictatime` (every read), `relatime`, `win` (Windows 1-hour threshold) |
| `8dot3` | `8dot3=off` (matches modern non-system volume default) | `off` (no DOS names), `on` (always generate 8.3 pairs), `volume` (honor volume policy) |
| `case_sensitive` | `case_sensitive=windows` (case-insensitive except dirs with `FILE_CS_FLAG_CASE_SENSITIVE_DIR`) | `windows` (per-dir flag), `always` (POSIX case-sensitive everywhere), `never` (force case-insensitive) |
| `windows_names` | `windows_names` (enabled: enforce Win32 filename rules in non-case-sensitive dirs) | `posix_names` / `nowindows_names` (allow `: * ? " < > |` and trailing spaces/dots via POSIX namespace) |
| `compression` | `compression=on` (read LZNT1 + WOF; write LZNT1 on compressed dirs/files) | `on`, `off` (read-only compression; new files uncompressed) |
| `sparse` | `sparse=on` (support `FILE_ATTRIBUTE_SPARSE_FILE` & hole punching) | `on`, `off` (zero-fill instead of sparse runs) |
| `permissions` / `acl` | `permissions=wsl` (honor `$LXUID`/`$LXGID`/`$LXMOD` EAs if present, fallback to `uid`/`gid`/`fmask`/`dmask`) | `wsl` (WSL EAs + fallback), `acl` (POSIX ACL <-> `$Secure` SD mapping), `default` (fixed `uid`/`gid`/`fmask`/`dmask` only) |
| `uid=N`, `gid=N`, `fmask=M`, `dmask=M` | `uid=0,gid=0,fmask=0022,dmask=0022` | Fallback ownership and permission masks when no WSL EA / ACL mapping applies |
| `streams` | `streams=xattr` (expose named `$DATA` ADS via `user.ntfs.stream.<name>` xattrs) | `xattr`, `windows` (colon `file:stream` syntax), `none` (hide ADS) |
| `recover` / `norecover` | `recover` (replay `$LogFile` automatically on dirty mount) | `recover`, `norecover` (fail mount if `$LogFile` is dirty) |
| `ro` / `rw` | `rw` (falls back to refusal if volume is dirty & unrecoverable) | `ro` (strict read-only; zero writes to block device), `rw` |
| `discard` / `nodiscard` | `discard` (matches `DisableDeleteNotification = 0`) | `discard` (issue `BLKDISCARD`/TRIM on cluster free), `nodiscard` |
| `mftzone=N` | `mftzone=1` (12.5% MFT zone, matching `NtfsMftZoneReservation = 0`) | `1` (12.5%), `2` (25%), `3` (37.5%), `4` (50%) |
| `usn` | `usn=update` (append `USN_RECORD_V2` when `$UsnJrnl` is active) | `update`, `preserve` (leave untouched), `off` |
| `hide_hid_files` / `hide_dot_files` / `show_sys_files` | `show_sys_files=off`, `hide_hid_files=off`, `hide_dot_files=off` | Toggle visibility of `$MFT`..`$Extend`, `FILE_ATTRIBUTE_HIDDEN`, and dotfiles |
| `max_hard_links=N` | `max_hard_links=1023` (matches `NtfsAllowMaximumSupportedHardLinks = 0`) | Integer `1023..65535` |
| `iocharset=NAME` | `iocharset=utf8` | Userspace path encoding (always converted to/from UTF-16LE on disk) |
