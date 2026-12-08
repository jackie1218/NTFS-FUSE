#!/usr/bin/env bash
set -euo pipefail

NTFS_FUSE="${1:?Usage: test_fuse_dataloss.sh <ntfs-fuse> <ntfs-chkdsk>}"
NTFS_CHKDSK="${2:?Usage: test_fuse_dataloss.sh <ntfs-fuse> <ntfs-chkdsk>}"

if [[ ! -e /dev/fuse ]]; then
    echo "[SKIP] /dev/fuse not available in this environment"
    exit 0
fi

WORKDIR="$(mktemp -d /tmp/ntfs_fuse_dl.XXXXXX)"
MNT="$WORKDIR/mnt"
IMG="$WORKDIR/dl.img"
mkdir -p "$MNT"

MOUNTED=0
FUSE_PID=""

unmount_clean() {
    if [[ "$MOUNTED" -eq 1 ]]; then
        fusermount3 -u "$MNT" 2>/dev/null || umount "$MNT" 2>/dev/null || true
        if [[ -n "$FUSE_PID" ]]; then
            wait "$FUSE_PID" 2>/dev/null || true
        fi
        MOUNTED=0
        FUSE_PID=""
    fi
}

cleanup() {
    unmount_clean
    rm -rf "$WORKDIR"
}
trap cleanup EXIT

echo "=== Tier 4e: Live /dev/fuse Open-Unlinked, Rename-Over-Open & Metafile Protection ==="

truncate -s 32M "$IMG"
mkntfs -F -f -Q -c 4096 -s 512 -L "DL_FUSE" "$IMG" >/dev/null 2>&1

"$NTFS_FUSE" "$IMG" "$MNT" -f -o permissions=wsl >"$WORKDIR/fuse.log" 2>&1 &
FUSE_PID=$!
MOUNTED=1
for _ in $(seq 1 50); do
    if mountpoint -q "$MNT" 2>/dev/null; then
        break
    fi
    if ! kill -0 "$FUSE_PID" 2>/dev/null; then
        echo "[FAIL] ntfs-fuse exited prematurely; log:" >&2
        cat "$WORKDIR/fuse.log" >&2
        exit 1
    fi
    sleep 0.1
done

python3 - "$MNT" <<'PYEOF'
import os
import sys

mnt = sys.argv[1]

# 1. Open-unlinked file isolation under MFT/cluster reuse pressure
path_a = os.path.join(mnt, "file_a.bin")
data_a = b"A" * 16384
with open(path_a, "wb") as f:
    f.write(data_a)

fd_a = os.open(path_a, os.O_RDWR)
os.unlink(path_a)
assert not os.path.exists(path_a), "file_a.bin should be unlinked"

# Create 20 new files (if MFT/clusters were prematurely freed, they would collide with fd_a)
others = []
for i in range(20):
    p = os.path.join(mnt, f"reuse_{i:02d}.bin")
    pat = bytes([(0x30 + i) & 0xFF]) * 16384
    with open(p, "wb") as f:
        f.write(pat)
    others.append((p, pat))

# Verify fd_a still reads exact data_a
got_a = os.pread(fd_a, 16384, 0)
assert got_a == data_a, "open-unlinked fd_a corrupted by new file allocations!"

# Write through fd_a and verify neither fd_a nor any reuse_* file is corrupted
os.pwrite(fd_a, b"Z" * 4096, 4096)
got_z = os.pread(fd_a, 4096, 4096)
assert got_z == b"Z" * 4096, "write to open-unlinked fd_a failed!"
for p, pat in others:
    with open(p, "rb") as f:
        assert f.read() == pat, f"open-unlinked write corrupted {p}!"
os.close(fd_a)
print("[PASS] Open-unlinked file read/write isolation under MFT/cluster reuse")

# 2. Rename-over-open file isolation
path_v = os.path.join(mnt, "victim.bin")
path_r = os.path.join(mnt, "replacer.bin")
data_v = b"V" * 16384
data_r = b"R" * 16384
with open(path_v, "wb") as f:
    f.write(data_v)
with open(path_r, "wb") as f:
    f.write(data_r)

fd_v = os.open(path_v, os.O_RDWR)
os.rename(path_r, path_v)

# Create more files
for i in range(10):
    with open(os.path.join(mnt, f"post_ren_{i}.bin"), "wb") as f:
        f.write(b"P" * 8192)

assert os.pread(fd_v, 16384, 0) == data_v, "rename-over-open fd_v corrupted!"
with open(path_v, "rb") as f:
    assert f.read() == data_r, "renamed replacer file corrupted!"
os.close(fd_v)
print("[PASS] Rename-over-open file isolation")

# 3. System metafiles hidden from root listing
root_entries = os.listdir(mnt)
for sys_name in ("$MFT", "$Bitmap", "$LogFile", "$Boot", "$Extend"):
    assert sys_name not in root_entries, f"system metafile {sys_name} exposed in readdir!"
    assert not os.path.exists(os.path.join(mnt, sys_name)), f"{sys_name} accessible via stat!"
print("[PASS] System metafiles hidden from live FUSE root")
PYEOF

# 4. rm -rf "$MNT"/* must safely remove all user files without touching system metafiles
rm -rf "$MNT"/*
unmount_clean

if "$NTFS_CHKDSK" "$IMG" >/dev/null 2>&1; then
    echo "[PASS] Post-rm-rf & deferred-reclaim ntfs-chkdsk verification CLEAN (exit 0)"
else
    rc=$?
    echo "[FAIL] Post-dataloss-test ntfs-chkdsk reported errors (rc=$rc)" >&2
    "$NTFS_CHKDSK" "$IMG" >&2 || true
    exit 1
fi

echo "=== test_fuse_dataloss: ALL PASSED ==="
