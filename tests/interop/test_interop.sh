#!/usr/bin/env bash
set -euo pipefail

NTFS_FUSE="${1:?Usage: test_interop.sh <ntfs-fuse> <ntfs-chkdsk>}"
NTFS_CHKDSK="${2:?Usage: test_interop.sh <ntfs-fuse> <ntfs-chkdsk>}"

if ! command -v ntfsinfo >/dev/null 2>&1; then
    echo "[SKIP] ntfsinfo (ntfs-3g) not installed"
    exit 0
fi

if [[ ! -e /dev/fuse ]]; then
    echo "[SKIP] /dev/fuse not available"
    exit 0
fi

WORKDIR="$(mktemp -d /tmp/ntfs_interop_test.XXXXXX)"
MNT="$WORKDIR/mnt"
IMG="$WORKDIR/interop.img"
mkdir -p "$MNT"

MOUNTED=0
FUSE_PID=""

cleanup() {
    if [[ "$MOUNTED" -eq 1 ]]; then
        fusermount3 -u "$MNT" 2>/dev/null || umount "$MNT" 2>/dev/null || true
        [[ -n "$FUSE_PID" ]] && wait "$FUSE_PID" 2>/dev/null || true
    fi
    rm -rf "$WORKDIR"
}
trap cleanup EXIT

PASS=0
FAIL=0

pass() {
    echo "[PASS] $1"
    PASS=$((PASS + 1))
}

fail() {
    echo "[FAIL] $1" >&2
    FAIL=$((FAIL + 1))
}

echo "=== Tier 4b: Bidirectional mkntfs / ntfs-3g (ntfsinfo) Interop Suite ==="

truncate -s 32M "$IMG"
mkntfs -F -f -Q -c 4096 -s 512 -L "INTEROP_V" "$IMG" >/dev/null 2>&1

# Mount with our ntfs-fuse driver and populate files, directories, symlinks, hardlinks
"$NTFS_FUSE" "$IMG" "$MNT" -f >"$WORKDIR/fuse.log" 2>&1 &
FUSE_PID=$!
MOUNTED=1
for _ in $(seq 1 50); do
    mountpoint -q "$MNT" 2>/dev/null && break
    sleep 0.1
done

mkdir -p "$MNT/projects/src"
echo "Clean-room NTFS interop payload" > "$MNT/projects/README.txt"
dd if=/dev/zero of="$MNT/projects/src/data_64k.bin" bs=4096 count=16 status=none
ln "$MNT/projects/README.txt" "$MNT/projects/README_link.txt"
ln -s "projects/README.txt" "$MNT/top_link"

# Clean unmount
fusermount3 -u "$MNT"
wait "$FUSE_PID" 2>/dev/null || true
MOUNTED=0
FUSE_PID=""

# Verify with our ntfs-chkdsk
if "$NTFS_CHKDSK" "$IMG" >/dev/null 2>&1; then
    pass "ntfs-chkdsk reports volume CLEAN after ntfs-fuse writes"
else
    fail "ntfs-chkdsk reported errors on interop image"
fi

# Verify with third-party ntfs-3g's ntfsinfo!
if ntfsinfo -m "$IMG" >"$WORKDIR/ntfsinfo_vol.txt" 2>&1; then
    grep -q "INTEROP_V" "$WORKDIR/ntfsinfo_vol.txt" && pass "ntfsinfo -m reads volume header & label INTEROP_V" || fail "ntfsinfo -m missing label"
else
    fail "ntfsinfo -m failed to parse image"
fi

if ntfsinfo -F "/projects/README.txt" "$IMG" >"$WORKDIR/ntfsinfo_file.txt" 2>&1; then
    pass "ntfsinfo -F /projects/README.txt parsed MFT record & attributes"
else
    fail "ntfsinfo -F /projects/README.txt failed"
fi

if ntfsinfo -F "/projects/src/data_64k.bin" "$IMG" >/dev/null 2>&1; then
    pass "ntfsinfo -F /projects/src/data_64k.bin parsed non-resident data runs"
else
    fail "ntfsinfo -F /projects/src/data_64k.bin failed"
fi

if ntfsinfo -F "/top_link" "$IMG" >/dev/null 2>&1; then
    pass "ntfsinfo -F /top_link parsed symlink reparse point"
else
    fail "ntfsinfo -F /top_link failed"
fi

echo "=== test_interop summary: $PASS passed, $FAIL failed ==="
[[ "$FAIL" -eq 0 ]]
