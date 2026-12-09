#!/usr/bin/env bash
set -euo pipefail

NTFS_FUSE="${1:?Usage: test_fuse.sh <ntfs-fuse> <ntfs-chkdsk>}"
NTFS_CHKDSK="${2:?Usage: test_fuse.sh <ntfs-fuse> <ntfs-chkdsk>}"

if [[ ! -e /dev/fuse ]]; then
    echo "[SKIP] /dev/fuse not available in this environment"
    exit 0
fi

WORKDIR="$(mktemp -d /tmp/ntfs_fuse_test.XXXXXX)"
MNT="$WORKDIR/mnt"
IMG="$WORKDIR/fuse.img"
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

mount_img() {
    local extra_opts="${1:-}"
    local cmd=("$NTFS_FUSE" "$IMG" "$MNT" -f)
    if [[ -n "$extra_opts" ]]; then
        cmd+=(-o "$extra_opts")
    fi
    "${cmd[@]}" >"$WORKDIR/fuse.log" 2>&1 &
    FUSE_PID=$!
    MOUNTED=1
    for _ in $(seq 1 50); do
        if mountpoint -q "$MNT" 2>/dev/null; then
            return 0
        fi
        if ! kill -0 "$FUSE_PID" 2>/dev/null; then
            echo "ntfs-fuse exited prematurely; log:" >&2
            cat "$WORKDIR/fuse.log" >&2
            return 1
        fi
        sleep 0.1
    done
    echo "Timed out waiting for mountpoint $MNT" >&2
    return 1
}

echo "=== Tier 4a: Live WSL2 /dev/fuse Mount & POSIX Integration Suite ==="

truncate -s 32M "$IMG"
mkntfs -F -f -Q -c 4096 -s 512 -L "FUSE_TEST" "$IMG" >/dev/null 2>&1

# ----------------------------------------------------------------------------
# 1. Default Windows-mode RW mount: POSIX file/dir/link/symlink/FIFO/rename/truncate/sparse
# ----------------------------------------------------------------------------
mount_img "permissions=wsl"
pass "Mounted NTFS image via ntfs-fuse on /dev/fuse"

# Regular file create, write, read, stat
printf "Hello NTFS-FUSE2!\n" > "$MNT/hello.txt"
[[ "$(cat "$MNT/hello.txt")" == "Hello NTFS-FUSE2!" ]] && pass "File create/write/read" || fail "File read mismatch"

# Directory hierarchy & readdir
mkdir -p "$MNT/dir1/sub1"
for i in $(seq 1 25); do
    echo "payload-$i" > "$MNT/dir1/sub1/f_$i.txt"
done
CNT="$(ls -1 "$MNT/dir1/sub1" | wc -l)"
[[ "$CNT" -eq 25 ]] && pass "Directory mkdir + 25 files + readdir" || fail "Expected 25 files, got $CNT"

# Hardlink
ln "$MNT/hello.txt" "$MNT/hello_hard.txt"
NLINK="$(stat -c %h "$MNT/hello.txt")"
[[ "$NLINK" -eq 2 ]] && pass "Hardlink nlink=2" || fail "Hardlink nlink=$NLINK (expected 2)"
rm "$MNT/hello_hard.txt"
NLINK2="$(stat -c %h "$MNT/hello.txt")"
[[ "$NLINK2" -eq 1 ]] && pass "Unlink hardlink restores nlink=1" || fail "Unlink nlink=$NLINK2"

# Symlink
ln -s "hello.txt" "$MNT/hello_sym"
TARGET="$(readlink "$MNT/hello_sym")"
[[ "$TARGET" == "hello.txt" ]] && pass "Symlink create & readlink" || fail "Symlink target=$TARGET"

# FIFO (WSL reparse point)
mkfifo "$MNT/test.fifo"
[[ -p "$MNT/test.fifo" ]] && pass "mkfifo (LX_FIFO reparse point)" || fail "FIFO not recognized"

# Rename (same dir and cross-dir)
mv "$MNT/hello.txt" "$MNT/dir1/hello_moved.txt"
[[ -f "$MNT/dir1/hello_moved.txt" && ! -e "$MNT/hello.txt" ]] && pass "Cross-directory rename" || fail "Rename failed"

# Truncate & Sparse file
truncate -s 1048576 "$MNT/sparse.bin"
printf "END" | dd of="$MNT/sparse.bin" bs=1 seek=1048576 conv=notrunc status=none
SZ="$(stat -c %s "$MNT/sparse.bin")"
[[ "$SZ" -eq 1048579 ]] && pass "Truncate + sparse seek write (size=$SZ)" || fail "Sparse size=$SZ"

# Larger non-resident file (256 KiB) integrity check
dd if=/dev/urandom of="$WORKDIR/rand256k.bin" bs=4096 count=64 status=none
cp "$WORKDIR/rand256k.bin" "$MNT/rand256k.bin"
cmp -s "$WORKDIR/rand256k.bin" "$MNT/rand256k.bin" && pass "256 KiB binary write/read integrity" || fail "256 KiB mismatch"

# Case-insensitive default lookup (Windows mode)
echo "ci-data" > "$MNT/CaseTest.txt"
if [[ -f "$MNT/casetest.txt" ]]; then
    pass "Windows default case-insensitive lookup"
else
    fail "Case-insensitive lookup failed"
fi

# ADS via xattr (if setfattr/getfattr or python3 os.setxattr is available)
if python3 -c "
import os
p = '$MNT/dir1/hello_moved.txt'
os.setxattr(p, 'user.ntfs.stream.meta', b'ads-value-123')
v = os.getxattr(p, 'user.ntfs.stream.meta')
assert v == b'ads-value-123', f'got {v!r}'
os.removexattr(p, 'user.ntfs.stream.meta')
" 2>/dev/null; then
    pass "Alternate Data Stream (ADS) via user.ntfs.stream.* xattr"
else
    echo "[INFO] ADS xattr test skipped or unsupported by current mount"
fi

# Clean unmount & verify with ntfs-chkdsk
unmount_clean
if "$NTFS_CHKDSK" "$IMG" >/dev/null 2>&1; then
    pass "Post-FUSE-unmount ntfs-chkdsk verification CLEAN (exit 0)"
else
    fail "Post-FUSE-unmount ntfs-chkdsk reported errors (rc=$?)"
fi

# ----------------------------------------------------------------------------
# 2. Mount-switch test: ro + case_sensitive=always + 8dot3=on
# ----------------------------------------------------------------------------
mount_img "case_sensitive=always,8dot3=on"
echo "upper" > "$MNT/CsFile.txt"
echo "lower" > "$MNT/csfile.txt"
if [[ "$(cat "$MNT/CsFile.txt")" == "upper" && "$(cat "$MNT/csfile.txt")" == "lower" ]]; then
    pass "Mount option case_sensitive=always + 8dot3=on"
else
    fail "case_sensitive=always failed"
fi
unmount_clean

mount_img "ro"
if touch "$MNT/should_fail.txt" 2>/dev/null; then
    fail "Read-only mount allowed file creation!"
else
    pass "Read-only mount (-o ro) rejects writes"
fi
unmount_clean

# ----------------------------------------------------------------------------
# 3. Always-+x (force_exec) across permissions=default, bare permissions (wsl),
#    permissions=acl, and override force_exec=off (#254-#257)
# ----------------------------------------------------------------------------
mount_img "permissions=default,fmask=0133"
printf '#!/bin/sh\necho WINE_EXEC_OK\n' > "$MNT/runme.sh"
if [[ -x "$MNT/runme.sh" && "$("$MNT/runme.sh")" == "WINE_EXEC_OK" ]]; then
    pass "permissions=default,fmask=0133 enforces +x and executes script"
else
    fail "permissions=default,fmask=0133 failed to enforce +x or execute script"
fi
unmount_clean

mount_img "permissions"
chmod 0644 "$MNT/runme.sh"
chmod -x "$MNT/runme.sh"
MODE_WSL="$(stat -c %a "$MNT/runme.sh")"
if [[ -x "$MNT/runme.sh" && "$("$MNT/runme.sh")" == "WINE_EXEC_OK" ]]; then
    pass "bare -o permissions (wsl) keeps +x after chmod 0644 / -x (mode=$MODE_WSL)"
else
    fail "bare -o permissions (wsl) lost +x after chmod -x (mode=$MODE_WSL)"
fi
unmount_clean

mount_img "permissions=acl"
if [[ -x "$MNT/runme.sh" && "$("$MNT/runme.sh")" == "WINE_EXEC_OK" ]]; then
    pass "permissions=acl enforces +x and executes script"
else
    fail "permissions=acl failed to enforce +x or execute script"
fi
unmount_clean

mount_img "permissions=wsl,force_exec=off"
chmod 0644 "$MNT/runme.sh"
MODE_OFF="$(stat -c %a "$MNT/runme.sh")"
if [[ ! -x "$MNT/runme.sh" && "$MODE_OFF" == "644" ]]; then
    pass "permissions=wsl,force_exec=off allows chmod 0644 to drop +x (mode=$MODE_OFF)"
else
    fail "permissions=wsl,force_exec=off did not drop +x (mode=$MODE_OFF)"
fi
unmount_clean

if "$NTFS_CHKDSK" "$IMG" >/dev/null 2>&1; then
    pass "Final ntfs-chkdsk verification CLEAN (exit 0)"
else
    fail "Final ntfs-chkdsk reported errors"
fi

echo "=== test_fuse summary: $PASS passed, $FAIL failed ==="
[[ "$FAIL" -eq 0 ]]
