#!/usr/bin/env bash
set -euo pipefail

NTFS_FUSE="${1:?Usage: test_fuse_fstab.sh <ntfs-fuse> <ntfs-chkdsk> <ntfs_corrupt>}"
NTFS_CHKDSK="${2:?Usage: test_fuse_fstab.sh <ntfs-fuse> <ntfs-chkdsk> <ntfs_corrupt>}"
NTFS_CORRUPT="${3:?Usage: test_fuse_fstab.sh <ntfs-fuse> <ntfs-chkdsk> <ntfs_corrupt>}"

if [[ ! -e /dev/fuse ]]; then
    echo "[SKIP] /dev/fuse not available in this environment"
    exit 0
fi

WORKDIR="$(mktemp -d /tmp/ntfs_fstab_test.XXXXXX)"
STAGING="$WORKDIR/sbin"
MNT="$WORKDIR/mnt"
IMG="$WORKDIR/fstab.img"
mkdir -p "$STAGING" "$MNT"

ln -sf "$NTFS_FUSE" "$STAGING/mount.ntfs-fuse"
ln -sf "$NTFS_CHKDSK" "$STAGING/fsck.ntfs"

MOUNT_HELPER="$STAGING/mount.ntfs-fuse"
FSCK_HELPER="$STAGING/fsck.ntfs"

unmount_mnt() {
    if mountpoint -q "$MNT" 2>/dev/null; then
        fusermount3 -u "$MNT" 2>/dev/null || umount "$MNT" 2>/dev/null || true
        for _ in $(seq 1 40); do
            mountpoint -q "$MNT" 2>/dev/null || break
            sleep 0.05
        done
    fi
}

cleanup() {
    unmount_mnt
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

wait_mounted() {
    for _ in $(seq 1 50); do
        if mountpoint -q "$MNT" 2>/dev/null; then
            return 0
        fi
        sleep 0.05
    done
    return 1
}

echo "=== Tier 4f: /etc/fstab & mount.ntfs-fuse / fsck.ntfs Compatibility Suite ==="

truncate -s 32M "$IMG"
mkntfs -F -f -Q -c 4096 -s 512 -L "FSTAB_V" "$IMG" >/dev/null 2>&1

# ----------------------------------------------------------------------------
# 1. Daemonized mount.ntfs-fuse with full realistic /etc/fstab option string
# ----------------------------------------------------------------------------
if timeout 10 "$MOUNT_HELPER" "$IMG" "$MNT" -n -v \
    -o defaults,auto,nofail,user,_netdev,x-systemd.automount,x-systemd.device-timeout=5s,x-gvfs-show,comment=windows,iocharset=utf8,errors=remount-ro,umask=0022,permissions=wsl,8dot3=off,case_sensitive=windows,force_exec=on,noallow_other \
    >"$WORKDIR/mount1.log" 2>&1; then
    pass "mount.ntfs-fuse daemonized and exited 0 promptly with full fstab options"
else
    fail "mount.ntfs-fuse failed or hung (rc=$?)"
    cat "$WORKDIR/mount1.log" >&2 || true
fi

if wait_mounted; then
    pass "Daemonized fstab mount is active"
else
    fail "Mountpoint $MNT never became active"
fi

printf '#!/bin/sh\necho FSTAB_EXEC_OK\n' > "$MNT/fstab_run.sh"
if [[ -x "$MNT/fstab_run.sh" && "$("$MNT/fstab_run.sh")" == "FSTAB_EXEC_OK" ]]; then
    pass "fstab mount supports file I/O and direct script execution (+x enforced)"
else
    fail "fstab mount script execution failed"
fi

unmount_mnt
# Brief pause for background daemon clean exit & flush
sleep 0.2

if "$FSCK_HELPER" -n "$IMG" >/dev/null 2>&1; then
    pass "fsck.ntfs -n reports CLEAN (exit 0) after daemonized unmount"
else
    fail "fsck.ntfs -n reported errors (rc=$?)"
fi

# ----------------------------------------------------------------------------
# 2. Configurable fstab mount options: umask=0077 + force_exec=off
# ----------------------------------------------------------------------------
if timeout 10 "$MOUNT_HELPER" "$IMG" "$MNT" \
    -o defaults,umask=0077,permissions=wsl,force_exec=off,noallow_other \
    >"$WORKDIR/mount2.log" 2>&1 && wait_mounted; then
    echo "secret" > "$MNT/private.txt"
    chmod 0600 "$MNT/private.txt"
    M_PRIV="$(stat -c %a "$MNT/private.txt")"
    if [[ "$M_PRIV" == "600" && ! -x "$MNT/private.txt" ]]; then
        pass "fstab umask=0077,permissions=wsl,force_exec=off honored (mode=$M_PRIV)"
    else
        fail "Expected mode 600 non-exec, got $M_PRIV"
    fi
    unmount_mnt
    sleep 0.2
else
    fail "mount.ntfs-fuse with umask=0077,force_exec=off failed"
    cat "$WORKDIR/mount2.log" >&2 || true
fi

# ----------------------------------------------------------------------------
# 3. Configurable fstab mount options: sync,noexec
# ----------------------------------------------------------------------------
if timeout 10 "$MOUNT_HELPER" "$IMG" "$MNT" \
    -o defaults,sync,noexec,noallow_other \
    >"$WORKDIR/mount3.log" 2>&1 && wait_mounted; then
    echo "sync-write-ok" > "$MNT/sync_test.txt"
    if [[ "$(cat "$MNT/sync_test.txt")" == "sync-write-ok" ]]; then
        pass "fstab -o defaults,sync,noexec accepted and write succeeded"
    else
        fail "sync write readback failed"
    fi
    if "$MNT/fstab_run.sh" >/dev/null 2>&1; then
        fail "noexec mount allowed direct execution!"
    else
        pass "fstab -o noexec blocks direct execution as expected"
    fi
    unmount_mnt
    sleep 0.2
else
    fail "mount.ntfs-fuse with sync,noexec failed"
    cat "$WORKDIR/mount3.log" >&2 || true
fi

# ----------------------------------------------------------------------------
# 4. Configurable fstab mount options: ro,allow_dirty_ro
# ----------------------------------------------------------------------------
if timeout 10 "$MOUNT_HELPER" "$IMG" "$MNT" \
    -o defaults,ro,allow_dirty_ro,noallow_other \
    >"$WORKDIR/mount4.log" 2>&1 && wait_mounted; then
    if touch "$MNT/ro_fail.txt" 2>/dev/null; then
        fail "fstab -o ro mount allowed write!"
    else
        pass "fstab -o defaults,ro,allow_dirty_ro mounts read-only"
    fi
    unmount_mnt
    sleep 0.2
else
    fail "mount.ntfs-fuse with ro,allow_dirty_ro failed"
    cat "$WORKDIR/mount4.log" >&2 || true
fi

# ----------------------------------------------------------------------------
# 5. fsck.ntfs Linux fsck(8) flag compatibility (-p -T, -y -C 0, -n)
# ----------------------------------------------------------------------------
"$NTFS_CORRUPT" corrupt-bitmap "$IMG" 5000 4
set +e
"$FSCK_HELPER" -p -T "$IMG" >/dev/null 2>&1
RC_P=$?
set -e
if [[ "$RC_P" -eq 1 ]]; then
    pass "fsck.ntfs -p -T repaired corrupt bitmap (exit 1)"
else
    fail "fsck.ntfs -p -T returned rc=$RC_P (expected 1)"
fi
if "$FSCK_HELPER" -n "$IMG" >/dev/null 2>&1; then
    pass "fsck.ntfs -n clean after -p -T (exit 0)"
else
    fail "fsck.ntfs -n failed after -p -T"
fi

"$NTFS_CORRUPT" corrupt-mftmirr "$IMG"
set +e
"$FSCK_HELPER" -y -C 0 "$IMG" >/dev/null 2>&1
RC_Y=$?
set -e
if [[ "$RC_Y" -eq 1 ]]; then
    pass "fsck.ntfs -y -C 0 repaired corrupt \$MFTMirr (exit 1)"
else
    fail "fsck.ntfs -y -C 0 returned rc=$RC_Y (expected 1)"
fi
if "$FSCK_HELPER" -n "$IMG" >/dev/null 2>&1; then
    pass "fsck.ntfs -n clean after -y -C 0 (exit 0)"
else
    fail "fsck.ntfs -n failed after -y -C 0"
fi

# ----------------------------------------------------------------------------
# 6. Optional real `mount --fstab` check when running as root
# ----------------------------------------------------------------------------
if [[ "$(id -u)" -eq 0 ]]; then
    TMP_FSTAB="$WORKDIR/fstab"
    printf '%s %s ntfs-fuse defaults,nofail,umask=0022,permissions=wsl,force_exec=on 0 0\n' "$IMG" "$MNT" > "$TMP_FSTAB"
    if PATH="$STAGING:$PATH" mount --fstab "$TMP_FSTAB" "$MNT" && wait_mounted; then
        pass "Real root mount --fstab invoked mount.ntfs-fuse cleanly"
        umount "$MNT"
        sleep 0.2
    else
        fail "Real root mount --fstab failed"
    fi
else
    echo "[INFO] Skipping root-only mount --fstab check (uid=$(id -u))"
fi

echo "=== test_fuse_fstab summary: $PASS passed, $FAIL failed ==="
[[ "$FAIL" -eq 0 ]]
