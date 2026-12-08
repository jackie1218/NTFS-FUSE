#!/usr/bin/env bash
set -euo pipefail

NTFS_FUSE="${1:?Usage: test_fuse_stress.sh <ntfs-fuse> <ntfs-chkdsk>}"
NTFS_CHKDSK="${2:?Usage: test_fuse_stress.sh <ntfs-fuse> <ntfs-chkdsk>}"

if [[ ! -e /dev/fuse ]]; then
    echo "[SKIP] /dev/fuse not available in this environment"
    exit 0
fi

WORKDIR="$(mktemp -d /tmp/ntfs_fuse_stress.XXXXXX)"
MNT="$WORKDIR/mnt"
IMG="$WORKDIR/stress.img"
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

echo "=== Tier 4d: Multi-Threaded Live /dev/fuse Concurrency Stress Suite ==="

truncate -s 64M "$IMG"
mkntfs -F -f -Q -c 4096 -s 512 -L "STRESS_V" "$IMG" >/dev/null 2>&1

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
import concurrent.futures
import os
import random
import sys

mnt = sys.argv[1]
shared_dir = os.path.join(mnt, "shared")
os.mkdir(shared_dir)

# Pre-create a shared read-only-ish file for concurrent reader contention
shared_file = os.path.join(shared_dir, "shared_ro.bin")
shared_data = bytes((i * 31) & 0xFF for i in range(32768))
with open(shared_file, "wb") as f:
    f.write(shared_data)

def worker(wid: int) -> str:
    rng = random.Random(1000 + wid)
    wdir = os.path.join(mnt, f"w_{wid}")
    sub = os.path.join(wdir, "sub")
    os.mkdir(wdir)
    os.mkdir(sub)

    for it in range(25):
        # 1. Create, write, verify, truncate, extend, verify
        p = os.path.join(wdir, f"f_{it}.bin")
        payload = bytes([(wid * 17 + it + j) & 0xFF for j in range(5000 + (it % 5) * 1024)])
        with open(p, "wb") as f:
            f.write(payload)
        with open(p, "rb") as f:
            got = f.read()
        assert got == payload, f"w{wid} iter {it}: readback mismatch"

        # Truncate down and extend back up (VDL zeroing check)
        os.truncate(p, 1024)
        os.truncate(p, 6000)
        with open(p, "rb") as f:
            got2 = f.read()
        assert len(got2) == 6000
        assert got2[:1024] == payload[:1024]
        assert got2[1024:] == b"\x00" * (6000 - 1024), f"w{wid} iter {it}: VDL not zeroed"

        # 2. Hardlink + xattr + cross-dir rename + unlink
        hl = os.path.join(wdir, f"hl_{it}.bin")
        os.link(p, hl)
        assert os.stat(p).st_nlink == 2

        try:
            os.setxattr(p, "user.ntfs.stream.tag", f"w{wid}-{it}".encode())
            assert os.getxattr(p, "user.ntfs.stream.tag") == f"w{wid}-{it}".encode()
            os.removexattr(p, "user.ntfs.stream.tag")
        except OSError:
            pass

        moved = os.path.join(sub, f"moved_{it}.bin")
        os.rename(p, moved)
        assert os.path.exists(moved) and not os.path.exists(p)
        os.unlink(hl)
        assert os.stat(moved).st_nlink == 1

        # 3. Symlink + readlink
        sym = os.path.join(wdir, f"sym_{it}")
        os.symlink(f"sub/moved_{it}.bin", sym)
        assert os.readlink(sym) == f"sub/moved_{it}.bin"
        os.unlink(sym)

        # 4. Contended shared-directory create/readdir/unlink + shared-file read
        sp = os.path.join(shared_dir, f"s_{wid}_{it}.tmp")
        with open(sp, "wb") as f:
            f.write(b"shared-op")
        _ = os.listdir(shared_dir)
        os.unlink(sp)

        with open(shared_file, "rb") as f:
            off = rng.randrange(0, len(shared_data) - 4096)
            f.seek(off)
            chunk = f.read(4096)
            assert chunk == shared_data[off:off+4096], f"w{wid}: shared_file mismatch"

        # Cleanup moved file on odd iterations to exercise both growth and delete
        if (it % 2) == 1:
            os.unlink(moved)

    return f"worker-{wid}: OK"

with concurrent.futures.ThreadPoolExecutor(max_workers=8) as ex:
    futs = [ex.submit(worker, wid) for wid in range(8)]
    for fut in futs:
        print("[PASS]", fut.result())
PYEOF

# Clean unmount & verify ntfs-fuse exited cleanly
unmount_clean

# Verify resulting volume is 100% clean under ntfs-chkdsk!
if "$NTFS_CHKDSK" "$IMG" >/dev/null 2>&1; then
    echo "[PASS] Post-stress ntfs-chkdsk verification CLEAN (exit 0)"
else
    rc=$?
    echo "[FAIL] Post-stress ntfs-chkdsk reported errors (rc=$rc)" >&2
    "$NTFS_CHKDSK" "$IMG" >&2 || true
    exit 1
fi

echo "=== test_fuse_stress: ALL PASSED ==="
