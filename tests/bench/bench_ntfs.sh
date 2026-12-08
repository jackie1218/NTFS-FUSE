#!/usr/bin/env bash
set -euo pipefail

NTFS_FUSE="${1:?Usage: bench_ntfs.sh <ntfs-fuse> <bench_lznt1>}"
BENCH_LZNT1="${2:?Usage: bench_ntfs.sh <ntfs-fuse> <bench_lznt1>}"

echo "=== Tier 4c: NTFS-FUSE2 Performance Benchmark Suite ==="

# 1. LZNT1 Compression / Decompression Throughput
echo "--- 1. LZNT1 Codec Throughput ---"
"$BENCH_LZNT1"

if [[ ! -e /dev/fuse ]]; then
    echo "[SKIP] /dev/fuse not available; skipping FUSE mount benchmarks"
    exit 0
fi

WORKDIR="$(mktemp -d /tmp/ntfs_bench.XXXXXX)"
MNT="$WORKDIR/mnt"
IMG="$WORKDIR/bench.img"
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

truncate -s 128M "$IMG"
mkntfs -F -f -Q -c 4096 -s 512 -L "BENCH" "$IMG" >/dev/null 2>&1

"$NTFS_FUSE" "$IMG" "$MNT" -f >"$WORKDIR/fuse.log" 2>&1 &
FUSE_PID=$!
MOUNTED=1
for _ in $(seq 1 50); do
    mountpoint -q "$MNT" 2>/dev/null && break
    sleep 0.1
done

echo "--- 2. Sequential Read / Write (32 MiB) & Random 4K IOPS & 1000-File Metadata ---"
python3 - "$MNT" <<'PYEOF'
import os, sys, time, random

mnt = sys.argv[1]

# Sequential Write (32 MiB in 1 MiB blocks)
seq_path = os.path.join(mnt, "seq_32m.bin")
block = b"\x5A" * (1024 * 1024)
t0 = time.monotonic()
with open(seq_path, "wb", buffering=0) as f:
    for _ in range(32):
        f.write(block)
    os.fsync(f.fileno())
t1 = time.monotonic()
print(f"Sequential Write (32 MiB) : {32.0 / (t1 - t0):8.2f} MB/s ({(t1 - t0)*1000:.1f} ms)")

# Sequential Read (32 MiB in 1 MiB blocks)
t0 = time.monotonic()
with open(seq_path, "rb", buffering=0) as f:
    total = 0
    while True:
        buf = f.read(1024 * 1024)
        if not buf:
            break
        total += len(buf)
t1 = time.monotonic()
print(f"Sequential Read  (32 MiB) : {(total / (1024*1024)) / (t1 - t0):8.2f} MB/s ({(t1 - t0)*1000:.1f} ms)")

# Random 4K Read IOPS (2000 ops over 32 MiB file)
n_ops = 2000
offsets = [random.randrange(0, 32 * 1024 * 1024 // 4096) * 4096 for _ in range(n_ops)]
fd = os.open(seq_path, os.O_RDONLY)
t0 = time.monotonic()
for off in offsets:
    os.pread(fd, 4096, off)
t1 = time.monotonic()
os.close(fd)
print(f"Random 4K Read IOPS       : {n_ops / (t1 - t0):8.1f} IOPS ({(t1 - t0)*1000:.1f} ms for {n_ops} ops)")

# Random 4K Write IOPS (500 ops)
n_wops = 500
wbuf = b"\xA5" * 4096
fd = os.open(seq_path, os.O_RDWR)
t0 = time.monotonic()
for off in offsets[:n_wops]:
    os.pwrite(fd, wbuf, off)
os.fsync(fd)
t1 = time.monotonic()
os.close(fd)
print(f"Random 4K Write IOPS      : {n_wops / (t1 - t0):8.1f} IOPS ({(t1 - t0)*1000:.1f} ms for {n_wops} ops)")

os.unlink(seq_path)

# 1000-file Metadata Benchmark: create / stat / readdir / unlink
meta_dir = os.path.join(mnt, "meta_1000")
os.mkdir(meta_dir)
names = [os.path.join(meta_dir, f"f_{i:04d}.txt") for i in range(1000)]

t0 = time.monotonic()
for p in names:
    fd = os.open(p, os.O_CREAT | os.O_WRONLY, 0o644)
    os.close(fd)
t1 = time.monotonic()
print(f"1000-file create          : {(t1 - t0)*1000:8.1f} ms ({1000.0/(t1-t0):.1f} ops/s)")

t0 = time.monotonic()
for p in names:
    os.stat(p)
t1 = time.monotonic()
print(f"1000-file stat            : {(t1 - t0)*1000:8.1f} ms ({1000.0/(t1-t0):.1f} ops/s)")

t0 = time.monotonic()
entries = os.listdir(meta_dir)
t1 = time.monotonic()
print(f"1000-file readdir ({len(entries):4d})  : {(t1 - t0)*1000:8.2f} ms")

t0 = time.monotonic()
for p in names:
    os.unlink(p)
t1 = time.monotonic()
print(f"1000-file unlink          : {(t1 - t0)*1000:8.1f} ms ({1000.0/(t1-t0):.1f} ops/s)")

os.rmdir(meta_dir)
PYEOF

echo "=== Benchmark complete ==="
