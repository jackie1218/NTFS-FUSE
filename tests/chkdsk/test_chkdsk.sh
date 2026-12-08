#!/usr/bin/env bash
set -euo pipefail

CHKDSK="${1:?Usage: test_chkdsk.sh <ntfs-chkdsk> <ntfs_corrupt>}"
CORRUPT="${2:?Usage: test_chkdsk.sh <ntfs-chkdsk> <ntfs_corrupt>}"

WORKDIR="$(mktemp -d /tmp/ntfs_chkdsk_test.XXXXXX)"
trap 'rm -rf "$WORKDIR"' EXIT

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

make_clean_img() {
    local dst="$1"
    truncate -s 16M "$dst"
    mkntfs -F -f -Q -c 4096 -s 512 -L "CHKDSK_T" "$dst" >/dev/null 2>&1
}

run_expect_rc() {
    local desc="$1"
    local expected_rc="$2"
    shift 2
    set +e
    "$@" >/dev/null 2>&1
    local rc=$?
    set -e
    if [[ "$rc" -eq "$expected_rc" ]]; then
        pass "$desc (rc=$rc)"
    else
        fail "$desc (got rc=$rc, expected $expected_rc)"
    fi
}

echo "=== Tier 3: ntfs-chkdsk E2E Corruption & Repair Suite ==="

# ----------------------------------------------------------------------------
# 1. CLI Switch Matrix, Mutual Exclusions & FAT-Only Rejection
# ----------------------------------------------------------------------------
CLEAN="$WORKDIR/clean.img"
make_clean_img "$CLEAN"

run_expect_rc "Clean image read-only check exits 0" 0 "$CHKDSK" "$CLEAN"
run_expect_rc "Clean image --json check exits 0" 0 "$CHKDSK" "$CLEAN" --json
run_expect_rc "Clean image /L displays log size and exits 0" 0 "$CHKDSK" "$CLEAN" /L
run_expect_rc "FAT-only /freeorphanedchains rejected with exit 3" 3 "$CHKDSK" "$CLEAN" /freeorphanedchains
run_expect_rc "FAT-only /markclean rejected with exit 3" 3 "$CHKDSK" "$CLEAN" /markclean
run_expect_rc "Mutual exclusion /F + /L (bare) exits 3" 3 "$CHKDSK" "$CLEAN" /F /L
run_expect_rc "Mutual exclusion /scan + /spotfix exits 3" 3 "$CHKDSK" "$CLEAN" /scan /spotfix
run_expect_rc "Mutual exclusion /perf without /scan exits 3" 3 "$CHKDSK" "$CLEAN" /perf
run_expect_rc "Mutual exclusion /forceofflinefix without /scan exits 3" 3 "$CHKDSK" "$CLEAN" /forceofflinefix
run_expect_rc "Mutual exclusion /sdcleanup + /R exits 3" 3 "$CHKDSK" "$CLEAN" /sdcleanup /R
run_expect_rc "Mutual exclusion --dry-run + -f exits 3" 3 "$CHKDSK" "$CLEAN" --dry-run -f
run_expect_rc "Out-of-range /I:51 exits 3" 3 "$CHKDSK" "$CLEAN" /I:51
run_expect_rc "Out-of-range /L:0 exits 3" 3 "$CHKDSK" "$CLEAN" /F /L:0

# ----------------------------------------------------------------------------
# 2. Seed a reusable base image for corruption scenarios
# ----------------------------------------------------------------------------
BASE="$WORKDIR/base.img"
make_clean_img "$BASE"
eval "$("$CORRUPT" seed "$BASE")"

run_expect_rc "Seeded base image is clean before corruption" 0 "$CHKDSK" "$BASE"

# ----------------------------------------------------------------------------
# 3. Read-Only Dry-Run Zero-Byte-Modified Guarantee (exit 3 on dirty/corrupt)
# ----------------------------------------------------------------------------
DIRTY="$WORKDIR/dirty.img"
cp "$BASE" "$DIRTY"
"$CORRUPT" mark-dirty "$DIRTY"
HASH_BEFORE="$(sha256sum "$DIRTY" | awk '{print $1}')"
set +e
"$CHKDSK" "$DIRTY" >/dev/null 2>&1
RC_RO=$?
set -e
HASH_AFTER="$(sha256sum "$DIRTY" | awk '{print $1}')"
if [[ "$HASH_BEFORE" == "$HASH_AFTER" ]]; then
    pass "Read-only dry-run zero-byte-modified guarantee (SHA-256 identical)"
else
    fail "Read-only dry-run modified disk! ($HASH_BEFORE != $HASH_AFTER)"
fi
if [[ "$RC_RO" -eq 3 || "$RC_RO" -eq 2 ]]; then
    pass "Read-only check on dirty volume reports non-zero (rc=$RC_RO)"
else
    fail "Read-only check on dirty volume returned rc=$RC_RO (expected 3)"
fi

# ----------------------------------------------------------------------------
# 4. Corrupt $Boot -> Backup Boot Sector Recovery
# ----------------------------------------------------------------------------
IMG="$WORKDIR/boot.img"
cp "$BASE" "$IMG"
"$CORRUPT" corrupt-boot "$IMG"
HASH_B="$(sha256sum "$IMG" | awk '{print $1}')"
run_expect_rc "Corrupt \$Boot RO exits 3" 3 "$CHKDSK" "$IMG"
HASH_A="$(sha256sum "$IMG" | awk '{print $1}')"
[[ "$HASH_B" == "$HASH_A" ]] && pass "Corrupt \$Boot RO made zero writes" || fail "Corrupt \$Boot RO wrote to image"
run_expect_rc "Corrupt \$Boot /F repairs from backup (exit 1)" 1 "$CHKDSK" "$IMG" /F
run_expect_rc "Post-\$Boot-repair re-check is clean (exit 0)" 0 "$CHKDSK" "$IMG"

# ----------------------------------------------------------------------------
# 5. Corrupt $MFTMirr -> Sync from $MFT
# ----------------------------------------------------------------------------
IMG="$WORKDIR/mftmirr.img"
cp "$BASE" "$IMG"
"$CORRUPT" corrupt-mftmirr "$IMG"
run_expect_rc "Corrupt \$MFTMirr RO exits 3" 3 "$CHKDSK" "$IMG"
run_expect_rc "Corrupt \$MFTMirr /F repairs (exit 1)" 1 "$CHKDSK" "$IMG" /F
run_expect_rc "Post-\$MFTMirr-repair re-check is clean (exit 0)" 0 "$CHKDSK" "$IMG"

# ----------------------------------------------------------------------------
# 6. Bad USA Fixup on User MFT Record
# ----------------------------------------------------------------------------
IMG="$WORKDIR/usa.img"
cp "$BASE" "$IMG"
"$CORRUPT" corrupt-usa "$IMG" "$MFT_SEC"
run_expect_rc "Bad USA fixup RO exits 3" 3 "$CHKDSK" "$IMG"
run_expect_rc "Bad USA fixup /F repairs (exit 1)" 1 "$CHKDSK" "$IMG" /F
run_expect_rc "Post-USA-repair re-check is clean (exit 0)" 0 "$CHKDSK" "$IMG"

# ----------------------------------------------------------------------------
# 7. Cross-Linked Clusters -> BOTH Files Preserve Data!
# ----------------------------------------------------------------------------
IMG="$WORKDIR/crosslink.img"
cp "$BASE" "$IMG"
"$CORRUPT" corrupt-crosslink "$IMG" "$MFT_A" "$MFT_B"
run_expect_rc "Cross-linked clusters RO exits 3" 3 "$CHKDSK" "$IMG"
run_expect_rc "Cross-linked clusters /F repairs (exit 1)" 1 "$CHKDSK" "$IMG" /F
run_expect_rc "Post-crosslink-repair re-check is clean (exit 0)" 0 "$CHKDSK" "$IMG"
if "$CORRUPT" verify-file "$IMG" "file_a.bin" 41 8192 && "$CORRUPT" verify-file "$IMG" "file_b.bin" 42 8192; then
    pass "Cross-linked repair preserved BOTH file_a.bin and file_b.bin data"
else
    fail "Cross-linked repair lost data in file_a.bin or file_b.bin"
fi

# ----------------------------------------------------------------------------
# 8. Corrupt $I30 Directory Index -> Rebuild
# ----------------------------------------------------------------------------
IMG="$WORKDIR/i30.img"
cp "$BASE" "$IMG"
"$CORRUPT" corrupt-i30 "$IMG" "$DIR_IDX"
run_expect_rc "Corrupt \$I30 RO exits 3" 3 "$CHKDSK" "$IMG"
run_expect_rc "Corrupt \$I30 /F repairs (exit 1)" 1 "$CHKDSK" "$IMG" /F
run_expect_rc "Post-\$I30-repair re-check is clean (exit 0)" 0 "$CHKDSK" "$IMG"

# ----------------------------------------------------------------------------
# 9. Directory Cycle -> Break Cycle & Reconnect
# ----------------------------------------------------------------------------
IMG="$WORKDIR/cycle.img"
cp "$BASE" "$IMG"
"$CORRUPT" corrupt-cycle "$IMG" "$DIR_A" "$DIR_B"
run_expect_rc "Directory cycle RO exits 3" 3 "$CHKDSK" "$IMG"
run_expect_rc "Directory cycle /F repairs (exit 1)" 1 "$CHKDSK" "$IMG" /F
run_expect_rc "Post-cycle-repair re-check is clean (exit 0)" 0 "$CHKDSK" "$IMG"

# ----------------------------------------------------------------------------
# 10. Orphan File -> Reconnect or Recover into \found.000
# ----------------------------------------------------------------------------
IMG="$WORKDIR/orphan.img"
cp "$BASE" "$IMG"
"$CORRUPT" corrupt-orphan "$IMG" 5 "orphan_me.txt"
run_expect_rc "Orphan file RO exits 3" 3 "$CHKDSK" "$IMG"
run_expect_rc "Orphan file /F repairs (exit 1)" 1 "$CHKDSK" "$IMG" /F
run_expect_rc "Post-orphan-repair re-check is clean (exit 0)" 0 "$CHKDSK" "$IMG"
if "$CORRUPT" verify-found "$IMG"; then
    pass "Orphan file recovered into \\found.000 (or reconnected)"
else
    fail "Orphan file recovery check failed"
fi

# ----------------------------------------------------------------------------
# 11. Corrupt $Secure / Invalid security_id
# ----------------------------------------------------------------------------
IMG="$WORKDIR/secure.img"
cp "$BASE" "$IMG"
"$CORRUPT" corrupt-secure "$IMG" "$MFT_SEC"
run_expect_rc "Corrupt \$Secure / invalid security_id RO exits 3" 3 "$CHKDSK" "$IMG"
run_expect_rc "Corrupt \$Secure /F repairs (exit 1)" 1 "$CHKDSK" "$IMG" /F
run_expect_rc "Post-\$Secure-repair re-check is clean (exit 0)" 0 "$CHKDSK" "$IMG"

# ----------------------------------------------------------------------------
# 12. $Bitmap Mismatch -> Exact Reconstruction
# ----------------------------------------------------------------------------
IMG="$WORKDIR/bitmap.img"
cp "$BASE" "$IMG"
"$CORRUPT" corrupt-bitmap "$IMG" "$FREE_LCN" "$USED_LCN"
run_expect_rc "Corrupt \$Bitmap RO exits 3" 3 "$CHKDSK" "$IMG"
run_expect_rc "Corrupt \$Bitmap /F repairs (exit 1)" 1 "$CHKDSK" "$IMG" /F
run_expect_rc "Post-\$Bitmap-repair re-check is clean (exit 0)" 0 "$CHKDSK" "$IMG"

# ----------------------------------------------------------------------------
# 13. Bad Sectors /R Surface Scan
# ----------------------------------------------------------------------------
IMG="$WORKDIR/badsec.img"
cp "$BASE" "$IMG"
run_expect_rc "Surface scan /R on clean image exits 0" 0 "$CHKDSK" "$IMG" /R

# ----------------------------------------------------------------------------
# 14. --undo-log + --rollback Bit-for-Bit Restoration
# ----------------------------------------------------------------------------
IMG="$WORKDIR/undo.img"
UNDO_LOG="$WORKDIR/repair.undo"
cp "$BASE" "$IMG"
"$CORRUPT" corrupt-bitmap "$IMG" "$FREE_LCN" "$USED_LCN"
ORIG_HASH="$(sha256sum "$IMG" | awk '{print $1}')"

run_expect_rc "Repair with --undo-log exits 1" 1 "$CHKDSK" "$IMG" /F "--undo-log=$UNDO_LOG"
REPAIRED_HASH="$(sha256sum "$IMG" | awk '{print $1}')"
if [[ "$ORIG_HASH" != "$REPAIRED_HASH" ]]; then
    pass "Repair with --undo-log modified image as expected"
else
    fail "Repair with --undo-log did not modify image"
fi

run_expect_rc "Rollback with --rollback exits 0" 0 "$CHKDSK" "$IMG" "--rollback=$UNDO_LOG"
ROLLED_HASH="$(sha256sum "$IMG" | awk '{print $1}')"
if [[ "$ORIG_HASH" == "$ROLLED_HASH" ]]; then
    pass "--rollback restored image bit-for-bit (SHA-256 identical)"
else
    fail "--rollback SHA-256 mismatch ($ORIG_HASH != $ROLLED_HASH)"
fi

echo "=== test_chkdsk summary: $PASS passed, $FAIL failed ==="
[[ "$FAIL" -eq 0 ]]
