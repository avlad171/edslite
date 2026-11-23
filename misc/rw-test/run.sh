#!/bin/sh
# Tests of the EDS ext4 / LUKS2 logic against images made by Linux (misc/rw-test/make-images.sh):
# journal replay (overlay), XTS encryption vs dm-crypt, fault injection, journal corruption.
# Usage: run.sh [imagedir]   (default <repo>/scratchpad/images; built if missing)
set -e
HERE=$(cd "$(dirname "$0")" && pwd); R=$HERE/../..; N=$R/app/src/main/native
IMG=${1:-$R/scratchpad/images}; OUT=${TMPDIR:-/tmp}/edsrw-test; rm -rf "$OUT"; mkdir -p "$OUT"
[ -f "$IMG/dirty-ext4.img" ] || "$HERE/make-images.sh" "$IMG"
E2FSCK=$(brew --prefix e2fsprogs 2>/dev/null)/sbin/e2fsck; [ -x "$E2FSCK" ] || E2FSCK=e2fsck
DEBUGFS=$(dirname "$E2FSCK")/debugfs
cc -O1 -g -fsanitize=address,undefined -w -I"$N/lwext4/include" -I"$N/ext4" -I"$N/luks" -I"$N/aes" -I"$N/crypto" -DAES_128 \
   $(cat "$N/ext4/lwext4_defs.txt") $(ls "$N"/lwext4/src/*.c | grep -v mkfs) "$N/ext4/edsext4_core.c" "$N/ext4/edsext4_journal.c" \
   "$N/luks/edsluks_xts.c" "$N/aes/aeskey.c" "$N/aes/aescrypt.c" "$N/aes/aestab.c" "$HERE/rwtool.c" -o "$OUT/rwtool"
T=$OUT/rwtool; fail=0
ok() { echo "OK   $*"; }; bad() { echo "FAIL $*"; fail=1; }
luksopt() { if [ -f "$IMG/$1.key" ]; then echo "--luks $IMG/$1.key $IMG/$1.meta"; fi; }

echo "== clean images"
for n in luks-512 luks-4k; do
  if $T $(luksopt $n) manifest "$IMG/$n.img" > "$OUT/$n.got" 2>/dev/null && diff -q "$OUT/$n.got" "$IMG/$n.manifest" >/dev/null
  then ok "$n: contents match Linux ($(wc -l < "$IMG/$n.manifest" | tr -d ' ') entries)"; else bad "$n: contents"; fi
done

echo "== XTS encryption = dm-crypt ciphertext"
for n in luks-512 luks-4k luks-lvm luks-dirty; do
  if r=$($T xtscheck "$IMG/$n.img" "$IMG/$n.key" "$IMG/$n.meta"); then ok "$n: $r"; else bad "$n: $r"; fi
done

echo "== journal replay (read-only overlay)"
for n in dirty-ext4 dirty-1k dirty-dj dirty-ext3 luks-dirty; do
  L=$(luksopt $n); h0=$(shasum "$IMG/$n.img" | cut -c1-40)
  info=$($T $L jinfo "$IMG/$n.img" 2>/dev/null)
  if $T $L --skip-journal manifest "$IMG/$n.img" 2>/dev/null | diff -q - "$IMG/$n.manifest" >/dev/null; then
    bad "$n: matches even without replay (test would prove nothing)"; fi
  if $T $L manifest "$IMG/$n.img" > "$OUT/$n.got" 2>"$OUT/$n.err" && diff -q "$OUT/$n.got" "$IMG/$n.manifest" >/dev/null
  then ok "$n: replayed = Linux before the crash [$info]"; else bad "$n: replay [$info]"; diff "$OUT/$n.got" "$IMG/$n.manifest" | head -5; tail -3 "$OUT/$n.err"; fi
  [ "$(shasum "$IMG/$n.img" | cut -c1-40)" = "$h0" ] || bad "$n: image modified"
done

echo "== cross-check with e2fsck's replay"
for n in dirty-ext4 dirty-1k dirty-dj dirty-ext3; do
  cp "$IMG/$n.img" "$OUT/fsck.img"; "$E2FSCK" -fy "$OUT/fsck.img" >"$OUT/fsck.log" 2>&1 || true
  if $T manifest "$OUT/fsck.img" 2>/dev/null | diff -q - "$OUT/$n.got" >/dev/null; then ok "$n: same as after e2fsck"
  else bad "$n: differs from e2fsck's result"; fi
done

echo "== I/O errors during replay (every n-th read fails)"
for n in dirty-ext4 dirty-1k; do
  R0=$($T manifest "$IMG/$n.img" 2>&1 >/dev/null | sed -n 's/^reads=//p'); STEP=$(( R0 / 150 + 1 )); k=0; runs=0; crashes=0
  while [ $k -le "$R0" ]; do
    runs=$((runs+1))
    rc=0; EDSEXT4_FAIL_AFTER=$k ASAN_OPTIONS=exitcode=99 $T manifest "$IMG/$n.img" >/dev/null 2>"$OUT/ferr" || rc=$?
    [ $rc -gt 1 ] && { crashes=$((crashes+1)); [ $crashes -le 2 ] && { echo "  crash at read $k rc=$rc"; grep -E "ERROR|runtime error|Assert" "$OUT/ferr" | head -2; }; }
    k=$((k+STEP))
  done
  [ $crashes -eq 0 ] && ok "$n: $runs runs over $R0 reads, no crashes" || bad "$n: $crashes of $runs runs crashed"
done

echo "== corrupted journals (random byte changes in the log)"
for n in dirty-ext4 dirty-1k dirty-dj dirty-ext3; do
  ext=$("$DEBUGFS" -R "stat <8>" "$IMG/$n.img" 2>/dev/null | tr ',' '\n' | sed -n 's/.*(\([0-9]*\)-\([0-9]*\)):\([0-9]*\)-\([0-9]*\).*/\3 \4/p')
  bs=$(sed -n 's/^Block size: *//p' "$IMG/$n.info")
  python3 -I "$HERE/fuzz-journal.py" "$T" "$IMG/$n.img" "$OUT/fz.img" "$bs" "$ext" 150 "$IMG/$n.manifest" "$E2FSCK" || fail=1
done
exit $fail
