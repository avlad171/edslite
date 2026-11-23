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

echo "== LUKS2 / LVM2 writes (Luks2Volume.write), checked by Linux"
J=${JAVA_HOME:-$(ls -d "$HOME"/.local/jdk/*/Contents/Home 2>/dev/null | head -1)}
if [ -x "$J/bin/javac" ]; then
  mkdir -p "$OUT/cls"
  cc -O2 -shared -fPIC -w -DAES_128 -I"$J/include" -I"$J/include/darwin" -I"$J/include/linux" -I"$N/aes" -I"$N/crypto" \
     -I"$N/argon2/include" -I"$N/argon2/src" "$N/luks/edsluks.c" "$N/luks/edsluks_xts.c" "$N/aes/aeskey.c" "$N/aes/aescrypt.c" \
     "$N/aes/aestab.c" "$N/argon2/src/argon2.c" "$N/argon2/src/core.c" "$N/argon2/src/encoding.c" "$N/argon2/src/ref.c" \
     "$N/argon2/src/thread.c" "$N/argon2/src/blake2/blake2b.c" -o "$OUT/libedsluks.dylib"
  cp "$OUT/libedsluks.dylib" "$OUT/libedsluks.so"
  FS=$R/app/src/main/java/com/sovworks/eds/fs
  "$J/bin/javac" -nowarn -d "$OUT/cls" "$R"/app/src/main/java/com/sovworks/eds/luks2/*.java "$FS/RandomAccessIO.java" \
     "$FS/DataInput.java" "$FS/DataOutput.java" "$FS/RandomStorageAccess.java" "$HERE"/com/sovworks/eds/luks2/*.java
  JR="$J/bin/java -Djava.library.path=$OUT -cp $OUT/cls"
  for n in luks-512 luks-4k; do
    cp "$IMG/$n.img" "$OUT/$n-w.img"
    if $JR com.sovworks.eds.luks2.Luks2WriteTest "$OUT/$n-w.img" test-passphrase 1 "$OUT/$n-w.sha256" > "$OUT/$n-w.log"
    then ok "$n: $(grep -c '  ok' "$OUT/$n-w.log") write checks (bounds, read-back, header untouched, refusals)"
    else bad "$n: write checks"; grep FAIL "$OUT/$n-w.log"; fi
  done
  cp "$IMG/luks-lvm.img" "$OUT/luks-lvm-w.img"
  if $JR com.sovworks.eds.luks2.Lvm2WriteTest "$OUT/luks-lvm-w.img" test-passphrase 3 "$OUT/luks-lvm-w.sha256" > "$OUT/lvm-w.log"
  then ok "luks-lvm: $(grep -c '  ok' "$OUT/lvm-w.log") write checks (per LV, PV outside the LVs untouched)"
  else bad "luks-lvm: write checks"; grep FAIL "$OUT/lvm-w.log"; fi
  # Linux: cryptsetup / LVM open the written images; the decrypted data must equal the models
  python3 "$HERE/../vm/run-vm.py" --timeout 600 --disk "$OUT/luks-512-w.img" --disk "$OUT/luks-4k-w.img" \
     --disk "$OUT/luks-lvm-w.img" "$HERE/guest-check-luks-writes.sh" > "$OUT/vm-w.log" 2>&1 || true
  exp() { case $1 in vda) cat "$OUT/luks-512-w.sha256";; vdb) cat "$OUT/luks-4k-w.sha256";; esac; }
  for d in vda vdb; do
    got=$(sed -n "s/^RESULT $d \([0-9a-f]*\) header=ok.*/\1/p" "$OUT/vm-w.log")
    [ -n "$got" ] && [ "$got" = "$(exp $d)" ] && ok "$d: cryptsetup decrypts the written image to the model" || { bad "$d: Linux check"; grep "RESULT $d" "$OUT/vm-w.log"; }
  done
  grep -q "^RESULT vda .*slot2=yes" "$OUT/vm-w.log" && ok "luks-512: second keyslot still opens" || bad "luks-512: second keyslot"
  for lv in root home; do
    got=$(sed -n "s/^RESULT lv-$lv \([0-9a-f]*\)$/\1/p" "$OUT/vm-w.log"); want=$(sed -n "s/^$lv //p" "$OUT/luks-lvm-w.sha256")
    [ -n "$got" ] && [ "$got" = "$want" ] && ok "LV $lv: Linux reads the model" || { bad "LV $lv: Linux check"; grep "RESULT lv-$lv" "$OUT/vm-w.log"; }
  done
  grep -q "^RESULT vgck ok" "$OUT/vm-w.log" && ok "vgck: LVM metadata intact" || bad "vgck"
else
  echo "SKIP no JDK (set JAVA_HOME)"
fi

echo "== corrupted journals (random byte changes in the log)"
for n in dirty-ext4 dirty-1k dirty-dj dirty-ext3; do
  ext=$("$DEBUGFS" -R "stat <8>" "$IMG/$n.img" 2>/dev/null | tr ',' '\n' | sed -n 's/.*(\([0-9]*\)-\([0-9]*\)):\([0-9]*\)-\([0-9]*\).*/\3 \4/p')
  bs=$(sed -n 's/^Block size: *//p' "$IMG/$n.info")
  python3 -I "$HERE/fuzz-journal.py" "$T" "$IMG/$n.img" "$OUT/fz.img" "$bs" "$ext" 150 "$IMG/$n.manifest" "$E2FSCK" || fail=1
done
exit $fail
