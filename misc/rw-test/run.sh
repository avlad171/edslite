#!/bin/sh
# Tests of the EDS ext4 / LUKS2 logic against images made by Linux (misc/rw-test/make-images.sh):
# journal replay (overlay and on the device), XTS encryption vs dm-crypt, LUKS2 / LVM2 writes,
# fault injection, power cuts, journal corruption.
# Usage: run.sh [imagedir]   (default <repo>/scratchpad/images; built if missing)
# The checks are independent jobs that run in parallel (JOBS=n, default: CPUs - 4).
# One job alone, after a full run: run.sh --job "<name> <args>" (names: see the list at the end).
set -e
HERE=$(cd "$(dirname "$0")" && pwd); R=$HERE/../..; N=$R/app/src/main/native
OUT=${TMPDIR:-/tmp}/edsrw-test; T=$OUT/rwtool
E2FSCK=$(brew --prefix e2fsprogs 2>/dev/null)/sbin/e2fsck; [ -x "$E2FSCK" ] || E2FSCK=e2fsck
DEBUGFS=$(dirname "$E2FSCK")/debugfs
JOB=; if [ "$1" = --job ]; then JOB=$2; IMG=${EDSRW_IMG:-$R/scratchpad/images}; else IMG=${1:-$R/scratchpad/images}; fi
IMG=$(mkdir -p "$IMG" && cd "$IMG" && pwd)
case $(uname) in Darwin) cp() { command cp -c "$@" 2>/dev/null || command cp "$@"; };; esac # APFS clone: instant
fail=0
ok() { echo "OK   $*"; }; bad() { echo "FAIL $*"; fail=1; }
luksopt() { if [ -f "$IMG/$1.key" ]; then echo "--luks $IMG/$1.key $IMG/$1.meta"; fi; }
fsck_plain() { "$E2FSCK" -fn "$1" > "$1.fsck" 2>&1; } # 0 = clean, nothing to fix

# ---- jobs. Each uses only its own files: $W/... (set below)

job_clean() { n=$1
  if $T $(luksopt $n) manifest "$IMG/$n.img" > "$W/$n.got" 2>/dev/null && diff -q "$W/$n.got" "$IMG/$n.manifest" >/dev/null
  then ok "$n: contents match Linux ($(wc -l < "$IMG/$n.manifest" | tr -d ' ') entries)"; else bad "$n: contents"; fi
}

job_xts() { n=$1
  if r=$($T xtscheck "$IMG/$n.img" "$IMG/$n.key" "$IMG/$n.meta"); then ok "$n: $r"; else bad "$n: $r"; fi
}

# read-only overlay, then the same contents as after e2fsck's replay
job_overlay() { n=$1
  L=$(luksopt $n); h0=$(shasum "$IMG/$n.img" | cut -c1-40)
  info=$($T $L jinfo "$IMG/$n.img" 2>/dev/null)
  if $T $L --skip-journal manifest "$IMG/$n.img" 2>/dev/null | diff -q - "$IMG/$n.manifest" >/dev/null; then
    bad "$n: matches even without replay (test would prove nothing)"; fi
  if $T $L manifest "$IMG/$n.img" > "$W/$n.got" 2>"$W/$n.err" && diff -q "$W/$n.got" "$IMG/$n.manifest" >/dev/null
  then ok "$n: replayed = Linux before the crash [$info]"; else bad "$n: replay [$info]"; diff "$W/$n.got" "$IMG/$n.manifest" | head -5; tail -3 "$W/$n.err"; fi
  [ "$(shasum "$IMG/$n.img" | cut -c1-40)" = "$h0" ] || bad "$n: image modified"
  if [ -n "$L" ]; then return; fi
  cp "$IMG/$n.img" "$W/fsck.img"; "$E2FSCK" -fy "$W/fsck.img" >"$W/fsck.log" 2>&1 || true
  if $T manifest "$W/fsck.img" 2>/dev/null | diff -q - "$W/$n.got" >/dev/null; then ok "$n: same as after e2fsck"
  else bad "$n: differs from e2fsck's result"; fi
}

# edsext4_recover: replay on the device, for read-write mounts
job_recover() { n=$1
  L=$(luksopt $n); cp "$IMG/$n.img" "$W/$n-r.img"
  info=$($T $L recover "$W/$n-r.img" 2>"$W/$n.err") || { bad "$n: recover [$info]"; tail -3 "$W/$n.err"; return; }
  $T $L --skip-journal manifest "$W/$n-r.img" 2>/dev/null | diff -q - "$IMG/$n.manifest" >/dev/null \
    && ok "$n: contents match without the journal [$info]" || bad "$n: contents after recover [$info]"
  if [ -z "$L" ]; then fsck_plain "$W/$n-r.img" && ok "$n: e2fsck clean" || { bad "$n: e2fsck"; head -8 "$W/$n-r.img.fsck"; }; fi
  case $($T $L jinfo "$W/$n-r.img" 2>/dev/null) in needs_recovery=0*) ;; *) bad "$n: still needs recovery";; esac
  h=$(shasum < "$W/$n-r.img"); $T $L recover "$W/$n-r.img" 2>/dev/null | grep -q "recovered=0.* ops=0" && [ "$h" = "$(shasum < "$W/$n-r.img")" ] \
    && ok "$n: second run writes nothing" || bad "$n: second run"
}

# clean volumes: accepted, not written
job_untouched() { n=$1
  cp "$IMG/$n.img" "$W/$n-r.img"
  $T $(luksopt $n) recover "$W/$n-r.img" 2>/dev/null | grep -q "^result=0 .*recovered=0.* ops=0" && cmp -s "$W/$n-r.img" "$IMG/$n.img" \
    && ok "$n: clean volume untouched" || bad "$n: clean volume"
}

# refused volumes are not written. debugfs won't touch a volume that needs recovery: recover first
job_refuse() {
refuse() { # <what> <expected refusal> <source image> <debugfs commands...>
  what=$1; want=$2; cp "$W/$3.img" "$W/ref.img"; shift 3
  for c in "$@"; do "$DEBUGFS" -w -R "$c" "$W/ref.img" >/dev/null 2>&1; done
  h=$(shasum < "$W/ref.img"); got=$($T recover "$W/ref.img" 2>/dev/null) || true
  case $got in "result=30 refusal=$want "*) [ "$h" = "$(shasum < "$W/ref.img")" ] && ok "$what [$got]" || bad "$what: written";; *) bad "$what [$got]";; esac
}
for n in dirty-ext4 dirty-ext3; do cp "$IMG/$n.img" "$W/$n-r.img"; $T recover "$W/$n-r.img" >/dev/null 2>&1 || bad "$n: recover"; done
refuse "orphan inode list" 4 dirty-ext4-r "ssv last_orphan 13"
refuse "error flag" 2 dirty-ext4-r "ssv state 3"
refuse "not cleanly unmounted" 3 dirty-ext4-r "ssv state 0"
refuse "bigalloc / unknown ro_compat" 1 dirty-ext3-r "ssv feature_ro_compat 0x203"
refuse "unknown compat" 1 dirty-ext3-r "ssv feature_compat 0x10003c"
}

# <image> <1|2|3|err>: power cut (three random outcomes) / I/O error during recover, then again
job_cut() { n=$1
  if r=$($T cuttest "$IMG/$n.img" "$IMG/$n.manifest" $2 2>"$W/err"); then ok "$n ($2): $r: readable after each, second run gives the identical image"
  else bad "$n ($2): $r"; tail -5 "$W/err"; fi
}

# reads fail from the n-th on, for every n of a full walk: no crash, and the error is reported
job_ioerr() { n=$1 # <image> <part 0-2>
  if r=$($T ioerrtest "$IMG/$n.img" $2 3 2>"$W/err"); then ok "$n: $r"
  else bad "$n: $r"; grep -E "ERROR|runtime error|Assert" "$W/err" | head -3; fi
}

# v1 journal checksums (compat flag): commits without a checksum are valid, as in Linux; a commit
# with a bad checksum ends the log, and then the volume must not be written
job_commitsum() {
  poke() { python3 -I - "$@" <<'EOF'
import sys
img, bs, start, what = sys.argv[1], int(sys.argv[2]), int(sys.argv[3]), sys.argv[4]
with open(img, "r+b") as f:
    if what == "flag":                       # s_feature_compat |= CHECKSUM
        f.seek(start * bs + 0x27); f.write(b"\x01")
    else:                                    # damage the checksum of the last commit block
        f.seek(start * bs); log = f.read(4096 * bs); best = None
        seq = int.from_bytes(log[0x18:0x1c], "big")
        for b in range(1, 4096):
            h = log[b * bs:b * bs + 12]
            if h[:8] == bytes.fromhex("c03b399800000002") and int.from_bytes(h[8:], "big") >= seq:
                if best is None or int.from_bytes(h[8:], "big") > best[0]: best = (int.from_bytes(h[8:], "big"), b)
        p = (start + best[1]) * bs + 0x10
        f.seek(p); c = f.read(1); f.seek(p); f.write(bytes([c[0] ^ 0xff]))
EOF
  }
  jstart() { "$DEBUGFS" -R "stat <8>" "$1" 2>/dev/null | tr ',' '\n' | sed -n 's/.*(\([0-9]*\)-\([0-9]*\)):\([0-9]*\)-\([0-9]*\).*/\3/p' | head -1; }
  cp "$IMG/dirty-1k.img" "$W/a.img"; poke "$W/a.img" 1024 "$(jstart "$W/a.img")" flag
  $T manifest "$W/a.img" 2>/dev/null | cmp -s - "$IMG/dirty-1k.manifest" && ok "commits without v1 checksums are replayed" || bad "commits without v1 checksums"
  cp "$IMG/dirty-ext4.img" "$W/b.img"; poke "$W/b.img" 4096 "$(jstart "$W/b.img")" commit
  h=$(shasum < "$W/b.img"); r=$($T recover "$W/b.img" 2>/dev/null) || true
  case $r in "result=30 refusal=2 "*) [ "$h" = "$(shasum < "$W/b.img")" ] && ok "bad commit checksum: writing refused [$r]" || bad "written";; *) bad "bad commit checksum [$r]";; esac
}

# Luks2Volume.write, checked by cryptsetup / LVM in the VM
job_luks() {
J=${JAVA_HOME:-$(ls -d "$HOME"/.local/jdk/*/Contents/Home 2>/dev/null | head -1)}
if [ -x "$J/bin/javac" ]; then
  mkdir -p "$W/cls"
  cc -O2 -shared -fPIC -w -DAES_128 -I"$J/include" -I"$J/include/darwin" -I"$J/include/linux" -I"$N/aes" -I"$N/crypto" \
     -I"$N/argon2/include" -I"$N/argon2/src" "$N/luks/edsluks.c" "$N/luks/edsluks_xts.c" "$N/aes/aeskey.c" "$N/aes/aescrypt.c" \
     "$N/aes/aestab.c" "$N/argon2/src/argon2.c" "$N/argon2/src/core.c" "$N/argon2/src/encoding.c" "$N/argon2/src/ref.c" \
     "$N/argon2/src/thread.c" "$N/argon2/src/blake2/blake2b.c" -o "$W/libedsluks.dylib"
  cp "$W/libedsluks.dylib" "$W/libedsluks.so"
  FS=$R/app/src/main/java/com/sovworks/eds/fs
  "$J/bin/javac" -nowarn -d "$W/cls" "$R"/app/src/main/java/com/sovworks/eds/luks2/*.java "$FS/RandomAccessIO.java" \
     "$FS/DataInput.java" "$FS/DataOutput.java" "$FS/RandomStorageAccess.java" "$HERE"/com/sovworks/eds/luks2/*.java
  JR="$J/bin/java -Djava.library.path=$W -cp $W/cls"
  for n in luks-512 luks-4k; do
    cp "$IMG/$n.img" "$W/$n-w.img"
    if $JR com.sovworks.eds.luks2.Luks2WriteTest "$W/$n-w.img" test-passphrase 1 "$W/$n-w.sha256" > "$W/$n-w.log"
    then ok "$n: $(grep -c '  ok' "$W/$n-w.log") write checks (bounds, read-back, header untouched, refusals)"
    else bad "$n: write checks"; grep FAIL "$W/$n-w.log"; fi
  done
  cp "$IMG/luks-lvm.img" "$W/luks-lvm-w.img"
  if $JR com.sovworks.eds.luks2.Lvm2WriteTest "$W/luks-lvm-w.img" test-passphrase 3 "$W/luks-lvm-w.sha256" > "$W/lvm-w.log"
  then ok "luks-lvm: $(grep -c '  ok' "$W/lvm-w.log") write checks (per LV, PV outside the LVs untouched)"
  else bad "luks-lvm: write checks"; grep FAIL "$W/lvm-w.log"; fi
  # Linux: cryptsetup / LVM open the written images; the decrypted data must equal the models
  python3 "$HERE/../vm/run-vm.py" --timeout 600 --disk "$W/luks-512-w.img" --disk "$W/luks-4k-w.img" \
     --disk "$W/luks-lvm-w.img" "$HERE/guest-check-luks-writes.sh" > "$W/vm-w.log" 2>&1 || true
  exp() { case $1 in vda) cat "$W/luks-512-w.sha256";; vdb) cat "$W/luks-4k-w.sha256";; esac; }
  for d in vda vdb; do
    got=$(sed -n "s/^RESULT $d \([0-9a-f]*\) header=ok.*/\1/p" "$W/vm-w.log")
    [ -n "$got" ] && [ "$got" = "$(exp $d)" ] && ok "$d: cryptsetup decrypts the written image to the model" || { bad "$d: Linux check"; grep "RESULT $d" "$W/vm-w.log"; }
  done
  grep -q "^RESULT vda .*slot2=yes" "$W/vm-w.log" && ok "luks-512: second keyslot still opens" || bad "luks-512: second keyslot"
  for lv in root home; do
    got=$(sed -n "s/^RESULT lv-$lv \([0-9a-f]*\)$/\1/p" "$W/vm-w.log"); want=$(sed -n "s/^$lv //p" "$W/luks-lvm-w.sha256")
    [ -n "$got" ] && [ "$got" = "$want" ] && ok "LV $lv: Linux reads the model" || { bad "LV $lv: Linux check"; grep "RESULT lv-$lv" "$W/vm-w.log"; }
  done
  grep -q "^RESULT vgck ok" "$W/vm-w.log" && ok "vgck: LVM metadata intact" || bad "vgck"
else
  echo "SKIP no JDK (set JAVA_HOME)"
fi
}

# random byte changes in the log; every job uses its own random seed (printed)
job_fuzz() { n=$1
  ext=$("$DEBUGFS" -R "stat <8>" "$IMG/$n.img" 2>/dev/null | tr ',' '\n' | sed -n 's/.*(\([0-9]*\)-\([0-9]*\)):\([0-9]*\)-\([0-9]*\).*/\3 \4/p')
  bs=$(sed -n 's/^Block size: *//p' "$IMG/$n.info")
  python3 -I "$HERE/fuzz-journal.py" "$T" "$IMG/$n.img" "$W/fz.img" "$bs" "$ext" 50 "$IMG/$n.manifest" "$E2FSCK" || fail=1
}

if [ -n "$JOB" ]; then
  set -- $JOB; W=${OUT:?}/$(echo "$JOB" | tr ' ' '_'); mkdir -p "$W"
  t0=$(date +%s); "job_$@" > "$W.log" 2>&1 || fail=1
  echo "$(( $(date +%s) - t0 )) s  $JOB" >> "$OUT/times"
  if [ $fail = 0 ]; then echo done > "$W.ok"; rm -f "${W:?}"/*.img; fi   # failed jobs keep their images
  exit 0
fi

rm -rf "${OUT:?}"; mkdir -p "$OUT"
[ -f "$IMG/dirty-ext4.img" ] || "$HERE/make-images.sh" "$IMG"
cc -O1 -g -fsanitize=address,undefined -fno-sanitize-recover=all -w -I"$N/lwext4/include" -I"$N/ext4" -I"$N/luks" -I"$N/aes" -I"$N/crypto" -DAES_128 \
   $(cat "$N/ext4/lwext4_defs.txt") $(ls "$N"/lwext4/src/*.c | grep -v mkfs) "$N/ext4/edsext4_core.c" "$N/ext4/edsext4_journal.c" \
   "$N/luks/edsluks_xts.c" "$N/aes/aeskey.c" "$N/aes/aescrypt.c" "$N/aes/aestab.c" "$HERE/rwtool.c" -o "$OUT/rwtool"

D4="dirty-ext4 dirty-1k dirty-dj dirty-ext3"
{ echo luks
  for n in $D4; do for m in 1 2 3; do echo "fuzz $n $m"; done; done
  for n in $D4; do for m in 1 2 3 err; do echo "cut $n $m"; done; done
  for n in $D4; do for p in 0 1 2; do echo "ioerr $n $p"; done; done
  for n in $D4 luks-dirty; do echo "overlay $n"; echo "recover $n"; done
  echo refuse; echo commitsum
  for n in luks-512 luks-4k; do echo "clean $n"; echo "untouched $n"; done
  for n in luks-512 luks-4k luks-lvm luks-dirty; do echo "xts $n"; done
} > "$OUT/jobs"
CPUS=$(getconf _NPROCESSORS_ONLN 2>/dev/null || echo 4); JOBS=${JOBS:-$(( CPUS > 5 ? CPUS - 4 : 1 ))}
export EDSRW_IMG="$IMG"
tr '\n' '\0' < "$OUT/jobs" | xargs -0 -n 1 -P "$JOBS" sh "$0" --job || fail=1
while read -r j; do
  b=$OUT/$(echo "$j" | tr ' ' '_'); echo "== $j"; cat "$b.log" 2>/dev/null || true
  [ -f "$b.ok" ] || { echo "FAIL job $j"; fail=1; }
done < "$OUT/jobs"
echo "slowest jobs:"; sort -rn "$OUT/times" | head -5
[ $fail = 0 ] && echo "ALL PASSED ($(wc -l < "$OUT/jobs" | tr -d ' ') jobs)" || echo "FAILED"
exit $fail
