#!/bin/sh
# Builds lwext4fuse inside a throwaway Alpine VM (misc/vm/run-vm.py) and stress-tests it against
# a reference file system, checking with e2fsck and the kernel's own ext4 driver.
#   run.sh [--rounds N] [--ops N] [--seed S] [--disk-mb M] [--mkfs "mke2fs args"] [--daemon "args"]
#          [--no-enospc] [--timeout SEC]
# Default: 3 rounds x 3000 ops, 1 GiB disk, `-t ext4 -O ^orphan_file` (lwext4 can't do orphan_file),
# journal on. Try --daemon "--no-journal" and --mkfs "-t ext2" / "-t ext3" / "-t ext4 -b 1024 -O ^metadata_csum,^64bit".
set -e
HERE=$(cd "$(dirname "$0")" && pwd); R=$HERE/../..; N=$R/app/src/main/native
ROUNDS=3; OPS=3000; SEED=1; MB=1024; MKFS="-t ext4 -O ^orphan_file"; DOPTS=""; NOSPC=1; TIMEOUT=3600; GUEST=guest-stress.sh; CHECK=500
while [ $# -gt 0 ]; do case $1 in
  --rounds) ROUNDS=$2; shift;; --ops) OPS=$2; shift;; --seed) SEED=$2; shift;; --disk-mb) MB=$2; shift;;
  --mkfs) MKFS=$2; shift;; --daemon) DOPTS=$2; shift;; --no-enospc) NOSPC=0;; --timeout) TIMEOUT=$2; shift;; --guest) GUEST=$2; shift;; --check-every) CHECK=$2; shift;;
  *) echo "unknown option $1" >&2; exit 2;; esac; shift; done
W=$R/scratchpad/lwext4-fuse; mkdir -p "$W"; rm -rf "$W/stage"; mkdir -p "$W/stage/lwext4"
cp -R "$N/lwext4/src" "$N/lwext4/include" "$W/stage/lwext4/"
cp "$N/ext4/lwext4_defs.txt" "$HERE/lwext4fuse.c" "$HERE/stress.py" "$W/stage/"
IMG=$W/disk.img; rm -f "$IMG"; truncate -s ${MB}m "$IMG"
{ echo "ROUNDS=$ROUNDS OPS=$OPS SEED=$SEED NOSPC=$NOSPC CHECK=$CHECK"
  echo "MKFS='$MKFS'; DOPTS='$DOPTS'"
  echo "mkdir -p /w && cd /w && base64 -d <<'PAYLOAD_END' | tar xz"
  tar -czf - -C "$W/stage" . | base64
  echo "PAYLOAD_END"
  cat "$HERE/$GUEST"; } > "$W/guest.sh"
set +e
python3 "$HERE/../vm/run-vm.py" --disk "$IMG" --mem 3072 --timeout "$TIMEOUT" "$W/guest.sh" | tee "$W/last.log"
# the pipe's status is tee's: decide from the guest's own verdict ("[vm] timeout" etc. = fail)
if grep -aq '^@@RESULT pass' "$W/last.log"; then rc=0; else rc=1; fi
# second opinion from the host's e2fsck
E2FSCK=$(brew --prefix e2fsprogs 2>/dev/null)/sbin/e2fsck; [ -x "$E2FSCK" ] || E2FSCK=$(command -v e2fsck || true)
if [ -n "$E2FSCK" ] && [ "$GUEST" = guest-stress.sh ]; then "$E2FSCK" -fn "$IMG" >"$W/host-fsck.log" 2>&1 && echo "host e2fsck: clean" || { echo "host e2fsck: PROBLEMS (see $W/host-fsck.log)"; rc=1; }; fi
echo "log: $W/last.log   image: $IMG"
exit $rc
