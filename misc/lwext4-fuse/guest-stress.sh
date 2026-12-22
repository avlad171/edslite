# Runs inside the Alpine VM (misc/vm/run-vm.py) via run.sh, which prepends:
#   ROUNDS OPS SEED MKFS DOPTS NOSPC   and the source payload (extracted to /w by run.sh's prelude).
# Disk: vda = the test image (formatted here). Result lines: "== ..." progress, "FAIL ..." problems,
# "@@RESULT pass|fail" last.
FAILED=0
fail() { echo "FAIL $*"; FAILED=1; }
echo 0 > /proc/sys/kernel/printk 2>/dev/null || true

echo "== install build tools"
apk add -q gcc musl-dev fuse3 fuse3-dev pkgconf python3 >/dev/null
modprobe fuse; modprobe ext4 2>/dev/null || true
[ -e /dev/fuse ] || { echo "FAIL no /dev/fuse"; echo "@@RESULT fail"; exit 1; }

echo "== build lwext4fuse"
cd /w
gcc -O2 -g -w -D_FILE_OFFSET_BITS=64 -Ilwext4/include $(cat lwext4_defs.txt) \
    $(ls lwext4/src/*.c | grep -v ext4_mkfs) lwext4fuse.c $(pkg-config --cflags --libs fuse3) -o lwext4fuse
LW=/w/lwext4fuse
mkdir -p /mnt/lw /mnt/k /ref
mount -t tmpfs -o size=1200m tmpfs /ref

start_daemon() { # <dev> <mountpoint> [extra daemon args]
  dev=$1; mp=$2; shift 2
  $LW $DOPTS "$@" "$dev" "$mp" -f > /tmp/lw.log 2>&1 &
  DPID=$!
  n=0
  while ! grep -q " $mp fuse" /proc/mounts; do
    n=$((n+1)); kill -0 $DPID 2>/dev/null || break
    [ $n -gt 150 ] && break
    sleep 0.2
  done
  grep -q " $mp fuse" /proc/mounts || { echo "FAIL daemon did not mount:"; cat /tmp/lw.log; return 1; }
}
stop_daemon() { # <mountpoint>
  fusermount3 -u "$1" 2>/dev/null || umount "$1"
  wait $DPID 2>/dev/null || true
  tail -n 3 /tmp/lw.log
}
fsck() { # <label>
  if e2fsck -fn /dev/vda > /tmp/fsck.log 2>&1; then echo "OK   e2fsck clean ($1)"; else
    fail "e2fsck reports problems ($1):"; head -40 /tmp/fsck.log; fi
}

echo "== refusal of unsupported features (daemon must not mount these read-write)"
dd if=/dev/zero of=/tmp/g.img bs=1M count=64 2>/dev/null
gate() { # <expect: refuse|accept> <mke2fs -O features> <extra mke2fs args>
  exp=$1; feat=$2; shift 2
  if ! mke2fs -q -F -t ext4 ${feat:+-O $feat} "$@" /tmp/g.img >/dev/null 2>&1; then echo "SKIP mke2fs can't make: $feat $*"; return; fi
  if $LW --check-only /tmp/g.img >/tmp/gate.log 2>&1; then got=accept; else got=refuse; fi
  [ "$got" = "$exp" ] && echo "OK   $feat $*: $got" || { fail "$feat $*: expected $exp, got $got"; cat /tmp/gate.log; }
}
gate accept "^orphan_file"
gate refuse "bigalloc" -C 16384
gate refuse "quota" -E quotatype=usrquota
gate refuse "project,quota" -E quotatype=prjquota
gate refuse "encrypt"
gate refuse "casefold"
gate refuse "inline_data"
gate refuse "large_dir"
gate refuse "ea_inode"
gate refuse "mmp" -E mmp_update_interval=5
gate refuse "verity"
gate refuse "fast_commit"
gate refuse "sparse_super2"
gate refuse "orphan_file"
gate refuse "stable_inodes"
gate refuse "meta_bg,^resize_inode"
gate accept "^has_journal"

echo "== make the test file system: mke2fs $MKFS"
mke2fs -q -F $MKFS /dev/vda
dumpe2fs -h /dev/vda 2>/dev/null | grep -i "features\|Block size\|Inode size\|Journal"
$LW --check-only /dev/vda || { echo "FAIL the test file system is refused by the daemon (see above); pick other mke2fs options"; echo "@@RESULT fail"; exit 1; }

echo "== seed tree (made by the kernel, so it contains things lwext4 never wrote: holes, htree dirs, ...)"
S=/tmp/seed; mkdir -p $S/sub/deeper $S/many $S/links
: > $S/empty; echo hello > $S/hello
head -c 3000000 /dev/urandom > $S/sub/random.bin
head -c 70000 /dev/urandom > $S/sub/odd
dd if=/dev/urandom of=$S/sub/deeper/sparse bs=1k seek=3000 count=7 2>/dev/null
dd if=/dev/urandom of=$S/sub/holes bs=4096 count=1 2>/dev/null; dd if=/dev/urandom of=$S/sub/holes bs=4096 seek=500 count=1 conv=notrunc 2>/dev/null
dd if=/dev/zero of=$S/sub/holes bs=1 seek=3000000 count=0 conv=notrunc 2>/dev/null
for i in $(seq 1 700); do echo $i > $S/many/file_with_a_longer_name_$i; done
ln -s ../hello $S/links/rel; ln -s /abs $S/links/abs
mount -t ext4 /dev/vda /mnt/k
cp -a --sparse=auto $S/. /mnt/k/; umount /mnt/k
cp -a --sparse=auto $S/. /ref/
fsck seed

echo "== writes into holes of kernel-made sparse files"
start_daemon /dev/vda /mnt/lw || FAILED=1
python3 /w/stress.py --a /mnt/lw --b /ref --sparse || fail "sparse file writes differ from the reference"
stop_daemon /mnt/lw
fsck "after sparse writes"

echo "== stress rounds: $ROUNDS x $OPS ops (seed $SEED), fsck and remount between rounds"
r=1
while [ $r -le $ROUNDS ] && [ $FAILED -eq 0 ]; do
  echo "-- round $r"
  start_daemon /dev/vda /mnt/lw || { FAILED=1; break; }
  if python3 /w/stress.py --a /mnt/lw --b /ref --ops $OPS --check-every $CHECK --seed $((SEED + r)); then echo "OK   round $r: no differences"; else
    fail "round $r: differences between lwext4 and the reference"; echo "--- daemon log:"; cat /tmp/lw.log; fi
  stop_daemon /mnt/lw
  fsck "after round $r"
  r=$((r+1))
done

echo "== independent check: the kernel's ext4 reads what lwext4 wrote"
mount -t ext4 -o ro,noload /dev/vda /mnt/k
if python3 /w/stress.py --a /mnt/k --b /ref --compare; then echo "OK   kernel mount matches the reference"; else fail "kernel view differs from the reference"; fi
umount /mnt/k

if [ "$NOSPC" = 1 ] && [ $FAILED -eq 0 ]; then
  echo "== fill the disk (ENOSPC), delete everything, check"
  start_daemon /dev/vda /mnt/lw || FAILED=1
  python3 /w/stress.py --a /mnt/lw --enospc --seed $SEED || fail "ENOSPC phase"
  stop_daemon /mnt/lw
  fsck "after ENOSPC"
  mount -t ext4 -o ro,noload /dev/vda /mnt/k
  python3 /w/stress.py --a /mnt/k --b /ref --compare && echo "OK   tree unchanged by the ENOSPC phase" || fail "tree changed by the ENOSPC phase"
  umount /mnt/k
fi

if [ $FAILED -eq 0 ]; then echo "@@RESULT pass"; else echo "@@RESULT fail"; fi
exit $FAILED
