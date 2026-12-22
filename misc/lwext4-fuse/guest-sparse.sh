# Runs inside the Alpine VM via `run.sh --guest guest-sparse.sh`: one fresh file system per
# step sequence, e2fsck after each, to find which write into a hole damages the extent tree.
FAILED=0
fail() { echo "FAIL $*"; FAILED=1; }
echo 0 > /proc/sys/kernel/printk 2>/dev/null || true
apk add -q gcc musl-dev fuse3 fuse3-dev pkgconf python3 >/dev/null
modprobe fuse; modprobe ext4 2>/dev/null || true
cd /w
gcc -O2 -g -w -D_FILE_OFFSET_BITS=64 -Ilwext4/include $(cat lwext4_defs.txt) \
    $(ls lwext4/src/*.c | grep -v ext4_mkfs) lwext4fuse.c $(pkg-config --cflags --libs fuse3) -o lwext4fuse
LW=/w/lwext4fuse
mkdir -p /mnt/lw /mnt/k /ref
mount -t tmpfs -o size=300m tmpfs /ref
mkdir -p /tmp/seed/sub
dd if=/dev/urandom of=/tmp/seed/sub/holes bs=4096 count=1 2>/dev/null
dd if=/dev/urandom of=/tmp/seed/sub/holes bs=4096 seek=500 count=1 conv=notrunc 2>/dev/null
dd if=/dev/zero of=/tmp/seed/sub/holes bs=1 seek=3000000 count=0 conv=notrunc 2>/dev/null

try() { # <steps, comma list>  [daemon opts via $DOPTS]
  steps=$1
  rm -rf /ref/* ; dd if=/dev/zero of=/tmp/x.img bs=1M count=64 2>/dev/null
  mke2fs -q -F $MKFS /tmp/x.img
  mount -t ext4 -o loop /tmp/x.img /mnt/k; cp -a --sparse=auto /tmp/seed/. /mnt/k/; umount /mnt/k
  cp -a --sparse=auto /tmp/seed/. /ref/
  $LW $DOPTS /tmp/x.img /mnt/lw -f > /tmp/lw.log 2>&1 &
  pid=$!; n=0; while ! grep -q " /mnt/lw fuse" /proc/mounts; do n=$((n+1)); [ $n -gt 100 ] && break; sleep 0.2; done
  python3 /w/stress.py --a /mnt/lw --b /ref --sparse "$steps" > /tmp/st.log 2>&1 || { fail "steps [$steps]: data differs"; cat /tmp/st.log; }
  fusermount3 -u /mnt/lw; wait $pid || true
  case $steps in 0|1|6|6,t) echo "-- extents after steps [$steps]:"; debugfs -R "ex /sub/holes" /tmp/x.img 2>&1 | cut -c1-120; debugfs -R "stat /sub/holes" /tmp/x.img 2>&1 | grep -A6 "BLOCKS\|EXTENTS" | cut -c1-200;; esac
  if e2fsck -fn /tmp/x.img > /tmp/fsck.log 2>&1; then echo "OK   steps [$steps]: e2fsck clean"; else
    fail "steps [$steps]: e2fsck:"; grep -v "^Pass\|^$\|^e2fsck" /tmp/fsck.log | head -8; fi
}
for s in 0 1 2 3 4 5 6 7 t 6,t 5,6,7,t; do try $s; done
[ $FAILED -eq 0 ] && echo "@@RESULT pass" || echo "@@RESULT fail"
exit $FAILED
