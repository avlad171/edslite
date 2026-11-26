# Runs inside misc/vm/run-vm.py with a whole USB stick as /dev/vda. DESTROYS EVERYTHING ON IT.
# Quick fake-capacity probe, then GPT with 8 roughly equal partitions, LUKS2 (passphrase "4")
# with ext4 on partition 1, and a test file; finally reopens and fscks it.
# @PROBE@ = 0 skips the probe (e.g. after misc/usb-test/probe-stick.py already ran natively).
# The stick's scattered writes can be very slow (~20 s per MiB on the 128 GB test stick), so the
# probe alone may need --timeout well above 900.
#   diskutil unmountDisk diskN
#   sed 's/@EXPECT_BYTES@/<size in bytes>/; s/@PROBE@/1/' this file > f.sh
#   sudo python3 misc/vm/run-vm.py --timeout 3600 --disk /dev/rdiskN f.sh
# Run that in Terminal.app: macOS privacy rules (removable volumes) keep other tools, even as
# root, from opening /dev/rdiskN. Afterwards chown scratchpad/vm back (sudo leaves boot.log root's).
D=/dev/vda
EXPECT=@EXPECT_BYTES@
size=$(blockdev --getsize64 $D)
echo "disk $D: $size bytes"
[ "$size" = "$EXPECT" ] || { echo "size mismatch (want $EXPECT), refusing"; echo "@@DONE 1"; exit 1; }

if [ "@PROBE@" != 0 ]; then  # writes to scattered places can take ~20 s per MiB on cheap sticks
echo "== capacity probe: 64 x 1 MiB markers across the disk"
mib=$((size / 1048576)); n=64; bad=0
for i in $(seq 0 $((n - 1))); do
  off=$(( i * (mib - 1) / (n - 1) ))
  { printf 'EDS-PROBE %02d off=%d ' $i $off; head -c 1048576 /dev/zero; } | head -c 1048576 \
    | dd of=$D bs=1M seek=$off oflag=direct conv=notrunc status=none
done
sync; echo 3 > /proc/sys/vm/drop_caches
for i in $(seq 0 $((n - 1))); do
  off=$(( i * (mib - 1) / (n - 1) ))
  got=$(dd if=$D bs=1M skip=$off count=1 iflag=direct status=none | head -c 40 | tr -d '\0')
  want=$(printf 'EDS-PROBE %02d off=%d ' $i $off)
  [ "$got" = "$want" ] || { echo "  marker $i at MiB $off: got '$got'"; bad=$((bad + 1)); }
done
echo "RESULT probe bad=$bad of $n"
[ $bad = 0 ] || { echo "capacity probe failed, stopping"; echo "@@DONE 1"; exit 1; }
fi

echo "== GPT, 8 partitions"
wipefs -a -q $D
# sfdisk (util-linux) rather than sgdisk: Alpine's base packages have no gptfdisk
sectors=$((size / 512))
avail=$(( (sectors - 34 - 2048) / 2048 * 2048 ))
per=$(( avail / 8 / 2048 * 2048 ))
LINUX=0FC63DAF-8483-4772-8E79-3D69D8477DE4
LUKS=CA7D7CCB-63ED-4C53-861C-1742536059CC
{ echo "label: gpt"
  echo "size=$per, type=$LUKS, name=luks2-ext4"
  for i in 2 3 4 5 6 7; do echo "size=$per, type=$LINUX, name=part$i"; done
  echo "type=$LINUX, name=part8"
} | sfdisk --quiet --wipe always $D
partx -u $D 2>/dev/null || blockdev --rereadpt $D
sleep 1
# the Alpine live system has no udev: make the partition nodes from sysfs
for i in 1 2 3 4 5 6 7 8; do
  [ -b $D$i ] || { mm=$(cat /sys/class/block/${D#/dev/}$i/dev); mknod $D$i b ${mm%:*} ${mm#*:}; }
done
sfdisk -l $D | sed -n '/^Device/,$p'
sfdisk --verify $D

echo "== LUKS2 + ext4 on ${D}1"
printf '4' | cryptsetup luksFormat --type luks2 --batch-mode --disable-locks --key-file=- ${D}1
printf '4' | cryptsetup open --key-file=- ${D}1 eds
mkfs.ext4 -q -E nodiscard -L eds-test /dev/mapper/eds
mkdir -p /mnt/eds && mount /dev/mapper/eds /mnt/eds
echo "hello from the EDS test stick, $(date -u +%F)" > /mnt/eds/hello.txt
mkdir /mnt/eds/folder && head -c 3000000 /dev/urandom > /mnt/eds/folder/random.bin
( cd /mnt/eds && sha256sum hello.txt folder/random.bin ) > /tmp/sums
cat /tmp/sums
umount /mnt/eds; cryptsetup close eds

echo "== reopen and check"
printf '4' | cryptsetup open --key-file=- ${D}1 eds
fsck.ext4 -fn /dev/mapper/eds
mount -o ro /dev/mapper/eds /mnt/eds
( cd /mnt/eds && sha256sum -c /tmp/sums ) && echo "RESULT files ok"
umount /mnt/eds; cryptsetup close eds
cryptsetup luksDump ${D}1 | grep -E "^Version|Cipher:|Sector size|PBKDF|Memory|Time cost|Keyslots|^Data segments" -A0
blkid ${D}1
sync
echo "@@DONE 0"
