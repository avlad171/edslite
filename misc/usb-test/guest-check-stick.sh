# Runs inside misc/vm/run-vm.py with the stick made by guest-format-stick.sh as /dev/vda. READ-ONLY:
# opens partition 1 (LUKS2, passphrase "4") read-only, mounts ext4 with ro,noload, and prints
# sha256sum lines for every file plus per-256 KiB md5s of folder/random.bin (to locate a mismatch),
# and the file's physical extents.
#   python3 misc/vm/run-vm.py --disk /dev/rdiskN misc/usb-test/guest-check-stick.sh   (in Terminal.app, sudo)
D=/dev/vda
partx -u $D 2>/dev/null || blockdev --rereadpt $D
sleep 1
for i in 1 2 3 4 5 6 7 8; do
  [ -b $D$i ] || { mm=$(cat /sys/class/block/${D#/dev/}$i/dev); mknod $D$i b ${mm%:*} ${mm#*:}; }
done
blockdev --setro $D
printf '4' | cryptsetup open --readonly --key-file=- ${D}1 eds
mkdir -p /mnt/eds && mount -o ro,noload /dev/mapper/eds /mnt/eds
cd /mnt/eds
find . -type f ! -path './lost+found/*' | sort | while read -r f; do sha256sum "$f"; done
echo "== folder/random.bin per 256 KiB (md5)"
n=$(( ($(stat -c %s folder/random.bin) + 262143) / 262144 ))
for i in $(seq 0 $((n - 1))); do
  echo "chunk $i $(dd if=folder/random.bin bs=256K skip=$i count=1 status=none | md5sum | cut -c1-32)"
done
cd /; umount /mnt/eds
echo "== extents"
debugfs -R "stat /folder/random.bin" /dev/mapper/eds 2>/dev/null | sed -n '/EXTENTS/,$p'
debugfs -R "stat /hello.txt" /dev/mapper/eds 2>/dev/null | sed -n '/EXTENTS/,$p'

# Per-4 KiB md5s of the last 256 KiB chunk of random.bin at three layers, to compare with the
# phone's UsbProbeActivity (--es blocks <first>-<last> --el segoff <bytes>): raw ciphertext from
# the partition, decrypted volume block, and the file's block through ext4.
ext=$(debugfs -R "stat /folder/random.bin" /dev/mapper/eds 2>/dev/null | sed -n 's/.*(\([0-9]*\)-\([0-9]*\)):\([0-9]*\)-\([0-9]*\).*/\1 \2 \3 \4/p' | head -1)
set -- $ext; f0=$1; f1=$2; p0=$3
segoff=$(cryptsetup luksDump ${D}1 | sed -n 's/^[[:space:]]*offset: \([0-9]*\) \[bytes\]/\1/p' | head -1)
bs=4096; first=$(( f1 - (f1 % 64) )); [ $first -lt $f0 ] && first=$f0
echo "== blocks: file $first-$f1 = volume $((p0 + first - f0))-$((p0 + f1 - f0)), segment offset $segoff"
mount -o ro,noload /dev/mapper/eds /mnt/eds
for fb in $(seq $first $f1); do
  vb=$((p0 + fb - f0))
  raw=$(dd if=${D}1 bs=$bs skip=$(( segoff / bs + vb )) count=1 status=none | md5sum | cut -c1-32)
  dec=$(dd if=/dev/mapper/eds bs=$bs skip=$vb count=1 status=none | md5sum | cut -c1-32)
  fil=$(dd if=/mnt/eds/folder/random.bin bs=$bs skip=$fb count=1 status=none | md5sum | cut -c1-32)
  echo "block $fb vol $vb raw $raw dec $dec file $fil"
done
umount /mnt/eds
cryptsetup close eds
echo "@@DONE 0"
