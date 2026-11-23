# Runs inside the Alpine VM (misc/vm/run-vm.py). Disks, in this order:
#   vda luks-512    LUKS2 aes-xts-plain64 512-bit key, 512-byte sectors, argon2id, 2 key slots -> ext4 (clean)
#   vdb luks-4k     LUKS2 aes-xts-plain64 256-bit key, 4096-byte sectors, pbkdf2 -> ext4 (clean)
#   vdc luks-lvm    LUKS2 -> LVM2 VG "vg0": LVs "root" + "home" -> ext4 (clean)
#   vdd luks-dirty  LUKS2 -> ext4, journal not replayed (crash)
#   vde dirty-ext4  ext4 4K blocks, defaults (metadata_csum, 64bit: journal csum v3, 64-bit tags), crash
#   vdf dirty-1k    ext4 -b 1024 without metadata_csum/64bit (no journal csum, 32-bit tags), crash
#   vdg dirty-dj    ext4 mounted data=journal (file data in the journal, escaped blocks, wraps), crash
#   vdh dirty-ext3  ext3 (no extents), crash
# For each image: <name>.manifest (expected contents), <name>.info (dumpe2fs -h), and for LUKS
# images <name>.key (raw volume key) and <name>.meta (data offset / sector size / key bits).
set -e
P=/tmp/pass; printf 'test-passphrase' > $P; printf 'second-slot' > /tmp/pass2
echo 0 > /proc/sys/kernel/printk 2>/dev/null || true

# ---- test tree
S=/tmp/src; mkdir -p $S/sub/deeper $S/sub/many $S/links
: > $S/empty; echo hello > $S/hello; echo tiny > $S/tiny.txt
head -c 5000000 /dev/urandom > $S/sub/random.bin
head -c 70000 /dev/urandom > $S/sub/odd_size
dd if=/dev/urandom of=$S/sub/deeper/sparse bs=1k seek=3000 count=7 2>/dev/null
for i in $(seq 1 600); do echo "$i" > $S/sub/many/f_$i; done
echo ü > "$S/Ünïcødé ñame.txt"
ln -s ../tiny.txt $S/links/rel; ln -s /hello $S/links/abs; ln -s ../sub/deeper $S/links/dir

manifest() { # <mountpoint> <out>
  (cd "$1" && find . -mindepth 1 ! -path './lost+found*' | LC_ALL=C sort | while IFS= read -r f; do
    if [ -L "$f" ]; then echo "L $f -> $(readlink "$f")"
    elif [ -d "$f" ]; then echo "D $f"
    else echo "F $(stat -c %s "$f") $(sha256sum < "$f" | cut -c1-64) $f"; fi
  done) > "$2"
}
info() { dumpe2fs -h "$1" 2>/dev/null > /tmp/out/$2.info; }
mkdir -p /tmp/out /mnt/a

luks() { # <dev> <name> <extra luksFormat args...>
  dev=$1; name=$2; shift 2
  cryptsetup luksFormat --type luks2 --batch-mode --cipher aes-xts-plain64 --key-file $P "$@" $dev
  cryptsetup luksDump --batch-mode --dump-volume-key --volume-key-file /tmp/out/$name.key --key-file $P $dev >/dev/null
  off=$(cryptsetup luksDump $dev | awk '/^Data segments/{s=1} s&&/offset:/{print $2; exit}')
  sec=$(cryptsetup luksDump $dev | awk '/^Data segments/{s=1} s&&/sector:/{print $2; exit}')
  echo "offset=$off sector=$sec keybits=$(( $(stat -c %s /tmp/out/$name.key) * 8 ))" > /tmp/out/$name.meta
  cryptsetup open --key-file $P $dev $name
}
fill_clean() { # <blockdev> <name> <mkfs args...>
  dev=$1; name=$2; shift 2
  mkfs.ext4 -q -L "$name" "$@" $dev
  mount $dev /mnt/a; cp -a $S/. /mnt/a/; manifest /mnt/a /tmp/out/$name.manifest; umount /mnt/a
  info $dev $name
}

echo "== clean LUKS2 images"
luks /dev/vda luks-512 --key-size 512 --sector-size 512 --pbkdf argon2id --pbkdf-memory 65536 --pbkdf-parallel 2 --iter-time 200
cryptsetup luksAddKey --batch-mode --key-file $P --pbkdf argon2i --pbkdf-memory 32768 --iter-time 100 /dev/vda /tmp/pass2
fill_clean /dev/mapper/luks-512 luks-512 -b 4096
cryptsetup close luks-512

luks /dev/vdb luks-4k --key-size 256 --sector-size 4096 --pbkdf pbkdf2 --pbkdf-force-iterations 1000
fill_clean /dev/mapper/luks-4k luks-4k -b 4096
cryptsetup close luks-4k

luks /dev/vdc luks-lvm --key-size 512 --pbkdf argon2id --pbkdf-memory 65536 --iter-time 200
pvcreate -q /dev/mapper/luks-lvm; vgcreate -q vg0 /dev/mapper/luks-lvm
lvcreate -q -y -L 40M -n root vg0; lvcreate -q -y -l 100%FREE -n home vg0
fill_clean /dev/vg0/root luks-lvm-root -b 4096
fill_clean /dev/vg0/home luks-lvm-home -b 1024
vgchange -q -an vg0; cryptsetup close luks-lvm

echo "== dirty images"
luks /dev/vdd luks-dirty --key-size 512 --pbkdf argon2id --pbkdf-memory 65536 --iter-time 200
D_luks=/dev/mapper/luks-dirty
# The plain images sit on dm-linear devices so that every file system can be "unplugged" (dm
# suspend --noflush: no further I/O reaches the disk) at a known moment; the kernel keeps writing
# committed metadata home in the background otherwise, which would leave nothing to replay.
lin() { dmsetup create $2 --table "0 $(blockdev --getsz $1) linear $1 0"; }
lin /dev/vde dirty-ext4; lin /dev/vdf dirty-1k; lin /dev/vdg dirty-dj; lin /dev/vdh dirty-ext3
mkfs.ext4 -q -b 4096 -J size=16 -L luks-dirty $D_luks
mkfs.ext4 -q -b 4096 -J size=16 -L dirty-ext4 /dev/mapper/dirty-ext4
mkfs.ext4 -q -L dirty-1k -b 1024 -J size=8 -O ^metadata_csum,^64bit /dev/mapper/dirty-1k
mkfs.ext4 -q -b 4096 -L dirty-dj /dev/mapper/dirty-dj
mkfs.ext3 -q -L dirty-ext3 -J size=8 /dev/mapper/dirty-ext3

for spec in "luks-dirty:nodelalloc" "dirty-ext4:nodelalloc" "dirty-1k:nodelalloc" "dirty-dj:data=journal" "dirty-ext3:"; do
  name=${spec%%:*}; opt=${spec#*:}
  mkdir -p /mnt/$name; mount -o noatime${opt:+,$opt} /dev/mapper/$name /mnt/$name
  cp -a $S/. /mnt/$name/
done
sync   # phase 1 is on disk at its home locations (but still in the log: nothing checkpointed)

# Phase 2: committed (one fsync commits the whole running transaction; nodelalloc + data=ordered
# write the file data first), then the device is cut off before the kernel writes the metadata
# home. Only replaying the journal gives the right contents. Deleting phase-1 metadata and
# reusing the blocks makes revoke records; data=journal logs file data (escaped blocks, wrap).
echo 0 > /proc/sys/vm/dirty_writeback_centisecs; echo 360000 > /proc/sys/vm/dirty_expire_centisecs
for name in luks-dirty dirty-ext4 dirty-1k dirty-dj dirty-ext3; do
  m=/mnt/$name
  rm -rf $m/sub/many
  mkdir $m/new; for i in $(seq 1 300); do echo "new $i" > $m/new/n_$i; done
  head -c 300000 /dev/urandom > $m/new/big
  for i in 1 2 3 4 5 6 7 8; do printf '\300\073\071\230'; head -c 4092 /dev/urandom; done > $m/new/magic
  mv $m/tiny.txt $m/new/renamed.txt
  truncate -s 1000 $m/sub/random.bin
  echo appended >> $m/hello
  ln -s new/big $m/link_new
  rmdir $m/sub/deeper 2>/dev/null || rm -rf $m/sub/deeper
  mkdir $m/sub/reuse; for i in $(seq 1 100); do head -c 3000 /dev/urandom > $m/sub/reuse/r_$i; done
  manifest $m /tmp/out/$name.manifest      # from the page cache: what the commit below contains
  dumpe2fs -h /dev/mapper/$name 2>/dev/null > /tmp/out/$name.info
  sync $m/hello
  dmsetup suspend --noflush --nolockfs $name   # power cut
done

for f in /tmp/out/*; do putfile $f; done
echo "@@DONE 0"
crash
