# Runs inside the VM. Disks: vda luks-512, vdb luks-4k (plain LUKS2), vdc luks-lvm (LUKS2 -> LVM),
# all written by Luks2Volume.write. Prints, per disk, the SHA-256 of the decrypted data as
# dm-crypt / LVM see it, whether the header checks out, and whether the second keyslot opens.
printf 'test-passphrase' > /tmp/p1; printf 'second-slot' > /tmp/p2
for n in vda vdb; do
  d=/dev/$n
  cryptsetup luksDump $d >/dev/null 2>&1 && hdr=ok || hdr=BAD
  cryptsetup open --key-file /tmp/p1 $d c_$n && h=$(sha256sum < /dev/mapper/c_$n | cut -c1-64) || h=OPEN-FAILED
  cryptsetup close c_$n 2>/dev/null
  cryptsetup open --test-passphrase --key-file /tmp/p2 $d 2>/dev/null && s2=yes || s2=no
  echo "RESULT $n $h header=$hdr slot2=$s2"
done
cryptsetup open --key-file /tmp/p1 /dev/vdc c_vdc && vgchange -q -ay vg0 >/dev/null 2>&1
for lv in root home; do echo "RESULT lv-$lv $(sha256sum < /dev/vg0/$lv | cut -c1-64)"; done
vgck vg0 >/dev/null 2>&1 && echo "RESULT vgck ok" || echo "RESULT vgck BAD"
