# TODO

Open work on the `luksv2` branch, roughly in priority order. Background and test results are in
[MODERNIZATION.md](MODERNIZATION.md).

## 1. LUKS1 on USB drives

LUKS1 (cryptsetup before 2.1, still common on older drives) is only supported in container files today.

- EDS already has a LUKS1 reader for container files (`luks/VolumeLayout`). It reads through a
  `RandomAccessIO`, so a USB partition wrapped in `SourceIO` should work with it.
- Detect `LUKS\xba\xbe` with version 1 in `UsbLuksLocation` / `DrawerUsbDriveMenuItem` next to LUKS2,
  then reuse the same LVM2 → ext4 stack on top.
- LUKS1 key slots use PBKDF2 (no Argon2), so no new crypto is needed. Its usual ciphers are
  `aes-xts-plain64` and the older `aes-cbc-essiv:sha256` (see item 2).
- Test against images from `cryptsetup luksFormat --type luks1` with each cipher, and with
  several key slots.

## 2. Other AES variants

Only `aes-xts-plain64` works for LUKS2 (`Luks2Volume.isSupportedCipher`).

- `aes-xts-plain64` with 256-bit keys (AES-128) and 512-bit keys (AES-256): both done.
- `aes-cbc-essiv:sha256`: the default of older cryptsetup, so it matters for LUKS1.
- `aes-xts-plain`: a 32-bit IV that wraps after 2 TiB. Old volumes only, but cheap to add.
- `aes-cbc-plain64` and `aes-xts-essiv:sha256`: rare.
- 4096-byte encryption sectors (`--sector-size 4096`): parsed already, but needs a test on a real
  volume.
- Validate each mode against `cryptsetup` output (format an image, write known data, compare the
  decrypted sectors).

## 3. Other ciphers (low priority)

- `serpent-xts-plain64` and `twofish-xts-plain64`: EDS already ships Serpent and Twofish engines
  (`crypto/engines/SerpentXTS`, `TwofishXTS`) for its VeraCrypt support. They need hooking up to the
  LUKS2 sector decryption, which is currently AES-only native code in `native/luks/edsluks.c`.
- `xchacha12,aes-adiantum-plain64` (Adiantum): used for phones without AES instructions. It needs a
  new native implementation; the lowest priority here.

## 4. Performance

Current numbers on a Pixel 10 (debug build): unlock 3.0 s, `/bin` (1505 entries) listed in 1.3 s,
sequential raw USB read 170 MB/s.

- **ARMv8 AES instructions for XTS decryption.** The vendored Gladman AES is table-based: slower,
  and not constant-time. ARMv8 crypto extensions (`vaeseq_u8` / `vaesdq_u8`) would speed up all
  file reads several times over. Keep the table version as a fallback, and check against the
  existing XTS known-answer tests.
- **USB read-ahead / block cache.** Every lwext4 block read is a separate USB command plus a
  decryption. A small LRU of decrypted 64–128 KiB chunks between `Luks2Volume` and ext4 would cut
  round trips for directory and inode reads (`/bin` still costs 0.95 s, mostly inode reads).
- **NEON Argon2.** Maybe a third off the 2–3 s key derivation. Must give identical output to the
  reference implementation (known-answer tests plus random parameters).
- **Release build numbers.** All the figures above are from debug builds, which run Java in the
  interpreter. Measure a release build before optimizing further.
- **UAS** (USB Attached SCSI, the drive's alternate setting 1): faster than Bulk-Only on USB 3,
  but much more complex. Only worth it if sequential reads turn out to be the bottleneck.

## 5. Keep the scroll position when going back

Going back to a folder (back button, or the ".." entry) shows it scrolled to the top, not where
you left it.

- EDS already stores a scroll position in its navigation history
  (`FileListDataFragment.HistoryItem.scrollPosition`, passed on to `readLocation`). The likely bug:
  the list is filled in batches (`buffer(200 ms)` in `FileListViewFragmentBase`), so the scroll
  position is applied before the entries it points at exist. Restore it after the first batch that
  contains that position, or after loading finishes.
- Check whether the ".." entry goes through the history at all; it may start a fresh navigation
  with position 0.
- Optional: keep each directory's listing in memory for as long as the volume stays open. The
  volume is read-only, so the listing can't go stale, and revisiting a folder would be instant.

## 6. USB drives encrypted with VeraCrypt

VeraCrypt can encrypt a whole partition or device; today EDS only opens VeraCrypt container files.

- EDS's VeraCrypt code (`veracrypt/VolumeLayout`, plus the TrueCrypt variant) reads its header
  through a `RandomAccessIO` as well, so the approach is the same as for LUKS1 in item 1. The
  header is at the start of the partition, with a backup header at the end.
- Detection: VeraCrypt headers are indistinguishable from random data, so there's no magic number
  to look for. The drawer flow needs an "open as VeraCrypt" choice for partitions that aren't LUKS.
  For example: try LUKS first, then offer VeraCrypt for any partition with an unknown type.
- The file system inside is usually exFAT, NTFS or FAT32, not ext4. EDS reads and writes FAT itself.
  exFAT only works through a separately distributed native module (`fs/exfat` loads
  `libexfat`, which this repository doesn't build). NTFS isn't supported at all. A built-in
  read-only exFAT driver is probably needed for this to be useful, and is a bigger task than the
  VeraCrypt part.
- Hidden volumes, PIM, keyfiles: reuse the container code paths.
- Out of scope: VeraCrypt *system* encryption (an encrypted Windows boot drive).

## 7. Read-write

The biggest item, and the riskiest: bugs here corrupt the user's data. Everything is read-only today on purpose,
in three separate places: SCSI commands (only reads can be sent), LUKS2 (no encryption path), and
ext4 (lwext4 mounted read-only, with a block-device write callback that always fails).

Prerequisites, in order:

1. **ext4 journal replay** (read-only first). An uncleanly unmounted volume currently shows its
   last checkpointed state; writing without replaying the journal first would corrupt it.
2. **USB write path:** `WRITE(10/16)` and `SYNCHRONIZE CACHE` in `UsbMassStorage`, behind an
   explicit write mode, with the read-only allowlist staying the default.
3. **LUKS2 encryption path** in native code (XTS encrypt). Writes must stay inside the data
   segment; the header and key slot areas must stay untouchable.
4. **lwext4 read-write with journaling.** Check how complete lwext4's write and journal support is
   for metadata_csum / 64bit file systems before relying on it, and test every write against
   `e2fsck -fn`.
5. **Unplug safety:** flush and unmount on close; warn before writing if the drive can't be held
   open reliably; a "safely remove" action. Losing power or pulling the drive mid-write must
   leave a volume that `e2fsck` can repair (that's what the journal is for).
6. **Testing:** a fault-injection harness for writes, like the read one: interrupt at every write
   and check the image with `e2fsck`. Also round-trip with Linux (write on the phone, mount on a
   PC, compare).

Writable LUKS1 and VeraCrypt containers already exist in EDS for container *files*; the new part
is the USB block device plus ext4 writes.
