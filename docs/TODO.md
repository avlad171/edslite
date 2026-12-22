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
- 4096-byte encryption sectors (`--sector-size 4096`): done and tested against cryptsetup 2.8
  (`misc/rw-test`). The IV counts 512-byte units even with 4096-byte sectors (cryptsetup doesn't
  use `iv_large_sectors` for LUKS2); the earlier code assumed sector-size units and read garbage.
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
- **Slow first command on some sticks.** On the Pixel, the scratch stick ignores the first
  INQUIRY after Android detaches the kernel driver and hands it to the app: two 30 s CSW waits
  (3 x 10 s) and two reset recoveries, so opening took 61 s instead of < 1 s. Try a Bulk-Only
  reset (and clearing both endpoint halts) before the first command, or a short timeout for the
  first INQUIRY only. Check against the SanDisk, which opens at once, so the fix doesn't slow it
  down. Low priority: this stick may well be the only one that does it.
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

Test images: `misc/rw-test/make-images.sh` builds LUKS2 (512/4096-byte sectors, LVM) and
uncleanly unmounted ext3/ext4 images in a throwaway Alpine VM (`misc/vm/run-vm.py`, qemu);
`misc/rw-test/run.sh` runs the checks below against them.

Prerequisites, in order:

1. **ext4 journal replay** (read-only first). *Done for read-only:* `native/ext4/edsext4_journal.c`
   replays committed transactions into an in-memory overlay below lwext4 (the device is not
   written); revoke records, escaped blocks, wrap-around, 32/64-bit tags, checksums v1/v2/v3.
   Matches Linux's contents before the crash and e2fsck's replay on all test images, survives I/O
   errors at every read, and differential fuzzing against e2fsck (corrupted journals). Refused:
   fast commits, external journals, unknown features, replay targets outside the file system or
   inside the journal.
   *Done for read-write (2026-12-22):* `edsext4_recover` (`edsext4_core.c`) decides whether a volume
   may be written and replays its journal to the device: blocks, flush, journal marked empty,
   flush, recovery / orphan-present flags cleared, flush. It refuses without writing anything:
   features lwext4 can't write, error state or aborted journal, a log ending in a bad commit
   checksum, no clean unmount without a journal, a non-empty orphan list / orphan file (an empty
   orphan file, which every volume unplugged under a current Linux has, is fine).
   `misc/rw-test`: contents = Linux, e2fsck clean, and after a power cut (random loss of unflushed
   4 KiB pages) or I/O error at sampled writes a second run gives the byte-identical image. A torn
   superblock page (512-byte sectors of one page partly written) isn't covered; Linux has the same
   exposure. Not called from Java yet.
   Fixed on the way: with v1 journal checksums enabled, commits without a checksum ended the replay
   early (Linux accepts them), so committed changes were missing. Found by the journal fuzzer.
   Still to do: release orphan inodes instead of refusing (needs the write driver), the JNI / Java
   side (call `edsext4_recover` before a read-write mount, explain refusals, report "journal
   replayed" / offer opening without it when it is refused), and re-running the journal fuzzer on Linux
   with LeakSanitizer (`ASAN_OPTIONS=detect_leaks=1`; not supported on macOS).
2. **USB write path:** `WRITE(10/16)` and `SYNCHRONIZE CACHE` in `UsbMassStorage`, behind an
   explicit write mode, with the read-only allowlist staying the default. *Done:*
   `enableWrites(off, len)` checks the drive's write-protect bit (MODE SENSE) and confines writes to
   a block-aligned window (meant to be the LUKS data segment of the partition); only then are the
   write opcodes and a data-out phase accepted. Unaligned writes are read-modify-write; retried
   after transport errors like reads; `flush()` / `close()` send SYNCHRONIZE CACHE (drives without
   one are fine). Tested in `misc/usb-test` (fault injection: CBW failure, OUT stall / timeout, bad
   tag, phase error, unit attention, unplug mid-write, write protection). On the Pixel 10 with the
   SanDisk stick only MODE SENSE has been tried (nothing written to a real drive yet).
   `PartitionTable.Partition` and `Lvm2.LogicalVolume` pass writes through with their own bounds.
3. **LUKS2 encryption path** in native code (XTS encrypt). Writes must stay inside the data
   segment; the header and key slot areas must stay untouchable. *Native part done:*
   `luks_xts_encrypt` (`native/luks/edsluks_xts.c`, JNI `xtsEncrypt`) gives the same ciphertext
   as dm-crypt on all test images. *Done:* `Luks2Volume.enableWrites` / `write` / `flush`: writes
   only to the data segment, partial sectors read-modify-write; refused for read-only devices,
   header copies out of sync or a damaged primary, a segment overlapping the keyslot area.
   `misc/rw-test` writes into cryptsetup images (512 / 4096-byte sectors, LUKS2 -> LVM2) and Linux
   (cryptsetup, LVM in the VM) reads back exactly the model; header, keyslots and LVM metadata are
   byte-identical afterwards. `SourceIO` writes through a writable source (for Ext4FS later).
   *First real-drive test done (2026-12-22):* Astro Slide 5G, 8 GB stick 8644:800b, through
   `UsbProbeActivity --es writeTest <LUKS UUID>`: 4 MiB plus 60 unaligned writes in the last 4 MiB of
   the volume, no retries; the phone's kernel reads the same ciphertext after EDS released the
   stick, the pattern survives reopening, the original data was put back, header / keyslots
   unchanged. 3.2 MB/s sequential. This stick rejects SYNCHRONIZE CACHE, so EDS can't confirm that
   data is durable there: "safely remove" (item 5) should not promise more than the drive reports.
   Still to do: the UI / location side (a write mode for `UsbLuksLocation`, setting the USB window
   to the LUKS data segment); only useful once ext4 can be written.
   Scratch stick (2026-11-26): a no-name 128 GB "USB Disk 2.0" (346d:5678, ~10 CHF; similar ones
   have died, so expect it to fail some day and keep nothing on it). Made with
   `misc/usb-test/guest-format-stick.sh`: GPT, 8 x 14.6 GiB; partition 1 is LUKS2 (passphrase
   "4") with ext4, `hello.txt` and `folder/random.bin`. `misc/usb-test/probe-stick.py` passed
   (no fake-capacity wraparound). Sequential writes are fine (46 MiB/s), but every write to a new
   region stalls ~20 s per MiB, so write tests on it should stay local. The phone unlocks it
   in 3.2 s.
4. **lwext4 read-write with journaling.** Check how complete lwext4's write and journal support is
   for metadata_csum / 64bit file systems before relying on it, and test every write against
   `e2fsck -fn`. lwext4 is now upstream b2d8fe0 (2026-11-21; 81 fixes since our old copy, see
   `native/lwext4/VENDORED.txt`). lwext4's own `jbd_recover` is not used: it writes during
   recovery, doesn't check revoke counts against the block size, ignores per-block checksums,
   and writes back a stale in-memory superblock.
   Forks checked against it (all 167; 40 have commits upstream lacks):
   - **antimatter-studios** (`main`) is where upstream's recent fixes come from (merged PR by
     PR). About 50 changes are not upstream yet; relevant here: orphan inodes released on
     read-write mount (0c59389), journal hardening (revoke count bound 08dbaa6, superblock that
     doesn't fit ed5646d, block 0 with 1K blocks 38f41f3, failed commits / aborts 65ab1f8,
     f4eab5a, 6921d20, I/O errors a33515f, 8d2aa14, ed4f1dc), htree checksum with
     count > limit (a92bae2), group descriptor locations (386a23d, 2226a11), damaged sizes in
     truncate / append (5df1b2f, 4bb2da6), its own metadata_csum_seed (33ea71a), inline_data
     and large_dir. Take these from there (upstream is merging them), not from other forks.
   - **Still open in upstream** (out-of-bounds on crafted volumes): `ext4_dir_dx_csum_verify`
     doesn't check count against limit, so it checksums up to ~512 KiB past the block (read
     path!); `ext4_fs_init_block_bitmap` trusts bitmap / inode table locations (writes);
     extent path use-after-free / NULL after a failed `ext4_find_extent` (Aladdin-R-D b32c549).
     Fixed in antimatter (a92bae2, 386a23d, 2226a11) and Aladdin-R-D (2760ed2, b32c549).
   - **Decision (2026-11-23, extended 2026-12-15): wait until 2027-01-15** for upstream to review and
     merge antimatter's remaining changes (checked 2026-12-15: upstream still at b2d8fe0, nothing
     merged since 2026-11-21, open PRs #180-#184 unanswered; likely quiet over Christmas / New Year), then update lwext4 again and cherry-pick from
     antimatter only what is still missing (first the three out-of-bounds fixes above, since
     the directory-index one affects the read-only app today). Start the lwext4 write work
     after that update, not before.
   - `ext4_dir_entry_next` returns NULL both at the end and on a read error. Our listing now checks
     for device errors itself (`io_errors` in `edsext4_core.c`; before, a failing drive could show a
     partial or empty folder without an error). The write side must do the same before treating a
     directory as empty (rmdir, rename over a directory).
   - Already covered by upstream: Aladdin-R-D / jncronin 1181cc7 (extent header bounds),
     1a58d22 and 2f5714d (geometry checks at mount), the superblock part of b32c549. Not worth
     taking: ae525c3 (a double-free workaround its author calls unsafe), 1d32b2f / 30aa26c /
     eb2cb0b (NULL checks on unreachable paths), osvunikernel c6fed65 (covered by upstream
     #123). extremscorner (`dkp-mods`, devkitPro) has write-path fixes too (sparse writes
     without extents, O_EXCL, cache flush to the device): compare when doing writes.
5. **Unplug safety:** flush and unmount on close; warn before writing if the drive can't be held
   open reliably; a "safely remove" action. Losing power or pulling the drive mid-write must
   leave a volume that `e2fsck` can repair (that's what the journal is for).
6. **Testing:** a fault-injection harness for writes, like the read one: interrupt at every write
   and check the image with `e2fsck`. Also round-trip with Linux (write on the phone, mount on a
   PC, compare).

Writable LUKS1 and VeraCrypt containers already exist in EDS for container *files*; the new part
is the USB block device plus ext4 writes.
