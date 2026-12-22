# lwext4-fuse: does lwext4 corrupt a file system?

`lwext4fuse` mounts an ext2/3/4 image or block device through FUSE using only the vendored lwext4
sources (the kernel's ext4 driver is not involved). `run.sh` stress-tests it in the Alpine VM from
`misc/vm/run-vm.py`.

Policy: refuse rather than guess.

- The mount refuses read-write if the image has features lwext4 doesn't fully implement
  (`check_features()`; `--check-only` just reports). `--ro` still reads them.
- Operations lwext4 can't do (xattrs, fallocate, rename flags other than NOREPLACE) return ENOTSUP.
- Growing a file (truncate up, write past EOF) is emulated by writing zeros, limited by
  `--max-extend` (lwext4 can't make holes). Rename over an existing name is emulated
  (remove target, then rename), so it isn't atomic.

## Running

    misc/lwext4-fuse/run.sh [--rounds N] [--ops N] [--seed S] [--check-every N] [--mkfs "args"]
                            [--daemon "args"] [--no-enospc] [--guest guest-sparse.sh]

Each run: builds the daemon in the VM, checks that unsupported feature sets are refused, formats
the disk, fills it with a tree made by the kernel (holes, htree directories), then per round:
mounts through lwext4, applies `--ops` random operations to the lwext4 mount and to a tmpfs
reference, compares every result and (every `--check-every` ops) the whole trees, unmounts and runs
`e2fsck -fn`. At the end the kernel's ext4 mounts the image and its tree is compared to the
reference, and the disk is filled until ENOSPC, emptied and checked. Pass = "@@RESULT pass" and
the host's e2fsck clean. Failures print the operation; runs are deterministic per seed.

`--guest guest-sparse.sh` runs only the writes-into-holes cases, one fresh file system each,
with e2fsck after each (used to bisect the extent bug below).

Known harness limits: timestamps are not compared (lwext4 stores seconds only, and doesn't update
mtime/ctime on every write); link counts are compared only after unmount (a file unlinked while
open shows up as `.fuse_hiddenNNN` until the kernel releases it).

## Found so far (all fixed in the vendored copy, see app/src/main/native/lwext4/EDS-PATCHES.txt)

- Names of exactly 255 bytes failed with ENOENT (`ext4_path_check` off by one).
- Truncating a file to a size inside a hole left all later extents allocated: `e2fsck` reported
  "end of extent exceeds allowed value" and wrong `i_blocks` / block bitmap. Only files with holes
  (made by the kernel, never by lwext4) trigger it.

Not tested yet: power loss / crash consistency (kill the VM during the run, then `e2fsck` and journal
replay), multi-gigabyte files, `--writeback`, xfstests.
