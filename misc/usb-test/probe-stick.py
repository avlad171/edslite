#!/usr/bin/env python3
"""Speed and fake-capacity probe for a USB stick, run natively on macOS (no VM). DESTRUCTIVE:
overwrites the first 16 MiB and 64 x 1 MiB spread across the disk.

    sudo python3 misc/usb-test/probe-stick.py /dev/rdiskN <expected size in bytes>

1. Sequential write and read speed (16 MiB at offset 0).
2. 64 distinct 1 MiB markers from the start to the last MiB, each write timed; then all read back.
   A fake-capacity stick wraps addresses or drops writes past its real size, so markers come back
   wrong or missing.
"""
import os, sys, time

dev, expect = sys.argv[1], int(sys.argv[2])
MiB = 1 << 20
fd = os.open(dev, os.O_RDWR)
# lseek(SEEK_END) is 0 on a macOS raw disk: ask the driver (DKIOCGETBLOCKSIZE / DKIOCGETBLOCKCOUNT)
import fcntl, struct
bs = struct.unpack("I", fcntl.ioctl(fd, 0x40046418, b"\0" * 4))[0]
size = bs * struct.unpack("Q", fcntl.ioctl(fd, 0x40086419, b"\0" * 8))[0]
print(f"{dev}: {size} bytes", flush=True)
if size != expect:
    sys.exit(f"size mismatch (want {expect}), refusing")


def pwrite_all(buf, off):
    n = 0
    while n < len(buf):
        n += os.pwrite(fd, buf[n:], off + n)


def timed(label, fn):
    t = time.monotonic()
    fn()
    dt = time.monotonic() - t
    print(f"  {label}: {dt:.2f} s", flush=True)
    return dt

print("== sequential 16 MiB", flush=True)
data = os.urandom(16 * MiB)
dt = timed("write", lambda: pwrite_all(data, 0))
print(f"  -> {16 / dt:.1f} MiB/s write", flush=True)
got = bytearray()
dt = timed("read", lambda: got.extend(os.pread(fd, 16 * MiB, 0)))
print(f"  -> {16 / dt:.1f} MiB/s read, {'match' if got == data else 'MISMATCH'}", flush=True)

print("== 64 markers across the disk", flush=True)
mib = size // MiB
n = 64
offs = [i * (mib - 1) // (n - 1) for i in range(n)]


def marker(i, off):
    head = f"EDS-PROBE {i:02d} off={off} ".encode()
    return head + bytes([i]) * (MiB - len(head))

slow = 0.0
for i, off in enumerate(offs):
    t = time.monotonic()
    pwrite_all(marker(i, off), off * MiB)
    dt = time.monotonic() - t
    slow = max(slow, dt)
    print(f"  write {i:2d} at MiB {off:6d}: {dt:6.2f} s", flush=True)
os.fsync(fd)
bad = 0
for i, off in enumerate(offs):
    got = os.pread(fd, MiB, off * MiB)
    if got != marker(i, off):
        bad += 1
        print(f"  marker {i} at MiB {off}: BAD, starts {got[:32]!r}", flush=True)
print(f"RESULT probe bad={bad} of {n}, slowest 1 MiB write {slow:.2f} s", flush=True)
