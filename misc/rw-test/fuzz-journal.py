#!/usr/bin/env python3
"""Corrupts the journal of an ext4 image at random and runs `rwtool manifest` on it.
Any outcome is fine (mount error, different contents) except a crash, sanitizer report or hang.

usage: fuzz-journal.py <rwtool> <img> <tmpimg> <blocksize> "<start end>..." <iterations> <manifest> [e2fsck]

With e2fsck given, the test is differential: whenever rwtool accepts a corrupted journal, its
replayed contents must equal those after `e2fsck -E journal_only` replays the same image (Linux's
replay logic). Refusing a journal e2fsck would accept is allowed (counted), the reverse is a FAIL.
"""
import os, random, subprocess, sys

tool, img, tmp, bs, ext, iters, manifest = sys.argv[1:8]
e2fsck = sys.argv[8] if len(sys.argv) > 8 else None
bs, iters = int(bs), int(iters)
nums = list(map(int, ext.split()))
jblocks = [b for s, e in zip(nums[::2], nums[1::2]) for b in range(s, e + 1)]
if not jblocks:
    sys.exit(f"FAIL {img}: journal extents not found")
data = open(img, "rb").read()
MAGIC = bytes.fromhex("c03b3998")
# blocks of the log that carry a jbd2 header (superblock, descriptors, commits, revokes)
hdr = [b for b in jblocks if data[b * bs:b * bs + 4] == MAGIC]
expected = open(manifest).read()
rnd = random.Random(int.from_bytes(os.urandom(8), "little"))
seed = int(os.environ.get("FUZZ_SEED") or rnd.randrange(1 << 30))
rnd = random.Random(seed)
stats = {"mount error": 0, "different": 0, "same": 0, "read error": 0, "= e2fsck": 0}
env = dict(os.environ, ASAN_OPTIONS="exitcode=99")
start = int(os.environ.get("FUZZ_START") or 0)
for it in range(iters):
    buf = bytearray(data)
    for _ in range(rnd.randint(1, 6)):
        if hdr and rnd.random() < 0.7:
            b = rnd.choice(hdr)
            off = rnd.choice([rnd.randrange(0, 64), rnd.randrange(0, bs), bs - rnd.randrange(1, 5)])
        else:
            b, off = rnd.choice(jblocks), rnd.randrange(0, bs)
        p = b * bs + off
        if rnd.random() < 0.5:
            buf[p] ^= 1 << rnd.randrange(8)
        else:
            buf[p] = rnd.choice([0, 0xFF, rnd.randrange(256)])
    if it < start:
        continue  # replaying the random sequence up to FUZZ_START
    with open(tmp, "wb") as f:
        f.write(buf)
    try:
        r = subprocess.run([tool, "manifest", tmp], capture_output=True, timeout=120, env=env)
    except subprocess.TimeoutExpired:
        print(f"FAIL {os.path.basename(img)}: hang (seed {seed}, iteration {it})")
        os.rename(tmp, tmp + ".hang")
        sys.exit(1)
    if r.returncode not in (0, 1):
        err = r.stderr.decode(errors="replace").splitlines()
        print(f"FAIL {os.path.basename(img)}: rc={r.returncode} (seed {seed}, iteration {it})")
        print("\n".join([l for l in err if "ERROR" in l or "runtime error" in l or "Assert" in l or "SUMMARY" in l][:5]))
        os.rename(tmp, tmp + ".crash")
        sys.exit(1)
    out = r.stdout.decode(errors="replace")
    if e2fsck and r.returncode == 0:
        # Linux's view: replay with e2fsck (journal only), then read without replay
        subprocess.run([e2fsck, "-E", "journal_only", "-y", tmp], capture_output=True)
        ref = subprocess.run([tool, "--skip-journal", "manifest", tmp], capture_output=True, env=env)
        if ref.returncode == 0:
            if ref.stdout.decode(errors="replace") != out:
                print(f"FAIL {os.path.basename(img)}: replay differs from e2fsck (seed {seed}, iteration {it})")
                with open(tmp + ".diff", "wb") as d:
                    d.write(buf)
                sys.exit(1)
            stats["= e2fsck"] += 1
    if out.startswith("ERR mount"):
        stats["mount error"] += 1
    elif r.returncode == 1:
        stats["read error"] += 1
    elif out == expected:
        stats["same"] += 1
    else:
        stats["different"] += 1
print(f"OK   {os.path.basename(img)}: {iters} corrupted journals, no crashes ({', '.join(f'{k} {v}' for k, v in stats.items())}; {len(hdr)} header blocks, seed {seed})")
