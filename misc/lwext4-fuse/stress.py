#!/usr/bin/env python3
"""Differential file system stress test.

Applies the same random sequence of operations to two directory trees, A (the lwext4 FUSE mount)
and B (a reference: tmpfs or the kernel's ext4), and requires identical results: the same errno
(or success), the same data read back, and at checkpoints and at the end identical trees (types,
sizes, modes, owners, link counts of files, symlink targets, SHA-256 of every file).

The point is "supported operations must not corrupt": a wrong answer, wrong data or a surprising
error is a failure. Operations are chosen to collide (small name pool) so errors like EEXIST,
ENOTEMPTY, EISDIR get exercised too. Nothing here uses features lwext4 refuses on purpose
(xattrs, fallocate, hard-to-emulate rename flags).

    stress.py --a /mnt/lw --b /ref --ops 5000 --seed 1
    stress.py --a /mnt/lw --b /ref --compare          (only compare the two trees)
    stress.py --a /mnt/lw --enospc                    (fill A until ENOSPC, delete, no reference)

Exit status 0 = no difference found.
"""
import argparse, errno, hashlib, os, random, re, stat, sys


def short(s):
    """collapse long runs of one character (the 255-byte test names) so lines stay readable"""
    return re.sub(r"(.)\1{20,}", lambda m: f"{m.group(1)}*{len(m.group(0))}", s)

MAXDIFF = 8


def sha(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            b = f.read(1 << 20)
            if not b:
                break
            h.update(b)
    return h.hexdigest()


def manifest(root, skip_hidden=True):
    """sorted list of text lines describing the tree"""
    out = []
    for d, dirs, files in os.walk(root):
        dirs.sort()
        for n in sorted(dirs + files):
            p = os.path.join(d, n)
            rel = "/" + os.path.relpath(p, root)
            if rel.startswith("/lost+found"):
                continue
            # a file unlinked while open lives on as .fuse_hiddenNNN until the kernel's (asynchronous)
            # release; only the final comparison (after unmount) counts these
            if skip_hidden and ".fuse_hidden" in rel:
                continue
            st = os.lstat(p)
            m = stat.S_IMODE(st.st_mode)
            if stat.S_ISLNK(st.st_mode):
                out.append(f"L {rel} -> {os.readlink(p)}")
            elif stat.S_ISDIR(st.st_mode):
                out.append(f"D {rel} {m:o} {st.st_uid}:{st.st_gid} nlink={st.st_nlink}")
            elif stat.S_ISREG(st.st_mode):
                out.append(f"F {rel} {m:o} {st.st_uid}:{st.st_gid}{' nlink=%d' % st.st_nlink if not skip_hidden else ''} size={st.st_size} {sha(p)}")
            else:
                out.append(f"S {rel} {stat.S_IFMT(st.st_mode):o}")
    return out


def compare_trees(a, b, label="", skip_hidden=True):
    ma, mb = manifest(a, skip_hidden), manifest(b, skip_hidden)
    if ma == mb:
        return 0
    sa, sb = set(ma), set(mb)
    print(f"TREE DIFFERENCE {label}: {len(sa - sb)} lines only in A, {len(sb - sa)} only in B")
    for l in sorted(sa - sb)[:MAXDIFF]:
        print("  A only:", short(l))
    for l in sorted(sb - sa)[:MAXDIFF]:
        print("  B only:", short(l))
    return 1


class Stress:
    def __init__(self, a, b, seed, maxfile):
        self.A, self.B = a, b
        self.rng = random.Random(seed)
        self.maxfile = maxfile
        self.names = [f"n{i}" for i in range(12)] + ["x" * 100, "y" * 255, "dir.with.dots", "ünï"]
        self.dirs = [""]
        self.files = []
        self.links = []
        self.nops = 0
        self.fails = 0
        self.stats = {}
        self.refresh()

    # ---- state discovery (the real state is in B; A must agree anyway)
    def refresh(self):
        self.dirs, self.files, self.links = [""], [], []
        for d, ds, fs in os.walk(self.B):
            rel = os.path.relpath(d, self.B)
            rel = "" if rel == "." else rel
            if rel.startswith("lost+found"):
                continue
            for n in ds:
                self.dirs.append(os.path.join(rel, n))
            for n in fs:
                p = os.path.join(rel, n)
                (self.links if os.path.islink(os.path.join(self.B, p)) else self.files).append(p)
        self.dirs = [d for d in self.dirs if not d.startswith("lost+found")]

    def newpath(self):
        d = self.rng.choice(self.dirs)
        return os.path.join(d, self.rng.choice(self.names))

    def anypath(self):
        pool = self.files + self.dirs[1:] + self.links
        return self.rng.choice(pool) if pool and self.rng.random() < 0.85 else self.newpath()

    def somefile(self):
        return self.rng.choice(self.files) if self.files and self.rng.random() < 0.9 else self.newpath()

    def somedir(self):
        return self.rng.choice(self.dirs[1:]) if len(self.dirs) > 1 and self.rng.random() < 0.9 else self.newpath()

    # ---- run one operation on both trees and compare
    def both(self, name, desc, fn):
        self.nops += 1
        self.stats[name] = self.stats.get(name, 0) + 1
        res = []
        for root in (self.A, self.B):
            try:
                res.append(("ok", fn(root)))
            except OSError as e:
                res.append(("err", errno.errorcode.get(e.errno, e.errno)))
        if res[0] != res[1]:
            self.fails += 1
            print(f"MISMATCH op#{self.nops} {name} {short(desc)[:300]}\n   A={str(res[0])[:200]}\n   B={str(res[1])[:200]}", flush=True)
        return res[1]

    def data(self, n):
        return self.rng.randbytes(n) if n else b""

    def size(self):
        r = self.rng.random()
        if r < 0.3: return self.rng.randint(0, 100)
        if r < 0.7: return self.rng.randint(0, 20000)
        if r < 0.95: return self.rng.randint(0, 300000)
        return self.rng.randint(0, self.maxfile)

    def step(self):
        r, rng = self.rng, self.rng
        ops = [
            (18, self.op_write), (6, self.op_append), (6, self.op_truncate), (8, self.op_mkdir), (4, self.op_rmdir),
            (8, self.op_unlink), (8, self.op_rename), (4, self.op_link), (4, self.op_symlink), (2, self.op_readlink),
            (3, self.op_chmod), (10, self.op_read), (5, self.op_stat), (3, self.op_listdir), (1, self.op_burst),
            (1, self.op_big), (3, self.op_overwrite_small), (2, self.op_open_unlink), (2, self.op_rename_dir_tree),
        ]
        tot = sum(w for w, _ in ops)
        x = rng.uniform(0, tot)
        for w, f in ops:
            x -= w
            if x <= 0:
                f()
                break

    # ---- operations
    def op_write(self):
        p = self.somefile()
        off = self.rng.choice([0, 0, 0, self.rng.randint(0, 100), self.rng.randint(0, 70000), self.rng.randint(0, 5 << 20) if self.rng.random() < 0.1 else 0])
        d = self.data(self.size())
        def f(root):
            fd = os.open(os.path.join(root, p), os.O_WRONLY | os.O_CREAT, 0o644)
            try:
                return os.pwrite(fd, d, off)
            finally:
                os.close(fd)
        self.both("write", f"{p} off={off} len={len(d)}", f)
        self.files.append(p)

    def op_overwrite_small(self):
        if not self.files: return
        p = self.rng.choice(self.files)
        d = self.data(self.rng.randint(1, 9000))
        off = self.rng.randint(0, 60000)
        def f(root):
            fd = os.open(os.path.join(root, p), os.O_WRONLY)
            try:
                return os.pwrite(fd, d, off)
            finally:
                os.close(fd)
        self.both("overwrite", f"{p} off={off} len={len(d)}", f)

    def op_append(self):
        p = self.somefile()
        d = self.data(self.rng.randint(1, 50000))
        def f(root):
            fd = os.open(os.path.join(root, p), os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o644)
            try:
                n = os.write(fd, d)
                os.write(fd, d[:7])
                return n
            finally:
                os.close(fd)
        self.both("append", f"{p} len={len(d)}", f)
        self.files.append(p)

    def op_truncate(self):
        p = self.somefile()
        n = self.rng.choice([0, 1, 100, 4095, 4096, 4097, self.rng.randint(0, 200000), self.rng.randint(0, 3 << 20)])
        via_fd = self.rng.random() < 0.4
        def f(root):
            full = os.path.join(root, p)
            if via_fd:
                fd = os.open(full, os.O_WRONLY)
                try:
                    os.ftruncate(fd, n)
                finally:
                    os.close(fd)
            else:
                os.truncate(full, n)
            return os.stat(full).st_size
        self.both("truncate", f"{p} -> {n}{' (fd)' if via_fd else ''}", f)

    def op_mkdir(self):
        p = self.newpath()
        self.both("mkdir", p, lambda root: os.mkdir(os.path.join(root, p), 0o755))
        self.dirs.append(p)

    def op_rmdir(self):
        p = self.somedir()
        self.both("rmdir", p, lambda root: os.rmdir(os.path.join(root, p)))
        self.refresh() if self.rng.random() < 0.3 else None

    def op_unlink(self):
        p = self.anypath()
        self.both("unlink", p, lambda root: os.unlink(os.path.join(root, p)))
        self.refresh() if self.rng.random() < 0.1 else None

    def op_rename(self):
        a, b = self.anypath(), self.anypath() if self.rng.random() < 0.5 else self.newpath()
        self.both("rename", f"{a} -> {b}", lambda root: os.rename(os.path.join(root, a), os.path.join(root, b)))
        self.refresh() if self.rng.random() < 0.5 else None

    def op_rename_dir_tree(self):
        """move a directory (with contents) to another parent: '..' and link counts"""
        if len(self.dirs) < 3: return
        a = self.rng.choice(self.dirs[1:])
        b = os.path.join(self.rng.choice(self.dirs), self.rng.choice(self.names))
        self.both("rename-dir", f"{a} -> {b}", lambda root: os.rename(os.path.join(root, a), os.path.join(root, b)))
        self.refresh()

    def op_link(self):
        a, b = self.somefile(), self.newpath()
        self.both("link", f"{a} -> {b}", lambda root: os.link(os.path.join(root, a), os.path.join(root, b)))
        self.files.append(b)

    def op_symlink(self):
        p = self.newpath()
        r = self.rng.random()
        t = (self.rng.choice(self.names) if r < 0.5 else "../" + self.rng.choice(self.names) if r < 0.8 else "t" * self.rng.randint(61, 1000))
        self.both("symlink", f"{p} -> {t[:40]}", lambda root: os.symlink(t, os.path.join(root, p)))
        self.links.append(p)

    def op_readlink(self):
        p = self.rng.choice(self.links) if self.links else self.newpath()
        self.both("readlink", p, lambda root: os.readlink(os.path.join(root, p)))

    def op_chmod(self):
        p = self.anypath()
        m = self.rng.choice([0o600, 0o644, 0o755, 0o400, 0o640, 0o4755 & ~0o4000])
        def f(root):
            full = os.path.join(root, p)
            if os.path.islink(full): return None
            os.chmod(full, m)
            return oct(stat.S_IMODE(os.stat(full).st_mode))
        self.both("chmod", f"{p} {m:o}", f)

    def op_read(self):
        if not self.files: return
        p = self.rng.choice(self.files)
        off, n = self.rng.randint(0, 100000), self.rng.randint(1, 70000)
        whole = self.rng.random() < 0.4
        def f(root):
            full = os.path.join(root, p)
            if whole:
                return sha(full)
            fd = os.open(full, os.O_RDONLY)
            try:
                return hashlib.sha256(os.pread(fd, n, off)).hexdigest()
            finally:
                os.close(fd)
        self.both("read", f"{p} off={off} n={n} whole={whole}", f)

    def op_stat(self):
        p = self.anypath()
        def f(root):
            st = os.lstat(os.path.join(root, p))
            isdir = stat.S_ISDIR(st.st_mode)
            return (stat.S_IFMT(st.st_mode), stat.S_IMODE(st.st_mode), st.st_uid, st.st_gid, None if isdir else st.st_size,
                    st.st_nlink)
        self.both("stat", p, f)

    def op_listdir(self):
        p = self.rng.choice(self.dirs)
        self.both("listdir", p or "/", lambda root: sorted(x for x in os.listdir(os.path.join(root, p)) if x != "lost+found"))

    def op_burst(self):
        """many files in one directory (htree / multi-block directories), then delete most of them"""
        d = self.rng.choice(self.dirs)
        tag = f"b{self.nops}_"
        n = self.rng.randint(150, 500)
        pad = "p" * self.rng.randint(0, 120)
        def mk(root):
            for i in range(n):
                with open(os.path.join(root, d, f"{tag}{i}{pad}"), "wb") as fh:
                    fh.write(b"%d" % i)
            return n
        self.both("burst-create", f"{d} x{n}", mk)
        keep = self.rng.randint(0, 40)
        def rm(root):
            for i in range(keep, n):
                os.unlink(os.path.join(root, d, f"{tag}{i}{pad}"))
            return n - keep
        self.both("burst-delete", f"{d} x{n - keep}", rm)
        self.refresh()

    def op_big(self):
        """a few MB written in odd-sized chunks into two files alternately (fragmentation, extent depth)"""
        p, q = self.newpath(), self.newpath()
        total = self.rng.randint(1 << 20, 6 << 20)
        seed = self.rng.getrandbits(32)
        def f(root):
            r = random.Random(seed)
            fa = os.open(os.path.join(root, p), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o644)
            fb = os.open(os.path.join(root, q), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o644)
            sizes = (os.fstat(fa).st_size, os.fstat(fb).st_size, os.path.samefile(os.path.join(root, p), os.path.join(root, q)))
            try:
                done = 0
                while done < total:
                    n = r.randint(1, 70000)
                    os.write(fa if r.random() < 0.5 else fb, r.randbytes(n))
                    done += n
            finally:
                os.close(fa); os.close(fb)
            return (os.stat(os.path.join(root, p)).st_size + os.stat(os.path.join(root, q)).st_size, sizes)
        self.both("big", f"{p},{q} ~{total}", f)
        self.files += [p, q]

    def op_open_unlink(self):
        """unlink a file while it is open, keep using it, close it (FUSE hides it as .fuse_hiddenXXXX)"""
        p = self.somefile()
        d = self.data(self.rng.randint(1, 30000))
        def f(root):
            full = os.path.join(root, p)
            fd = os.open(full, os.O_RDWR | os.O_CREAT, 0o644)
            try:
                os.unlink(full)
                os.pwrite(fd, d, 0)
                got = os.pread(fd, len(d), 0)
                return hashlib.sha256(got).hexdigest()   # (st_nlink differs: FUSE shows the hidden name)
            finally:
                os.close(fd)
        self.both("open-unlink", p, f)
        self.refresh()


def fill_until_enospc(a, seed):
    """FUSE side only: fill the file system with files, expect ENOSPC (and nothing else), delete
    everything and check the free space came back."""
    rng = random.Random(seed)
    st0 = os.statvfs(a)
    free0 = st0.f_bavail * st0.f_frsize
    d = os.path.join(a, "fill")
    os.mkdir(d)
    names, hit = [], None
    try:
        i = 0
        while True:
            p = os.path.join(d, f"f{i}")
            names.append(p)
            i += 1
            n = rng.choice([1000, 50000, 700000, 3 << 20])
            with open(p, "wb") as fh:
                fh.write(rng.randbytes(n))
                fh.flush()
    except OSError as e:
        hit = e.errno
    print(f"filled {len(names)} files, stopped with {errno.errorcode.get(hit, hit)}")
    bad = 0
    if hit != errno.ENOSPC:
        print("FAIL: expected ENOSPC"); bad = 1
    # the partial last file must be readable and its size sane
    for p in names[-3:]:
        try:
            sha(p)
        except OSError as e:
            print("FAIL: reading", p, e); bad = 1
    for p in names:
        try:
            os.unlink(p)
        except OSError as e:
            print("FAIL: unlink", p, e); bad = 1
    os.rmdir(d)
    st1 = os.statvfs(a)
    free1 = st1.f_bavail * st1.f_frsize
    print(f"free before {free0 >> 20} MiB, after {free1 >> 20} MiB")
    if free1 < free0 - (1 << 20):
        print("FAIL: space not returned after deleting everything"); bad = 1
    # and the fs must work again
    with open(os.path.join(a, "after-enospc"), "wb") as fh:
        fh.write(b"ok" * 1000)
    os.unlink(os.path.join(a, "after-enospc"))
    return bad


def sparse_test(a, b, steps=None):
    """Writes into files that have real holes (made by the kernel, so lwext4 sees unallocated
    blocks). Each step is applied to both trees and the file is compared right away.
    steps: list of indices into CASES, and/or "t" (shrink into a hole, then grow); default all."""
    rel = "sub/holes"      # 4 KiB data, hole up to block 500, 4 KiB data, hole up to 3,000,000 bytes
    bad = 0
    for st in (steps if steps else list(range(len(SPARSE_CASES))) + ["t"]):
        if st == "t":
            label = "truncate into a hole, then grow"
            for root in (a, b):
                os.truncate(os.path.join(root, rel), 123 * 4096 + 5)
                os.truncate(os.path.join(root, rel), 2 << 20)
            fa = fb = None
        else:
            label, off, data = SPARSE_CASES[st]
            for root in (a, b):
                fd = os.open(os.path.join(root, rel), os.O_WRONLY)
                os.pwrite(fd, data, off)
                os.close(fd)
        fa = open(os.path.join(a, rel), "rb").read()
        fb = open(os.path.join(b, rel), "rb").read()
        if fa != fb:
            bad = 1
            first = next((i for i in range(min(len(fa), len(fb))) if fa[i] != fb[i]), None)
            print(f"SPARSE FAIL [{st}] {label}: sizes {len(fa)}/{len(fb)}, first differing byte {first} (block {first // 4096}); A has {fa[first:first+8].hex()}, reference has {fb[first:first+8].hex()}")
        else:
            print(f"OK   sparse [{st}]: {label}")
    return bad


SPARSE_CASES = [
    ("partial write in the middle of a hole block", 250 * 4096 + 100, b"A" * 50),
    ("full-block write in a hole", 100 * 4096, b"B" * 4096),
    ("write that starts in data and runs into the hole", 4000, b"C" * 300),
    ("write that starts in a hole and ends in data", 499 * 4096 + 4000, b"D" * 5000),
    ("one byte at the start of a hole block", 300 * 4096, b"E"),
    ("one byte at the end of a hole block", 301 * 4096 - 1, b"F"),
    ("write in the trailing hole (past the last data block)", 800 * 4096 + 17, b"G" * 70000),
    ("write that spans several hole blocks", 10 * 4096 + 1000, b"H" * 40000),
]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--a", required=True)
    ap.add_argument("--b")
    ap.add_argument("--ops", type=int, default=2000)
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--check-every", type=int, default=500)
    ap.add_argument("--maxfile", type=int, default=8 << 20)
    ap.add_argument("--compare", action="store_true")
    ap.add_argument("--enospc", action="store_true")
    ap.add_argument("--sparse", nargs="?", const="", help="run the sparse-file steps (comma list of case numbers and t; default all)")
    a = ap.parse_args()
    os.umask(0)
    if a.enospc:
        sys.exit(fill_until_enospc(a.a, a.seed))
    if a.sparse is not None:
        steps = [x if x == 't' else int(x) for x in a.sparse.split(',') if x]
        sys.exit(sparse_test(a.a, a.b, steps))
    if a.compare:
        sys.exit(compare_trees(a.a, a.b, "final", skip_hidden=False))
    s = Stress(a.a, a.b, a.seed, a.maxfile)
    bad = 0
    for i in range(a.ops):
        s.step()
        if s.fails >= 5:
            print("too many mismatches, stopping (the trees have diverged)")
            break
        if (i + 1) % a.check_every == 0:
            d = compare_trees(a.a, a.b, f"after {i + 1} ops")
            bad |= d
            if d:
                break
            s.refresh()
    else:
        bad |= compare_trees(a.a, a.b, f"after {a.ops} ops")
    print("ops:", ", ".join(f"{k}={v}" for k, v in sorted(s.stats.items())))
    print(f"RESULT ops={s.nops} mismatches={s.fails} tree_diff={bad}")
    sys.exit(1 if (s.fails or bad) else 0)


if __name__ == "__main__":
    main()
