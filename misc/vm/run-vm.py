#!/usr/bin/env python3
"""Runs a shell script as root in a throwaway Alpine Linux VM (qemu, headless) with raw disk images
attached as virtio disks (/dev/vda, /dev/vdb, ... in the order given).

The VM boots the Alpine "virt" live ISO (nothing is installed, nothing persists), installs
cryptsetup / lvm2 / e2fsprogs from the network, fetches the script from a one-shot HTTP server on
the host and runs it with `sh -e`. Everything the script prints goes to stdout.

Files back to the host: inside the script, `putfile <path> [name]` sends a (small) file over the
serial console; it lands in --out (default: current directory). Large data goes through disks.

The script may end the VM itself without unmounting (`crash` = sysrq poweroff, for dirty journal
images); it must print "@@DONE 0" first if that counts as success.

    run-vm.py [--disk img ...] [--out dir] [--mem MiB] script.sh

Cache: kernel/initramfs/ISO in $EDS_VM_DIR (default: <repo>/scratchpad/vm).
"""
import argparse, base64, hashlib, http.server, os, re, shutil, subprocess, sys, tempfile, threading, time, urllib.request

ALPINE = "3.24.4"
ISO = f"alpine-virt-{ALPINE}-x86_64.iso"
ISO_URL = f"https://dl-cdn.alpinelinux.org/alpine/v{ALPINE.rsplit('.', 1)[0]}/releases/x86_64/{ISO}"
ISO_SHA256 = "157d353f8e54252cad2d9812a0d56bb7fa2231fc154a110e1d180d7480ef8b4f"
REPO = f"https://dl-cdn.alpinelinux.org/alpine/v{ALPINE.rsplit('.', 1)[0]}/main"
PKGS = "cryptsetup lvm2 device-mapper e2fsprogs e2fsprogs-extra util-linux coreutils"

HERE = os.path.dirname(os.path.abspath(__file__))
CACHE = os.environ.get("EDS_VM_DIR") or os.path.join(HERE, "..", "..", "scratchpad", "vm")

GUEST_PRELUDE = r"""
putfile() { echo "@@FILE ${2:-$(basename "$1")}"; base64 "$1"; echo "@@ENDFILE"; }
crash() { echo 1 > /proc/sys/kernel/sysrq; echo o > /proc/sysrq-trigger; sleep 30; }
"""


def ensure_boot_files():
    os.makedirs(CACHE, exist_ok=True)
    iso = os.path.join(CACHE, ISO)
    if not os.path.exists(iso):
        print(f"[vm] downloading {ISO_URL}", file=sys.stderr)
        tmp = iso + ".part"
        urllib.request.urlretrieve(ISO_URL, tmp)
        os.rename(tmp, iso)
    if not os.path.exists(iso + ".ok"):
        h = hashlib.sha256(open(iso, "rb").read()).hexdigest()
        if h != ISO_SHA256:
            sys.exit(f"[vm] {iso}: sha256 mismatch ({h})")
        open(iso + ".ok", "w").close()
    for f in ("vmlinuz-virt", "initramfs-virt"):
        if not os.path.exists(os.path.join(CACHE, f)):
            subprocess.check_call(["tar", "-xf", iso, "-C", CACHE, "--strip-components=1", f"boot/{f}"])
    return iso


def serve_once(body):
    class H(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        def log_message(self, *a):
            pass
    srv = http.server.HTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


class AptCache(http.server.BaseHTTPRequestHandler):
    """Caching proxy for the guest's apk repository: each file is downloaded from the Alpine mirror
    once and kept in $EDS_VM_DIR/apk (packages are signed, apk verifies them whatever the transport).
    APKINDEX files are refreshed after a week."""
    def do_GET(self):
        rel = self.path.lstrip("/").split("?")[0]
        if ".." in rel or not re.match(r"^[A-Za-z0-9_./+-]+$", rel):
            self.send_error(400); return
        dst = os.path.join(CACHE, "apk", rel)
        fresh = os.path.exists(dst) and (not rel.endswith("APKINDEX.tar.gz") or time.time() - os.path.getmtime(dst) < 7 * 86400)
        if not fresh:
            os.makedirs(os.path.dirname(dst), exist_ok=True)
            url = f"https://dl-cdn.alpinelinux.org/alpine/v{ALPINE.rsplit('.', 1)[0]}/{rel}"
            try:
                print(f"[vm] fetching {url}", file=sys.stderr, flush=True)
                tmp = dst + ".part"
                urllib.request.urlretrieve(url, tmp)
                os.rename(tmp, dst)
            except Exception as e:
                self.send_error(502, str(e)[:100]); return
        size = os.path.getsize(dst)
        self.send_response(200)
        self.send_header("Content-Length", str(size))
        self.end_headers()
        with open(dst, "rb") as f:
            shutil.copyfileobj(f, self.wfile)
    def log_message(self, *a):
        pass


def serve_apk():
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), AptCache)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("script")
    ap.add_argument("--disk", action="append", default=[])
    ap.add_argument("--out", default=".")
    ap.add_argument("--mem", type=int, default=2048)
    ap.add_argument("--timeout", type=int, default=900)
    ap.add_argument("--verbose", action="store_true", help="also show the boot log")
    a = ap.parse_args()
    iso = ensure_boot_files()
    srv = serve_once((GUEST_PRELUDE + open(a.script).read()).encode())
    port = srv.server_address[1]
    apk = serve_apk()
    repo = f"http://10.0.2.2:{apk.server_address[1]}/main"

    accel = ["-accel", "hvf", "-cpu", "host"] if sys.platform == "darwin" else ["-accel", "kvm", "-cpu", "host"]
    cmd = ["qemu-system-x86_64", *accel, "-m", str(a.mem), "-smp", "2", "-no-reboot",
           "-kernel", os.path.join(CACHE, "vmlinuz-virt"), "-initrd", os.path.join(CACHE, "initramfs-virt"),
           "-append", "console=ttyS0 modules=loop,squashfs,sd-mod quiet",
           "-drive", f"file={iso},media=cdrom,readonly=on",
           "-nic", "user,model=virtio-net-pci",
           "-display", "none", "-monitor", "none", "-chardev", "stdio,id=s0,signal=off", "-serial", "chardev:s0"]
    for d in a.disk:
        cmd += ["-drive", f"file={d},format=raw,if=virtio,cache=writethrough"]
    p = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)

    buf = bytearray()
    lock = threading.Condition()
    def reader():
        while True:
            b = p.stdout.read1(65536)
            if not b:
                break
            with lock:
                buf.extend(b)
                lock.notify_all()
        with lock:
            lock.notify_all()
    threading.Thread(target=reader, daemon=True).start()

    deadline = time.time() + a.timeout
    def wait_for(pat, start=0):
        rx = re.compile(pat)
        with lock:
            while True:
                m = rx.search(buf, start)
                if m:
                    return m
                if p.poll() is not None or time.time() > deadline:
                    return None
                lock.wait(1)

    def send(s):
        p.stdin.write(s.encode())
        p.stdin.flush()

    if not wait_for(rb"login: "):
        sys.stdout.write(buf.decode(errors="replace"))
        sys.exit("[vm] no login prompt")
    send("root\n")
    wait_for(rb"# ")
    time.sleep(0.5)
    send("\x1b[1;1R")  # busybox ash asks for the cursor position (ESC[6n) and waits for the answer
    time.sleep(0.5)
    pos = len(buf)
    setup = (f"stty -echo; exec 2>&1; ip link set eth0 up; udhcpc -q -i eth0 >/dev/null 2>&1; "
             f"echo {repo} > /etc/apk/repositories; apk add -q {PKGS} >/dev/null && echo @@READY || echo @@NOPKG\n")
    send(setup)
    m = wait_for(rb"@@(READY|NOPKG)", pos)
    if not m or m.group(1) != b"READY":
        sys.stdout.write(buf.decode(errors="replace"))
        p.kill()
        sys.exit("[vm] package install failed")
    pos = m.end()
    send(f"wget -qO /tmp/g.sh http://10.0.2.2:{port}/ && (echo @@BEGIN; sh -e /tmp/g.sh); echo \"@@DONE $?\"; sync; poweroff -f\n")

    begin = wait_for(rb"@@BEGIN\r?\n", pos)
    shown = begin.end() if begin else pos
    done = None
    os.makedirs(a.out, exist_ok=True)
    while True:
        with lock:
            lock.wait(0.5)
            chunk = bytes(buf[shown:])
        # print complete lines, pull out files
        while b"\n" in chunk:
            line, chunk = chunk.split(b"\n", 1)
            shown += len(line) + 1
            s = line.decode(errors="replace").rstrip("\r")
            fm = re.match(r"@@FILE (\S+)$", s)
            if fm:
                end = wait_for(rb"@@ENDFILE\r?\n", shown)
                if not end:
                    break
                data = base64.b64decode(re.sub(rb"\s", b"", bytes(buf[shown:end.start()])))
                with open(os.path.join(a.out, fm.group(1)), "wb") as f:
                    f.write(data)
                print(f"[vm] got file {fm.group(1)} ({len(data)} bytes)", file=sys.stderr)
                shown = end.end()
                with lock:
                    chunk = bytes(buf[shown:])
                continue
            dm = re.match(r".*@@DONE (\d+)", s)
            if dm and done is None:
                done = int(dm.group(1))
                continue
            if done is None:
                print(s, flush=True)
        if p.poll() is not None or time.time() > deadline:
            break
    if p.poll() is None:
        p.kill()
        print("[vm] timeout", file=sys.stderr)
    srv.shutdown()
    if a.verbose:
        sys.stderr.write(buf.decode(errors="replace"))
    if done is None:
        sys.exit("[vm] script did not finish")
    sys.exit(done)


if __name__ == "__main__":
    main()
