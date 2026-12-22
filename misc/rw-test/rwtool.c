/* Desktop test tool for the EDS ext4 / LUKS2 logic (journal replay, XTS, later writes).
 *
 *   rwtool [opts] manifest <img>     list the volume like the VM's manifest(): sorted lines
 *                                     "D ./dir", "F <size> <sha256> ./file", "L ./link -> target"
 *   rwtool [opts] jinfo <img>        journal replay statistics
 *   rwtool xtscheck <img> <key> <meta>   decrypt + re-encrypt every data sector, compare with disk
 *
 *   rwtool [opts] recover <img>      check + replay the journal into the image (edsext4_recover)
 *   rwtool cuttest <img> <manifest> <1|2|3|err>   recover, interrupted at a sample of the writes and
 *                                     at each of the last 8 steps (power cut with random outcome 1-3,
 *                                     or I/O error); then the volume must read like <manifest>, and a
 *                                     second recover must give the same image as an uninterrupted one
 *   rwtool ioerrtest <img> [i n]      list the volume, once per read with all reads from there on
 *                                     failing: no crash, and always an error
 *
 * opts: --luks <keyfile> <metafile>  image is LUKS2 (raw volume key + "offset= sector=" from the VM)
 *       --skip-journal               don't replay the journal
 * Env: EDSEXT4_FAIL_AFTER=n  reads after the first n fail with EIO (fault injection).
 * A power cut (cuttest): the drive has a volatile cache; of the 4 KiB pages written since the last
 * flush a random subset reaches the image, and nothing after that does.
 */
#include "edsext4_core.h"
#include "edsluks_xts.h"

#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

/* ---- sha256 (FIPS 180-4) */
typedef struct { uint32_t h[8]; uint64_t len; uint8_t b[64]; size_t n; } sha256;
static const uint32_t K[64] = {
	0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,
	0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
	0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,
	0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
	0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,
	0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2};
#define ROR(x, n) (((x) >> (n)) | ((x) << (32 - (n))))
static void sha_blk(sha256 *s, const uint8_t *p)
{
	uint32_t w[64], a[8];
	for (int i = 0; i < 16; i++) w[i] = (uint32_t)p[4*i] << 24 | (uint32_t)p[4*i+1] << 16 | (uint32_t)p[4*i+2] << 8 | p[4*i+3];
	for (int i = 16; i < 64; i++) {
		uint32_t s0 = ROR(w[i-15], 7) ^ ROR(w[i-15], 18) ^ (w[i-15] >> 3), s1 = ROR(w[i-2], 17) ^ ROR(w[i-2], 19) ^ (w[i-2] >> 10);
		w[i] = w[i-16] + s0 + w[i-7] + s1;
	}
	memcpy(a, s->h, sizeof a);
	for (int i = 0; i < 64; i++) {
		uint32_t t1 = a[7] + (ROR(a[4], 6) ^ ROR(a[4], 11) ^ ROR(a[4], 25)) + ((a[4] & a[5]) ^ (~a[4] & a[6])) + K[i] + w[i];
		uint32_t t2 = (ROR(a[0], 2) ^ ROR(a[0], 13) ^ ROR(a[0], 22)) + ((a[0] & a[1]) ^ (a[0] & a[2]) ^ (a[1] & a[2]));
		memmove(a + 1, a, 7 * sizeof(uint32_t));
		a[4] += t1; a[0] = t1 + t2;
	}
	for (int i = 0; i < 8; i++) s->h[i] += a[i];
}
static void sha_init(sha256 *s)
{
	static const uint32_t h0[8] = {0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19};
	memcpy(s->h, h0, sizeof h0); s->len = 0; s->n = 0;
}
static void sha_upd(sha256 *s, const void *d, size_t n)
{
	const uint8_t *p = d; s->len += n;
	while (n) { size_t k = 64 - s->n < n ? 64 - s->n : n; memcpy(s->b + s->n, p, k); s->n += k; p += k; n -= k; if (s->n == 64) { sha_blk(s, s->b); s->n = 0; } }
}
static void sha_hex(sha256 *s, char out[65])
{
	uint64_t bits = s->len * 8; uint8_t pad = 0x80, z = 0;
	sha_upd(s, &pad, 1); while (s->n != 56) sha_upd(s, &z, 1);
	for (int i = 7; i >= 0; i--) { uint8_t c = (uint8_t)(bits >> (8 * i)); sha_upd(s, &c, 1); }
	for (int i = 0; i < 8; i++) sprintf(out + 8 * i, "%08x", s->h[i]);
}

/* ---- volume I/O: plain image, or LUKS2 data segment through XTS */
typedef struct { int fd; luks_xts *x; uint64_t off; uint32_t sector; uint64_t size; uint8_t *mem; /* image in memory */ } dev_t_;
static long g_reads, g_fail_after = -1;
static int g_dead; /* after the power cut */

static int dev_read(void *ctx, uint64_t off, void *buf, size_t len)
{
	dev_t_ *d = ctx;
	if (g_dead || (g_fail_after >= 0 && g_reads >= g_fail_after))
		return EIO;
	g_reads++;
	if (off > d->size || len > d->size - off)
		return EIO;
	if (d->mem) {
		memcpy(buf, d->mem + off, len);
		return 0;
	}
	if (!d->x)
		return pread(d->fd, buf, len, (off_t)off) == (ssize_t)len ? 0 : EIO;
	/* sector-aligned bounce */
	uint64_t s0 = off / d->sector, s1 = (off + len + d->sector - 1) / d->sector;
	size_t n = (size_t)(s1 - s0) * d->sector;
	uint8_t *tmp = malloc(n);
	if (!tmp) return ENOMEM;
	int r = pread(d->fd, tmp, n, (off_t)(d->off + s0 * d->sector)) == (ssize_t)n ? 0 : EIO;
	if (!r) r = luks_xts_decrypt(d->x, tmp, n, d->sector, s0 * (d->sector / 512));
	if (!r) memcpy(buf, tmp + (off - s0 * d->sector), len);
	free(tmp);
	return r;
}

/* ---- writes, through a simulated volatile drive cache (list of page pieces since the last flush) */
typedef struct { uint64_t off; size_t len; uint8_t *data; } piece;
static piece *PC; static size_t PN, PCAP;
static long g_wops, g_wfail_after = -1, g_crash_at = -1;
static uint64_t g_rng = 1;
static uint32_t rnd(void) { g_rng ^= g_rng << 13; g_rng ^= g_rng >> 7; g_rng ^= g_rng << 17; return (uint32_t)(g_rng >> 16); }

static void to_image(dev_t_ *d, const piece *p)
{
	if (d->mem) {
		memcpy(d->mem + p->off, p->data, p->len);
		return;
	}
	if (!d->x) {
		if (pwrite(d->fd, p->data, p->len, (off_t)p->off) != (ssize_t)p->len) { perror("pwrite"); exit(2); }
		return;
	}
	uint64_t s0 = p->off / d->sector, s1 = (p->off + p->len + d->sector - 1) / d->sector;
	size_t n = (size_t)(s1 - s0) * d->sector;
	uint8_t *t = malloc(n); off_t at = (off_t)(d->off + s0 * d->sector);
	if (pread(d->fd, t, n, at) != (ssize_t)n || luks_xts_decrypt(d->x, t, n, d->sector, s0 * (d->sector / 512))) exit(2);
	memcpy(t + (p->off - s0 * d->sector), p->data, p->len);
	if (luks_xts_encrypt(d->x, t, n, d->sector, s0 * (d->sector / 512)) || pwrite(d->fd, t, n, at) != (ssize_t)n) exit(2);
	free(t);
}
static void drain(dev_t_ *d, int crash)
{
	for (size_t i = 0; i < PN; i++) {
		if (!crash || (rnd() & 1)) to_image(d, &PC[i]);
		free(PC[i].data);
	}
	PN = 0;
	if (crash) g_dead = 1;
}
static int wop(dev_t_ *d)
{
	if (g_dead) return EIO;
	if (g_crash_at >= 0 && g_wops >= g_crash_at) { drain(d, 1); return EIO; }
	if (g_wfail_after >= 0 && g_wops >= g_wfail_after) return EIO;
	g_wops++;
	return 0;
}
static int dev_write(void *ctx, uint64_t off, const void *buf, size_t len)
{
	dev_t_ *d = ctx; const uint8_t *b = buf;
	if (off > d->size || len > d->size - off) { fprintf(stderr, "WRITE OUTSIDE DEVICE\n"); exit(4); }
	while (len) {
		size_t n = 4096 - (size_t)(off % 4096); if (n > len) n = len;
		if (PN == PCAP) { PCAP = PCAP ? PCAP * 2 : 64; PC = realloc(PC, PCAP * sizeof *PC); }
		PC[PN].off = off; PC[PN].len = n; PC[PN].data = malloc(n); memcpy(PC[PN++].data, b, n);
		off += n; b += n; len -= n;
	}
	return wop(d);
}
static int dev_flush(void *ctx)
{
	int r = wop(ctx);
	if (!r) drain(ctx, 0);
	return r;
}
/* Reads see the drive's cache. */
static int dev_read_c(void *ctx, uint64_t off, void *buf, size_t len)
{
	int r = dev_read(ctx, off, buf, len);
	for (size_t i = 0; !r && i < PN; i++) {
		uint64_t a = PC[i].off > off ? PC[i].off : off, e1 = PC[i].off + PC[i].len, e2 = off + len, e = e1 < e2 ? e1 : e2;
		if (a < e) memcpy((uint8_t *)buf + (a - off), PC[i].data + (a - PC[i].off), (size_t)(e - a));
	}
	return r;
}

static void load_luks(dev_t_ *d, const char *keyf, const char *metaf)
{
	uint8_t key[64]; FILE *f = fopen(keyf, "rb"); size_t kl = f ? fread(key, 1, sizeof key, f) : 0; if (f) fclose(f);
	unsigned long long off = 0; unsigned sec = 0; f = fopen(metaf, "r");
	if (!f || fscanf(f, "offset=%llu sector=%u", &off, &sec) != 2) { fprintf(stderr, "bad meta %s\n", metaf); exit(2); }
	fclose(f);
	d->x = luks_xts_new(key, kl); luks_xts_wipe(key, sizeof key);
	if (!d->x) { fprintf(stderr, "bad key %s\n", keyf); exit(2); }
	d->off = off; d->sector = sec;
}

static void open_dev(dev_t_ *d, const char *img, int rw)
{
	d->fd = open(img, rw ? O_RDWR : O_RDONLY);
	if (d->fd < 0) { perror(img); exit(2); }
	struct stat st; fstat(d->fd, &st);
	d->size = (uint64_t)st.st_size - d->off;
	if (d->x) d->size = d->size / d->sector * d->sector;
}

/* ---- manifest */
typedef struct { char *path; char *line; } mline;
static mline *ML; static size_t MN, MC;
static void madd(const char *path, const char *line)
{
	if (MN == MC) { MC = MC ? MC * 2 : 256; ML = realloc(ML, MC * sizeof *ML); }
	ML[MN].path = strdup(path); ML[MN++].line = strdup(line);
}
static int mcmp(const void *a, const void *b) { return strcmp(((const mline *)a)->path, ((const mline *)b)->path); }

typedef struct { char **names; int *types; int n, cap; } list_t;
static int collect(void *ctx, const char *name, size_t nl, const edsext4_stat *st)
{
	list_t *l = ctx;
	if (l->n == l->cap) { l->cap = l->cap ? l->cap * 2 : 16; l->names = realloc(l->names, l->cap * sizeof(char *)); l->types = realloc(l->types, l->cap * sizeof(int)); }
	l->names[l->n] = strndup(name, nl); l->types[l->n++] = st->type;
	return 0;
}

static edsext4_vol *V;
static uint64_t g_max_read; /* corrupted volumes can claim huge (sparse) files: hash at most this */
static int walk_depth;
static int walk(const char *path, const char *mpath)
{
	if (walk_depth > 64) { fprintf(stderr, "ERR too deep (directory loop?) %s\n", path); return ELOOP; }
	list_t l = {0};
	int r = edsext4_list2(V, path, EDSEXT4_LIST_BROKEN_LINKS, collect, &l);
	if (r) { fprintf(stderr, "ERR list %s: %d\n", path, r); return r; }
	for (int i = 0; i < l.n && !r; i++) {
		char p[4096], mp[4096], line[8192];
		snprintf(p, sizeof p, "%s/%s", path, l.names[i]);
		snprintf(mp, sizeof mp, "%s/%s", mpath, l.names[i]);
		if (!strcmp(mp, "./lost+found")) continue;
		if (l.types[i] & EDSEXT4_F_SYMLINK) {
			char t[4096]; int64_t n = edsext4_readlink(V, p, t, sizeof t - 1);
			if (n < 0) { fprintf(stderr, "ERR readlink %s: %d\n", p, (int)-n); r = (int)-n; break; }
			t[n] = 0; snprintf(line, sizeof line, "L %s -> %s", mp, t); madd(mp, line);
		} else if (l.types[i] == EDSEXT4_T_DIR) {
			snprintf(line, sizeof line, "D %s", mp); madd(mp, line);
			walk_depth++;
			r = walk(p, mp);
			walk_depth--;
		} else {
			int err; edsext4_file *f = edsext4_open(V, p, &err);
			if (!f) { fprintf(stderr, "ERR open %s: %d\n", p, err); r = err; break; }
			sha256 s; sha_init(&s); uint64_t pos = 0; static char buf[1 << 16]; int64_t n;
			while (pos < g_max_read && (n = edsext4_pread(f, pos, buf, sizeof buf)) > 0) { sha_upd(&s, buf, (size_t)n); pos += (uint64_t)n; }
			if (pos >= g_max_read) { fprintf(stderr, "ERR file larger than the volume %s\n", p); r = EFBIG; edsext4_close(f); break; }
			edsext4_close(f);
			if (n < 0) { fprintf(stderr, "ERR read %s: %d\n", p, (int)-n); r = (int)-n; break; }
			char hex[65]; sha_hex(&s, hex);
			snprintf(line, sizeof line, "F %" PRIu64 " %s %s", pos, hex, mp); madd(mp, line);
		}
	}
	for (int i = 0; i < l.n; i++) free(l.names[i]);
	free(l.names); free(l.types);
	return r;
}

static int xtscheck(const char *img, const char *keyf, const char *metaf)
{
	dev_t_ d = {0}; load_luks(&d, keyf, metaf); open_dev(&d, img, 0);
	size_t chunk = 1 << 20; uint8_t *c = malloc(chunk), *p = malloc(chunk);
	uint64_t total = d.size, done = 0, nz = 0;
	while (done < total) {
		size_t n = total - done < chunk ? (size_t)(total - done) : chunk;
		if (pread(d.fd, c, n, (off_t)(d.off + done)) != (ssize_t)n) { perror("read"); return 1; }
		memcpy(p, c, n);
		uint64_t iv = done / 512;
		if (luks_xts_decrypt(d.x, p, n, d.sector, iv)) return 1;
		for (size_t i = 0; i < n; i++) if (p[i]) { nz++; break; }
		if (luks_xts_encrypt(d.x, p, n, d.sector, iv)) return 1;
		if (memcmp(p, c, n)) { printf("MISMATCH near data offset %" PRIu64 "\n", done); return 1; }
		done += n;
	}
	printf("xts: %" PRIu64 " bytes (%u-byte sectors) re-encrypt identical; %" PRIu64 " MiB chunks with plaintext data\n", total, d.sector, nz);
	return 0;
}

/* ---- in-process loops (one process start per run would take most of the time) */
static int recover_mem(dev_t_ *d, edsext4_recovery *res)
{
	g_wops = 0; g_dead = 0;
	int r = edsext4_recover(dev_read_c, dev_write, dev_flush, d, d->size, res);
	if (!r && PN) { printf("UNFLUSHED WRITES LEFT\n"); exit(4); }
	while (PN) free(PC[--PN].data);
	return r;
}
/* Mounts and walks; the sorted manifest is left in ML. Returns 0 or an error. */
static int walk_mem(dev_t_ *d)
{
	int r = 0;
	for (size_t k = 0; k < MN; k++) { free(ML[k].path); free(ML[k].line); }
	MN = 0;
	V = edsext4_mount2(dev_read, d, d->size, 0, &r);
	if (!V) return r ? r : EIO;
	walk_depth = 0; r = walk("", "."); edsext4_umount(V);
	qsort(ML, MN, sizeof *ML, mcmp);
	return r;
}
static int same_manifest(const char *want)
{
	for (size_t k = 0; k < MN; k++) {
		size_t n = strlen(ML[k].line);
		if (strncmp(want, ML[k].line, n) || want[n] != '\n') return 0;
		want += n + 1;
	}
	return *want == 0;
}
static uint8_t *slurp(const char *f, size_t *n)
{
	int fd = open(f, O_RDONLY); struct stat st;
	if (fd < 0 || fstat(fd, &st)) { perror(f); exit(2); }
	uint8_t *b = malloc((size_t)st.st_size + 1); size_t got = 0;
	while (got < (size_t)st.st_size) { ssize_t k = read(fd, b + got, (size_t)st.st_size - got); if (k <= 0) { perror(f); exit(2); } got += (size_t)k; }
	close(fd); b[got] = 0; *n = got;
	return b;
}
static int cuttest(const char *img, const char *manifest, const char *mode)
{
	dev_t_ d = {0}; edsext4_recovery res; size_t n, mn; int err = !strcmp(mode, "err");
	uint8_t *orig = slurp(img, &n); char *man = (char *)slurp(manifest, &mn);
	uint8_t *want = malloc(n); memcpy(want, orig, n);
	d.size = n; d.mem = want; g_max_read = n;
	if (recover_mem(&d, &res) || !res.recovered) { printf("plain recover failed\n"); return 1; }
	long S = g_wops, step = S / 25 + 1, runs = 0, wrong = 0;
	d.mem = malloc(n);
	for (long i = 0; i < S; i++) {
		if (i % step && i < S - 8) continue;
		memcpy(d.mem, orig, n); runs++;
		g_rng = (uint64_t)(i * 7 + atoi(mode)) * 0x9E3779B97F4A7C15ull | 1;
		if (err) g_wfail_after = i; else g_crash_at = i;
		int r1 = recover_mem(&d, &res);
		g_wfail_after = g_crash_at = -1; g_dead = 0;
		int r2 = walk_mem(&d), same = !r2 && same_manifest(man);
		int r3 = recover_mem(&d, &res), eq = !r3 && !memcmp(d.mem, want, n);
		if (r1 != EIO || !same || !eq) { if (++wrong <= 3) printf("  cut at %ld: rc=%d walk=%d manifest=%d again=%d identical=%d\n", i, r1, r2, same, r3, eq); }
	}
	printf("%ld interruptions over %ld steps, %ld wrong\n", runs, S, wrong);
	return wrong || !runs;
}
static int ioerrtest(const char *img, long part, long parts)
{
	dev_t_ d = {0}; size_t n; d.mem = slurp(img, &n); d.size = n; g_max_read = n;
	if (walk_mem(&d)) { printf("plain walk failed\n"); return 1; }
	size_t want = MN;
	long R = g_reads, runs = 0, quiet = 0;
	for (long k = part; k < R; k += parts) {
		g_reads = 0; g_fail_after = k; runs++;
		if (!walk_mem(&d)) { if (++quiet <= 5) printf("  read %ld of %ld failed: no error, %zu of %zu entries\n", k, R, MN, want); }
	}
	printf("%ld runs over %ld reads, no crashes, %ld without an error\n", runs, R, quiet);
	return quiet != 0; /* a failed read must be reported */
}

int main(int argc, char **argv)
{
	dev_t_ d = {0}; int flags = 0; int i = 1;
	const char *fa = getenv("EDSEXT4_FAIL_AFTER"); if (fa) g_fail_after = atol(fa);
	for (; i < argc && argv[i][0] == '-'; i++) {
		if (!strcmp(argv[i], "--luks") && i + 2 < argc) { load_luks(&d, argv[i + 1], argv[i + 2]); i += 2; }
		else if (!strcmp(argv[i], "--skip-journal")) flags |= EDSEXT4_SKIP_JOURNAL;
		else { fprintf(stderr, "bad option %s\n", argv[i]); return 2; }
	}
	if (i + 1 >= argc) { fprintf(stderr, "usage: see source\n"); return 2; }
	const char *cmd = argv[i], *img = argv[i + 1];
	if (!strcmp(cmd, "cuttest")) return i + 3 < argc ? cuttest(img, argv[i + 2], argv[i + 3]) : 2;
	if (!strcmp(cmd, "ioerrtest")) return i + 3 < argc ? ioerrtest(img, atol(argv[i + 2]), atol(argv[i + 3])) : ioerrtest(img, 0, 1);
	if (!strcmp(cmd, "xtscheck")) return i + 3 < argc ? xtscheck(img, argv[i + 2], argv[i + 3]) : 2;
	open_dev(&d, img, !strcmp(cmd, "recover"));
	if (!strcmp(cmd, "recover")) {
		edsext4_recovery res;
		int rr = edsext4_recover(dev_read_c, dev_write, dev_flush, &d, d.size, &res);
		if (rr) while (PN) free(PC[--PN].data); /* unflushed: lost */
		else if (PN) { fprintf(stderr, "UNFLUSHED WRITES LEFT\n"); return 4; }
		free(PC);
		printf("result=%d refusal=%d features=%#x/%#x/%#x recovered=%d transactions=%u blocks=%" PRIu64 " ops=%ld\n", rr, res.refusal,
		       res.refused_compat, res.refused_incompat, res.refused_ro_compat, res.recovered, res.journal.transactions, res.journal.blocks, g_wops);
		if (d.x) luks_xts_free(d.x);
		return rr ? 1 : 0;
	}
	g_max_read = d.size;
	int err; V = edsext4_mount2(dev_read, &d, d.size, flags, &err);
	if (!V) { printf("ERR mount %d\n", err); fprintf(stderr, "reads=%ld\n", g_reads); return 1; }
	int r = 0;
	if (!strcmp(cmd, "jinfo")) {
		edsext4_journal_info ji; edsext4_get_journal_info(V, &ji);
		printf("needs_recovery=%d replayed=%d transactions=%u blocks=%" PRIu64 " revoked=%u\n",
		       ji.needed_recovery, ji.replayed, ji.transactions, ji.blocks, ji.revoked);
	} else if (!strcmp(cmd, "manifest")) {
		r = walk("", ".");
		qsort(ML, MN, sizeof *ML, mcmp);
		for (size_t k = 0; k < MN; k++) puts(ML[k].line);
	} else { fprintf(stderr, "unknown command %s\n", cmd); r = 2; }
	edsext4_umount(V);
	fprintf(stderr, "reads=%ld\n", g_reads);
	return r ? 1 : 0;
}
