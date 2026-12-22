/*
 * EDS ext3/ext4 journal (jbd2) replay. See edsext4_journal.h.
 * Copyright (C) 2026 EDS Lite contributors. GPLv2+.
 *
 * Follows fs/jbd2/recovery.c (Linux 6.x): three passes over the log starting at s_start with
 * transaction s_sequence. SCAN finds the end of the valid log (last transaction with a valid
 * commit block), REVOKE collects revoke records, REPLAY maps every logged block that was not
 * revoked by a later (or the same) transaction. Checksums: v1 (compat crc32 in the commit
 * block), v2/v3 (crc32c of descriptor, revoke and commit blocks, and per-block tags).
 *
 * Not supported (refused with ENOTSUP when the journal needs recovery): fast commits, external
 * / shared journals. Not done here: orphan inode processing (the caller decides).
 */
#include "edsext4_journal.h"

#include <errno.h>
#include <stdlib.h>
#include <string.h>

#include "ext4_crc32.h"

#define JBD2_MAGIC 0xC03B3998U
#define JT_DESCRIPTOR 1
#define JT_COMMIT 2
#define JT_SB_V1 3
#define JT_SB_V2 4
#define JT_REVOKE 5

#define JF_COMPAT_CHECKSUM 0x1
#define JF_INCOMPAT_REVOKE 0x1
#define JF_INCOMPAT_64BIT 0x2
#define JF_INCOMPAT_ASYNC_COMMIT 0x4
#define JF_INCOMPAT_CSUM_V2 0x8
#define JF_INCOMPAT_CSUM_V3 0x10
#define JF_INCOMPAT_FAST_COMMIT 0x20
#define JF_INCOMPAT_KNOWN (JF_INCOMPAT_REVOKE | JF_INCOMPAT_64BIT | JF_INCOMPAT_ASYNC_COMMIT | \
			   JF_INCOMPAT_CSUM_V2 | JF_INCOMPAT_CSUM_V3)

#define TAG_ESCAPE 1
#define TAG_SAME_UUID 2
#define TAG_LAST 8

#define JSB_SIZE 1024
#define CRC32_CHKSUM 1

enum { PASS_SCAN, PASS_REVOKE, PASS_REPLAY };

static uint32_t be32(const uint8_t *p) { return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3]; }
static uint16_t be16(const uint8_t *p) { return (uint16_t)(p[0] << 8 | p[1]); }
static uint64_t be64(const uint8_t *p) { return (uint64_t)be32(p) << 32 | be32(p + 4); }
static void put_be32(uint8_t *p, uint32_t v) { p[0] = (uint8_t)(v >> 24); p[1] = (uint8_t)(v >> 16); p[2] = (uint8_t)(v >> 8); p[3] = (uint8_t)v; }
static int tid_gt(uint32_t x, uint32_t y) { return (int32_t)(x - y) > 0; }
static int tid_geq(uint32_t x, uint32_t y) { return (int32_t)(x - y) >= 0; }

/* crc32 big-endian (jbd2 v1 commit checksum), no pre/post inversion. Only used by old journals. */
static uint32_t crc32_be(uint32_t crc, const uint8_t *p, size_t n)
{
	while (n--) {
		crc ^= (uint32_t)*p++ << 24;
		for (int i = 0; i < 8; i++)
			crc = (crc << 1) ^ ((crc & 0x80000000U) ? 0x04C11DB7U : 0);
	}
	return crc;
}

typedef struct { uint64_t blk; uint32_t tid; } revoke_rec;

typedef struct {
	const edsj_geom *g;
	uint32_t bs;
	uint32_t first, maxlen, start, sequence;
	uint32_t compat, incompat;
	int csum;          /* 0, 2 or 3 */
	uint32_t seed;     /* crc32c(~0, journal uuid) */
	int tag_bytes;
	uint8_t *buf, *dbuf;
	uint64_t *jsorted;   /* the journal's own blocks, sorted: never a replay target */
	/* scan result */
	uint32_t end_tid;
	int failed_commit;
	/* revokes */
	revoke_rec *rv;
	size_t nrv, caprv;
	/* replay (log order) */
	edsj_entry *ent;
	size_t nent, capent;
	uint32_t revoked, scanned;
} jstate;

static uint32_t wrap(const jstate *s, uint32_t lb)
{
	return lb >= s->maxlen ? lb - (s->maxlen - s->first) : lb;
}

static int read_log(const jstate *s, uint32_t lb, uint8_t *buf)
{
	if (lb >= s->maxlen)
		return EUCLEAN;
	return s->g->rd(s->g->ctx, s->g->jblocks[lb] * (uint64_t)s->bs, buf, s->bs);
}

/* v2/v3 checksum of a descriptor or revoke block: tail (last 4 bytes) over the whole block. */
static int block_tail_ok(const jstate *s, uint8_t *b)
{
	uint32_t want = be32(b + s->bs - 4);
	put_be32(b + s->bs - 4, 0);
	uint32_t got = ext4_crc32c(s->seed, b, s->bs);
	put_be32(b + s->bs - 4, want);
	return got == want;
}

static int commit_csum_ok(const jstate *s, uint8_t *b)
{
	uint32_t want = be32(b + 0x10);
	put_be32(b + 0x10, 0);
	uint32_t got = ext4_crc32c(s->seed, b, s->bs);
	put_be32(b + 0x10, want);
	return got == want;
}

typedef struct { uint64_t blk; uint32_t flags; uint32_t csum; } tag;

/* Parses the tags of a descriptor block. Returns the count (>= 0) or -EUCLEAN. */
static int parse_tags(const jstate *s, const uint8_t *b, tag *out, int max)
{
	const uint8_t *p = b + 12, *end = b + s->bs - (s->csum ? 4 : 0);
	int n = 0;
	while (p + s->tag_bytes <= end) {
		if (n >= max)
			return -EUCLEAN;
		tag t;
		if (s->csum == 3) {
			t.blk = be32(p);
			t.flags = be32(p + 4);
			if (s->incompat & JF_INCOMPAT_64BIT)
				t.blk |= (uint64_t)be32(p + 8) << 32;
			t.csum = be32(p + 12);
		} else {
			t.blk = be32(p);
			t.csum = be16(p + 4);
			t.flags = be16(p + 6);
			if (s->incompat & JF_INCOMPAT_64BIT)
				t.blk |= (uint64_t)be32(p + 8) << 32;
		}
		out[n++] = t;
		p += s->tag_bytes;
		if (!(t.flags & TAG_SAME_UUID))
			p += 16;
		if (t.flags & TAG_LAST)
			break;
	}
	return n;
}

static int tag_csum_ok(const jstate *s, const tag *t, const uint8_t *data, uint32_t tid)
{
	if (!s->csum)
		return 1;
	uint8_t seq[4];
	put_be32(seq, tid);
	uint32_t c = ext4_crc32c(s->seed, seq, 4);
	c = ext4_crc32c(c, data, s->bs);
	return s->csum == 3 ? c == t->csum : (c & 0xFFFF) == t->csum;
}

static int add_revoke(jstate *s, uint64_t blk, uint32_t tid)
{
	if (s->nrv == s->caprv) {
		size_t nc = s->caprv ? s->caprv * 2 : 256;
		revoke_rec *n = realloc(s->rv, nc * sizeof(*n));
		if (!n)
			return ENOMEM;
		s->rv = n;
		s->caprv = nc;
	}
	s->rv[s->nrv].blk = blk;
	s->rv[s->nrv++].tid = tid;
	return 0;
}

static int rv_cmp(const void *a, const void *b)
{
	const revoke_rec *x = a, *y = b;
	return x->blk < y->blk ? -1 : x->blk > y->blk;
}

/* Sorts revokes by block and keeps the newest transaction per block. */
static void finish_revokes(jstate *s)
{
	if (!s->nrv)
		return;
	qsort(s->rv, s->nrv, sizeof(*s->rv), rv_cmp);
	size_t w = 0;
	for (size_t i = 1; i < s->nrv; i++) {
		if (s->rv[i].blk == s->rv[w].blk) {
			if (tid_gt(s->rv[i].tid, s->rv[w].tid))
				s->rv[w].tid = s->rv[i].tid;
		} else
			s->rv[++w] = s->rv[i];
	}
	s->nrv = w + 1;
}

/* A block logged in transaction tid is skipped if a revoke for it exists in tid or later. */
static int is_revoked(const jstate *s, uint64_t blk, uint32_t tid)
{
	size_t lo = 0, hi = s->nrv;
	while (lo < hi) {
		size_t mid = lo + (hi - lo) / 2;
		if (s->rv[mid].blk < blk)
			lo = mid + 1;
		else
			hi = mid;
	}
	return lo < s->nrv && s->rv[lo].blk == blk && !tid_gt(tid, s->rv[lo].tid);
}

static int u64_cmp(const void *a, const void *b)
{
	uint64_t x = *(const uint64_t *)a, y = *(const uint64_t *)b;
	return x < y ? -1 : x > y;
}

static int in_journal(const jstate *s, uint64_t blk)
{
	return bsearch(&blk, s->jsorted, s->g->njblocks, sizeof(uint64_t), u64_cmp) != NULL;
}

static int add_entry(jstate *s, uint64_t fs_blk, uint64_t log_blk, int escaped)
{
	if (s->nent == s->capent) {
		size_t nc = s->capent ? s->capent * 2 : 256;
		edsj_entry *n = realloc(s->ent, nc * sizeof(*n));
		if (!n)
			return ENOMEM;
		s->ent = n;
		s->capent = nc;
	}
	s->ent[s->nent].fs_block = fs_blk;
	s->ent[s->nent].log_block = log_blk;
	s->ent[s->nent++].escaped = (uint32_t)escaped;
	return 0;
}

static int do_pass(jstate *s, int pass)
{
	uint32_t tid = s->sequence, lb = s->start;
	uint32_t limit = s->maxlen - s->first; /* the log can't hold more blocks than this */
	uint32_t scanned = 0;
	int need_check_commit_time = 0;
	uint64_t last_commit_time = 0;
	uint32_t crc = 0xFFFFFFFFU;
	int v1 = !s->csum && (s->compat & JF_COMPAT_CHECKSUM);
	int max_tags = (int)(s->bs / 8) + 1;
	tag *tags = malloc((size_t)max_tags * sizeof(tag));
	int r = 0;
	if (!tags)
		return ENOMEM;
	int end_found = 0;

	while (scanned < limit) {
		if (pass != PASS_SCAN && tid_geq(tid, s->end_tid))
			break;
		r = read_log(s, lb, s->buf);
		if (r)
			goto out;
		lb = wrap(s, lb + 1);
		scanned++;
		if (be32(s->buf) != JBD2_MAGIC || be32(s->buf + 8) != tid)
			break; /* end of log */
		uint32_t type = be32(s->buf + 4);

		if (type == JT_DESCRIPTOR) {
			int bad = s->csum && !block_tail_ok(s, s->buf);
			if (bad) {
				if (pass != PASS_SCAN) { r = EUCLEAN; goto out; }
				need_check_commit_time = 1; /* stale block from an older log, or corruption */
			}
			int nt = parse_tags(s, s->buf, tags, max_tags);
			if (nt < 0) {
				if (pass != PASS_SCAN || !bad) { r = EUCLEAN; goto out; }
				nt = 0;
			}
			if (v1 && pass == PASS_SCAN && !need_check_commit_time)
				crc = crc32_be(crc, s->buf, s->bs);
			for (int i = 0; i < nt; i++) {
				if (scanned >= limit) { r = EUCLEAN; goto out; }
				uint32_t dlb = lb;
				lb = wrap(s, lb + 1);
				scanned++;
				if (pass == PASS_SCAN) {
					if (v1 && !need_check_commit_time) {
						r = read_log(s, dlb, s->dbuf);
						if (r) goto out;
						crc = crc32_be(crc, s->dbuf, s->bs);
					}
				} else if (pass == PASS_REPLAY) {
					if (is_revoked(s, tags[i].blk, tid)) {
						s->revoked++;
						continue;
					}
					/* Outside the file system, or into the journal itself (never legitimate; Linux
					 * would overwrite log blocks it still has to replay). */
					if (tags[i].blk >= s->g->fs_blocks || in_journal(s, tags[i].blk)) { r = EUCLEAN; goto out; }
					if (s->csum) {
						r = read_log(s, dlb, s->dbuf);
						if (r) goto out;
						if (!tag_csum_ok(s, &tags[i], s->dbuf, tid)) { r = EUCLEAN; goto out; }
					}
					r = add_entry(s, tags[i].blk, s->g->jblocks[dlb], (tags[i].flags & TAG_ESCAPE) != 0);
					if (r) goto out;
				}
			}
			continue;
		}

		if (type == JT_COMMIT) {
			if (pass == PASS_SCAN) {
				uint64_t commit_time = be64(s->buf + 0x30);
				if (need_check_commit_time) {
					/* A bad descriptor/revoke block followed by a commit that is newer than the
					 * last one: corruption inside the log. Older: leftovers of a previous log. */
					if (commit_time >= last_commit_time) { r = EUCLEAN; goto out; }
					break;
				}
				int ok = 1;
				if (s->csum)
					ok = commit_csum_ok(s, s->buf);
				else if (v1) {
					/* Like Linux: either the right checksum, or none at all (all fields 0). */
					uint8_t ctype = s->buf[12], csize = s->buf[13];
					uint32_t found = be32(s->buf + 0x10);
					ok = (ctype == CRC32_CHKSUM && csize == 4 && found == crc) ||
					     (ctype == 0 && csize == 0 && found == 0);
				}
				crc = 0xFFFFFFFFU;
				if (!ok) {
					/* This transaction is not complete: the log ends before it. */
					s->end_tid = tid;
					s->failed_commit = 1;
					end_found = 1;
					break;
				}
				last_commit_time = commit_time;
			}
			tid++;
			continue;
		}

		if (type == JT_REVOKE) {
			int bad = s->csum && !block_tail_ok(s, s->buf);
			if (bad && pass == PASS_SCAN)
				need_check_commit_time = 1;
			if (bad && pass == PASS_REVOKE) { r = EUCLEAN; goto out; }
			uint32_t count = be32(s->buf + 12), rlen = (s->incompat & JF_INCOMPAT_64BIT) ? 8 : 4;
			if (count < 16 || count > s->bs - (s->csum ? 4u : 0u)) {
				if (!bad) { r = EUCLEAN; goto out; }
				continue;
			}
			if (pass == PASS_REVOKE) {
				for (uint32_t off = 16; off + rlen <= count; off += rlen) {
					uint64_t blk = rlen == 8 ? be64(s->buf + off) : be32(s->buf + off);
					r = add_revoke(s, blk, tid);
					if (r) goto out;
				}
			}
			continue;
		}
		break; /* unknown block type (or a superblock): end of log */
	}
	if (pass == PASS_SCAN) {
		if (!end_found)
			s->end_tid = tid;
		s->scanned = scanned;
	}
out:
	free(tags);
	return r;
}

static int ent_cmp(const void *a, const void *b)
{
	const edsj_entry *x = a, *y = b;
	return x->fs_block < y->fs_block ? -1 : x->fs_block > y->fs_block;
}

/* Stable "last wins" dedup: entries were added in log order; mergesort-free version: tag each with
 * its index in the log, sort by (block, index), keep the last of each run. */
typedef struct { edsj_entry e; size_t idx; } ient;
static int ient_cmp(const void *a, const void *b)
{
	const ient *x = a, *y = b;
	int c = ent_cmp(&x->e, &y->e);
	return c ? c : (x->idx < y->idx ? -1 : x->idx > y->idx);
}

static int finish_entries(jstate *s, edsj_map *map)
{
	if (!s->nent)
		return 0;
	ient *t = malloc(s->nent * sizeof(*t));
	if (!t)
		return ENOMEM;
	for (size_t i = 0; i < s->nent; i++) {
		t[i].e = s->ent[i];
		t[i].idx = i;
	}
	qsort(t, s->nent, sizeof(*t), ient_cmp);
	size_t w = 0;
	for (size_t i = 0; i < s->nent; i++) {
		if (i + 1 < s->nent && t[i + 1].e.fs_block == t[i].e.fs_block)
			continue;
		s->ent[w++] = t[i].e;
	}
	free(t);
	map->e = s->ent;
	map->n = w;
	s->ent = NULL;
	return 0;
}

int edsj_load(const edsj_geom *g, edsj_map *map)
{
	memset(map, 0, sizeof(*map));
	if (g->block_size < 1024 || g->block_size > 65536 || (g->block_size & (g->block_size - 1)))
		return EINVAL;
	map->block_size = g->block_size;
	if (g->njblocks < 2)
		return EUCLEAN;
	for (uint32_t i = 0; i < g->njblocks; i++)
		if (g->jblocks[i] == 0 || g->jblocks[i] >= g->fs_blocks)
			return EUCLEAN; /* hole or out of range in the journal inode */

	jstate s;
	memset(&s, 0, sizeof(s));
	s.g = g;
	s.bs = g->block_size;
	s.buf = malloc(s.bs);
	s.dbuf = malloc(s.bs);
	int r = (s.buf && s.dbuf) ? 0 : ENOMEM;
	if (!r)
		r = g->rd(g->ctx, g->jblocks[0] * (uint64_t)s.bs, s.buf, s.bs);
	if (r)
		goto out;
	map->jsb_block = g->jblocks[0];

	const uint8_t *b = s.buf;
	uint32_t type = be32(b + 4);
	if (be32(b) != JBD2_MAGIC || (type != JT_SB_V1 && type != JT_SB_V2)) { r = EUCLEAN; goto out; }
	if (be32(b + 0xC) != s.bs) { r = EUCLEAN; goto out; }
	s.maxlen = be32(b + 0x10);
	s.first = be32(b + 0x14);
	s.sequence = be32(b + 0x18);
	s.start = be32(b + 0x1C);
	if (s.maxlen > g->njblocks || s.first < 1 || s.first >= s.maxlen) { r = EUCLEAN; goto out; }
	map->first_tid = map->end_tid = s.sequence;
	map->jerrno = be32(b + 0x20);
	map->active = s.start != 0;
	if (s.start == 0)
		goto out; /* clean */
	if (s.start < s.first || s.start >= s.maxlen) { r = EUCLEAN; goto out; }
	if (type == JT_SB_V2) {
		s.compat = be32(b + 0x24);
		s.incompat = be32(b + 0x28);
		if (s.incompat & ~JF_INCOMPAT_KNOWN) { r = ENOTSUP; goto out; } /* incl. fast commits */
		if (be32(b + 0x2C)) { r = ENOTSUP; goto out; } /* no ro_compat features exist: refuse (as jbd2) */
		if (be32(b + 0x40) > 1) { r = ENOTSUP; goto out; }               /* shared journal */
		if ((s.incompat & JF_INCOMPAT_CSUM_V2) && (s.incompat & JF_INCOMPAT_CSUM_V3)) { r = EUCLEAN; goto out; }
		s.csum = (s.incompat & JF_INCOMPAT_CSUM_V3) ? 3 : (s.incompat & JF_INCOMPAT_CSUM_V2) ? 2 : 0;
		if (s.csum) {
			if (b[0x50] != 4) { r = EUCLEAN; goto out; } /* checksum type must be crc32c */
			uint32_t want = be32(b + 0xFC);
			put_be32(s.buf + 0xFC, 0);
			uint32_t got = ext4_crc32c(0xFFFFFFFFU, s.buf, JSB_SIZE);
			put_be32(s.buf + 0xFC, want);
			if (got != want) { r = EUCLEAN; goto out; }
			s.seed = ext4_crc32c(0xFFFFFFFFU, b + 0x30, 16);
		}
	}
	if (s.csum == 3)
		s.tag_bytes = 16;
	else {
		s.tag_bytes = 12 + (s.csum == 2 ? 2 : 0);
		if (!(s.incompat & JF_INCOMPAT_64BIT))
			s.tag_bytes -= 4;
	}

	s.jsorted = malloc((size_t)g->njblocks * sizeof(uint64_t));
	if (!s.jsorted) { r = ENOMEM; goto out; }
	memcpy(s.jsorted, g->jblocks, (size_t)g->njblocks * sizeof(uint64_t));
	qsort(s.jsorted, g->njblocks, sizeof(uint64_t), u64_cmp);

	r = do_pass(&s, PASS_SCAN);
	if (!r)
		r = do_pass(&s, PASS_REVOKE);
	if (!r) {
		finish_revokes(&s);
		r = do_pass(&s, PASS_REPLAY);
	}
	if (!r)
		r = finish_entries(&s, map);
	if (!r) {
		map->end_tid = s.end_tid;
		map->failed_commit = s.failed_commit;
		map->transactions = s.end_tid - s.sequence;
		map->revoked = s.revoked;
		map->log_blocks_scanned = s.scanned;
	}
out:
	free(s.buf);
	free(s.dbuf);
	free(s.rv);
	free(s.ent);
	free(s.jsorted);
	if (r)
		edsj_free(map);
	return r;
}

const edsj_entry *edsj_find(const edsj_map *map, uint64_t blk)
{
	size_t lo = 0, hi = map->n;
	while (lo < hi) {
		size_t mid = lo + (hi - lo) / 2;
		if (map->e[mid].fs_block < blk)
			lo = mid + 1;
		else
			hi = mid;
	}
	return lo < map->n && map->e[lo].fs_block == blk ? &map->e[lo] : NULL;
}

static int read_entry(const edsj_geom *g, const edsj_map *map, const edsj_entry *e, void *buf)
{
	int r = g->rd(g->ctx, e->log_block * (uint64_t)map->block_size, buf, map->block_size);
	if (!r && e->escaped)
		put_be32(buf, JBD2_MAGIC);
	return r;
}

int edsj_read_block(const edsj_geom *g, const edsj_map *map, uint64_t blk, void *buf)
{
	const edsj_entry *e = edsj_find(map, blk);
	if (!e)
		return 0;
	int r = read_entry(g, map, e, buf);
	return r ? -r : 1;
}

int edsj_apply(const edsj_geom *g, const edsj_map *map, edsj_write_fn wr, void *wctx)
{
	uint8_t *buf = malloc(map->block_size);
	if (!buf)
		return ENOMEM;
	int r = 0;
	for (size_t i = 0; i < map->n && !r; i++) {
		r = read_entry(g, map, &map->e[i], buf);
		if (!r)
			r = wr(wctx, map->e[i].fs_block * (uint64_t)map->block_size, buf, map->block_size);
	}
	free(buf);
	return r;
}

int edsj_mark_empty(const edsj_geom *g, const edsj_map *map, edsj_write_fn wr, void *wctx)
{
	uint8_t *b = malloc(map->block_size);
	if (!b)
		return ENOMEM;
	uint64_t off = map->jsb_block * (uint64_t)map->block_size;
	int r = g->rd(g->ctx, off, b, map->block_size);
	if (!r && (be32(b) != JBD2_MAGIC || (be32(b + 4) != JT_SB_V1 && be32(b + 4) != JT_SB_V2)))
		r = EUCLEAN;
	if (!r) {
		put_be32(b + 0x1C, 0);                 /* s_start: empty */
		put_be32(b + 0x18, map->end_tid + 1);  /* s_sequence: past anything left in the log */
		uint32_t inc = be32(b + 4) == JT_SB_V2 ? be32(b + 0x28) : 0;
		if (inc & (JF_INCOMPAT_CSUM_V2 | JF_INCOMPAT_CSUM_V3)) {
			put_be32(b + 0xFC, 0);
			put_be32(b + 0xFC, ext4_crc32c(0xFFFFFFFFU, b, JSB_SIZE));
		}
		r = wr(wctx, off, b, map->block_size);
	}
	free(b);
	return r;
}

void edsj_free(edsj_map *map)
{
	free(map->e);
	map->e = NULL;
	map->n = 0;
}
