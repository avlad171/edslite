/*
 * EDS ext3/ext4 journal (jbd2) replay.
 * Copyright (C) 2026 EDS Lite contributors. GPLv2+.
 *
 * A volume that was not unmounted cleanly (unplugged, crashed) has committed transactions in its
 * journal that may not have reached their home locations yet. Linux replays them on mount; until
 * that happens the file system on disk is stale and possibly inconsistent.
 *
 * edsj_load() scans the journal like the kernel's recovery (scan / revoke / replay passes) and
 * produces a replay map: for each file system block, the journal block that holds its newest
 * committed contents. The map can then be
 *   - used as an in-memory overlay (read-only mount: the device is never written), or
 *   - applied to the device (read-write mount), followed by edsj_mark_empty().
 *
 * The journal is attacker-controlled input like the rest of the volume: every field is checked,
 * every loop is bounded by the journal length, and replay targets must lie inside the file system.
 * Anything this code does not understand makes it refuse (error) rather than guess.
 */
#ifndef EDSEXT4_JOURNAL_H
#define EDSEXT4_JOURNAL_H

#include <stdint.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Reads/writes exactly len bytes at byte offset off. Return 0 or errno. */
typedef int (*edsj_read_fn)(void *ctx, uint64_t off, void *buf, size_t len);
typedef int (*edsj_write_fn)(void *ctx, uint64_t off, const void *buf, size_t len);

typedef struct {
	uint64_t fs_block;   /* home location */
	uint64_t log_block;  /* fs block (device address) holding the logged copy */
	uint32_t escaped;    /* first 4 bytes were escaped in the log: restore the jbd2 magic */
} edsj_entry;

typedef struct {
	uint32_t block_size;
	edsj_entry *e;       /* sorted by fs_block, unique */
	size_t n;
	/* statistics / diagnostics */
	uint32_t first_tid, end_tid;   /* transactions [first_tid, end_tid) were replayed */
	uint32_t transactions, revoked, log_blocks_scanned;
	/* for edsj_mark_empty */
	uint64_t jsb_block;            /* device block of the journal superblock */
	int active;                    /* s_start != 0: the log is not marked empty */
	int failed_commit;             /* the log ends in a commit block with a bad checksum: Linux refuses
	                                * to mount such a volume read-write (e2fsck needed) */
	uint32_t jerrno;               /* s_errno: the kernel aborted this journal after an error */
} edsj_map;

/* Journal geometry, from the ext4 superblock and the journal inode. */
typedef struct {
	edsj_read_fn rd;
	void *ctx;
	uint32_t block_size;      /* file system block size */
	uint64_t fs_blocks;       /* file system block count: replay targets must be below this */
	const uint64_t *jblocks;  /* journal logical block -> device block, njblocks entries */
	uint32_t njblocks;
} edsj_geom;

#include <errno.h>
#ifndef EUCLEAN
#define EUCLEAN 117    /* "structure needs cleaning" (Linux value; macOS lacks it) */
#endif

/* Scans the journal. On success *map holds the replay map (possibly empty: clean journal).
 * Errors: EIO (read error), EUCLEAN (journal corrupt / checksum failure inside the committed
 * log), ENOTSUP (feature this code can't replay, e.g. fast commits, external journal), ENOMEM. */
int edsj_load(const edsj_geom *g, edsj_map *map);

/* Reads fs block blk (block_size bytes) as it is after replay, into buf. Returns 1 if the block
 * is in the map (buf filled), 0 if not (buf untouched), or -errno. */
int edsj_read_block(const edsj_geom *g, const edsj_map *map, uint64_t blk, void *buf);

/* Looks a block up. Returns the entry or NULL. */
const edsj_entry *edsj_find(const edsj_map *map, uint64_t blk);

/* Read-write recovery: writes every mapped block to its home location (in fs_block order).
 * The caller must make it durable (flush) before calling edsj_mark_empty. */
int edsj_apply(const edsj_geom *g, const edsj_map *map, edsj_write_fn wr, void *wctx);

/* Marks the journal empty (s_start = 0, s_sequence = end_tid), like jbd2 after recovery.
 * Only call after edsj_apply succeeded and was flushed. */
int edsj_mark_empty(const edsj_geom *g, const edsj_map *map, edsj_write_fn wr, void *wctx);

void edsj_free(edsj_map *map);

#ifdef __cplusplus
}
#endif
#endif
