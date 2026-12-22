/*
 * EDS ext2/3/4 driver core (read-only), built on lwext4.
 * Copyright (C) 2026 EDS Lite contributors. GPLv2+.
 *
 * Safety model:
 *  - lwext4 is mounted with read_only=true.
 *  - An uncleanly unmounted volume is shown with its journal replayed into an in-memory overlay
 *    below lwext4's block cache (edsext4_journal.c); the device itself is not touched.
 *  - Independently of that, the block device write callback always fails
 *    with EROFS, so no code path in lwext4 can modify the volume.
 *  - lwext4 keeps global state (device + mount-point tables), so every call
 *    into it is serialized by one process-wide mutex.
 *  - The only code that writes is edsext4_recover() (journal replay before a read-write mount),
 *    through its own callback; mounts from this file stay read-only.
 *  - The volume contents are attacker-controlled input (someone can hand you
 *    a crafted container). lwext4 has not been fuzzed by us; see
 *    misc/ext4-fuzz for the harness. Treat untrusted containers accordingly.
 */
#include "edsext4_core.h"

#include <errno.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "ext4.h"
#include "ext4_blockdev.h"
#include <stddef.h>
#include "ext4_fs.h"
#include "ext4_inode.h"
#include "ext4_super.h"
#include "ext4_crc32.h"
#include "edsext4_journal.h"

#define PH_BSIZE 512
#define MAX_VOLS CONFIG_EXT4_MOUNTPOINTS_COUNT
#define MP_LEN 16
#define PATH_MAX_LEN 4096

struct edsext4_vol {
	struct ext4_blockdev bd;
	struct ext4_blockdev_iface iface;
	uint8_t ph_buf[PH_BSIZE];
	edsext4_read_fn rd;
	void *ctx;
	int slot;
	/* journal replay overlay (empty for a clean volume) */
	edsj_geom jg;
	edsj_map jmap;
	uint64_t *jblocks;
	uint8_t *jtmp;
	edsext4_journal_info ji;
	unsigned long io_errors;   /* failed device reads (lwext4 hides some, see edsext4_list2) */
	char dev_name[MP_LEN];
	char mp[MP_LEN];
};

struct edsext4_file {
	edsext4_vol *v;
	ext4_file f;
};

static pthread_mutex_t g_lock = PTHREAD_MUTEX_INITIALIZER;
static edsext4_vol *g_slots[MAX_VOLS];

/* ---- block device ---- */

static int bd_open(struct ext4_blockdev *bdev) { (void)bdev; return EOK; }
static int bd_close(struct ext4_blockdev *bdev) { (void)bdev; return EOK; }

static int bd_bread(struct ext4_blockdev *bdev, void *buf, uint64_t blk_id, uint32_t blk_cnt)
{
	edsext4_vol *v = (edsext4_vol *)bdev->bdif->p_user;
	if (blk_id >= bdev->bdif->ph_bcnt || blk_cnt > bdev->bdif->ph_bcnt - blk_id)
		return EIO;
	uint64_t off = blk_id * PH_BSIZE;
	size_t len = (size_t)blk_cnt * PH_BSIZE;
	if (!v->jmap.n) {
		int r = v->rd(v->ctx, off, buf, len);
		if (r)
			v->io_errors++;
		return r;
	}
	/* Overlay: blocks in the replay map come from the journal, runs of others straight from disk. */
	uint8_t *out = buf;
	uint32_t B = v->jmap.block_size;
	while (len) {
		uint64_t fb = off / B;
		size_t in = (size_t)(off % B), chunk = B - in < len ? B - in : len;
		int r;
		if (edsj_find(&v->jmap, fb)) {
			r = edsj_read_block(&v->jg, &v->jmap, fb, v->jtmp);
			if (r < 0) {
				v->io_errors++;
				return -r;
			}
			memcpy(out, v->jtmp + in, chunk);
		} else {
			uint64_t nfb = fb + 1;
			while (chunk < len && !edsj_find(&v->jmap, nfb)) {
				chunk += B < len - chunk ? B : len - chunk;
				nfb++;
			}
			r = v->rd(v->ctx, off, out, chunk);
			if (r) {
				v->io_errors++;
				return r;
			}
		}
		off += chunk;
		out += chunk;
		len -= chunk;
	}
	return EOK;
}

static int bd_bwrite(struct ext4_blockdev *bdev, const void *buf, uint64_t blk_id, uint32_t blk_cnt)
{
	(void)bdev; (void)buf; (void)blk_id; (void)blk_cnt;
	return EROFS; /* read-only driver: never write */
}

/* ---- helpers ---- */

static int build_path(const edsext4_vol *v, const char *rel, char *out, size_t out_len)
{
	while (*rel == '/')
		rel++;
	int n = snprintf(out, out_len, "%s%s", v->mp, rel);
	if (n < 0 || (size_t)n >= out_len)
		return ENAMETOOLONG;
	/* lwext4 wants directories without a trailing '/', except the mount point itself. */
	size_t l = strlen(out);
	size_t mpl = strlen(v->mp);
	while (l > mpl && out[l - 1] == '/')
		out[--l] = 0;
	return EOK;
}

/* ---- symlink resolution ----
 *
 * lwext4's path lookup does not follow symbolic links. We resolve paths here, component by
 * component, with chroot semantics: the volume root is "/", absolute link targets start from it,
 * and ".." never goes above it. So no link can point outside the volume. Like the kernel, at most
 * MAX_SYMLINKS links are followed per lookup (ELOOP), and ".." after a followed directory link
 * goes to the parent of the link's target. Caller holds g_lock.
 */
#define MAX_SYMLINKS 40

static int resolve_path(const edsext4_vol *v, const char *rel, int follow_last, char *out, size_t out_len)
{
	char pend[PATH_MAX_LEN], full[PATH_MAX_LEN], target[PATH_MAX_LEN], np[PATH_MAX_LEN];
	size_t rl = 0, pos = 0;
	int links = 0, r;
	if (out_len == 0)
		return ENAMETOOLONG;
	out[0] = 0;
	if (strlen(rel) >= sizeof(pend))
		return ENAMETOOLONG;
	strcpy(pend, rel);
	struct ext4_sblock *sb = NULL;
	r = ext4_get_sblock(v->mp, &sb);
	if (r != EOK)
		return r;

	for (;;) {
		while (pend[pos] == '/')
			pos++;
		if (!pend[pos])
			break;
		size_t start = pos;
		while (pend[pos] && pend[pos] != '/')
			pos++;
		size_t clen = pos - start;
		const char *c = pend + start;
		if (clen == 1 && c[0] == '.')
			continue;
		if (clen == 2 && c[0] == '.' && c[1] == '.') {
			while (rl > 0 && out[rl - 1] != '/')
				rl--;
			if (rl > 0)
				rl--;
			out[rl] = 0;
			continue;
		}
		size_t prev = rl;
		if (rl + (rl ? 1 : 0) + clen + 1 > out_len)
			return ENAMETOOLONG;
		if (rl)
			out[rl++] = '/';
		memcpy(out + rl, c, clen);
		rl += clen;
		out[rl] = 0;

		size_t q = pos;
		while (pend[q] == '/')
			q++;
		int last = pend[q] == 0;
		if (last && !follow_last)
			break;

		r = build_path(v, out, full, sizeof(full));
		if (r != EOK)
			return r;
		uint32_t ino = 0;
		struct ext4_inode inode;
		r = ext4_raw_inode_fill(full, &ino, &inode);
		if (r == ENOENT && last)
			break; /* the caller reports the missing final component */
		if (r != EOK)
			return r;
		uint32_t mode = ext4_inode_get_mode(sb, &inode) & 0xF000;
		if (mode == EXT4_INODE_MODE_SOFTLINK) {
			if (++links > MAX_SYMLINKS)
				return ELOOP;
			uint64_t lsz = ext4_inode_get_size(sb, &inode);
			if (lsz == 0)
				return ENOENT;
			if (lsz >= sizeof(target))
				return ENAMETOOLONG;
			size_t n = 0;
			r = ext4_readlink(full, target, (size_t)lsz, &n);
			if (r != EOK)
				return r;
			if (n != lsz || memchr(target, 0, n))
				return EIO;
			target[n] = 0;
			int k = snprintf(np, sizeof(np), "%s/%s", target, pend + pos);
			if (k < 0 || (size_t)k >= sizeof(np))
				return ENAMETOOLONG;
			strcpy(pend, np);
			pos = 0;
			rl = target[0] == '/' ? 0 : prev; /* drop the link itself */
			out[rl] = 0;
			continue;
		}
		if (!last && mode != EXT4_INODE_MODE_DIRECTORY)
			return ENOTDIR;
	}
	return EOK;
}

/* Resolves rel (following all links) and builds the lwext4 path. Caller holds g_lock. */
static int resolved_full_path(const edsext4_vol *v, const char *rel, char *full, size_t full_len)
{
	char res[PATH_MAX_LEN];
	int r = resolve_path(v, rel, 1, res, sizeof(res));
	return r != EOK ? r : build_path(v, res, full, full_len);
}

/* ---- public API ---- */

static struct ext4_fs *vol_fs(const edsext4_vol *v);

#define MAX_JOURNAL_BLOCKS (1u << 22)

/* Caller holds g_lock, volume mounted (without overlay). Loads the replay map if the volume
 * needs recovery. Returns EOK when there is nothing to do. */
static int load_journal(edsext4_vol *v)
{
	struct ext4_fs *fs = vol_fs(v);
	if (!fs)
		return EIO;
	struct ext4_sblock *sb = &fs->sb;
	uint32_t inc = ext4_get32(sb, features_incompatible);
	if (!(inc & EXT4_FINCOM_RECOVER))
		return EOK;
	v->ji.needed_recovery = 1;
	if (!ext4_sb_feature_com(sb, EXT4_FCOM_HAS_JOURNAL))
		return EOK; /* stray flag without a journal: nothing to replay (as Linux) */
	if (inc & EXT4_FINCOM_JOURNAL_DEV)
		return ENOTSUP;
	uint32_t inum = ext4_get32(sb, journal_inode_number);
	if (inum == 0)
		return ENOTSUP; /* external journal */
	uint32_t bs = ext4_sb_get_block_size(sb);
	struct ext4_inode_ref ref;
	int r = ext4_fs_get_inode_ref(fs, inum, &ref);
	if (r != EOK)
		return r;
	uint64_t n = ext4_inode_get_size(sb, ref.inode) / bs;
	if (n < 2 || n > MAX_JOURNAL_BLOCKS) {
		ext4_fs_put_inode_ref(&ref);
		return n < 2 ? EUCLEAN : ENOTSUP;
	}
	v->jblocks = malloc((size_t)n * sizeof(uint64_t));
	if (!v->jblocks) {
		ext4_fs_put_inode_ref(&ref);
		return ENOMEM;
	}
	for (uint64_t i = 0; i < n && r == EOK; i++) {
		ext4_fsblk_t fb = 0;
		r = ext4_fs_get_inode_dblk_idx(&ref, (ext4_lblk_t)i, &fb, false);
		v->jblocks[i] = fb;
	}
	ext4_fs_put_inode_ref(&ref);
	if (r != EOK)
		return r;
	v->jg.rd = v->rd;
	v->jg.ctx = v->ctx;
	v->jg.block_size = bs;
	v->jg.fs_blocks = ext4_sb_get_blocks_cnt(sb);
	if (v->jg.fs_blocks > v->iface.ph_bcnt * PH_BSIZE / bs)
		return EUCLEAN; /* file system larger than the device */
	v->jg.jblocks = v->jblocks;
	v->jg.njblocks = (uint32_t)n;
	r = edsj_load(&v->jg, &v->jmap);
	if (r != EOK)
		return r;
	v->ji.replayed = 1;
	v->ji.transactions = v->jmap.transactions;
	v->ji.blocks = v->jmap.n;
	v->ji.revoked = v->jmap.revoked;
	if (v->jmap.n) {
		v->jtmp = malloc(bs);
		if (!v->jtmp)
			return ENOMEM;
	}
	return EOK;
}

static void free_journal(edsext4_vol *v)
{
	edsj_free(&v->jmap);
	free(v->jblocks);
	free(v->jtmp);
	v->jblocks = NULL;
	v->jtmp = NULL;
}

edsext4_vol *edsext4_mount(edsext4_read_fn rd, void *ctx, uint64_t size_bytes, int *err)
{
	return edsext4_mount2(rd, ctx, size_bytes, 0, err);
}

edsext4_vol *edsext4_mount2(edsext4_read_fn rd, void *ctx, uint64_t size_bytes, int flags, int *err)
{
	*err = EOK;
	if (size_bytes < 2048) {
		*err = EINVAL;
		return NULL;
	}
	edsext4_vol *v = calloc(1, sizeof(*v));
	if (!v) {
		*err = ENOMEM;
		return NULL;
	}
	v->rd = rd;
	v->ctx = ctx;
	v->iface.open = bd_open;
	v->iface.bread = bd_bread;
	v->iface.bwrite = bd_bwrite;
	v->iface.close = bd_close;
	v->iface.ph_bsize = PH_BSIZE;
	v->iface.ph_bcnt = size_bytes / PH_BSIZE;
	v->iface.ph_bbuf = v->ph_buf;
	v->iface.p_user = v;
	v->bd.bdif = &v->iface;
	v->bd.part_offset = 0;
	v->bd.part_size = v->iface.ph_bcnt * PH_BSIZE;

	pthread_mutex_lock(&g_lock);
	int slot = -1;
	for (int i = 0; i < MAX_VOLS; i++)
		if (!g_slots[i]) {
			slot = i;
			break;
		}
	if (slot < 0) {
		pthread_mutex_unlock(&g_lock);
		free(v);
		*err = EMFILE;
		return NULL;
	}
	v->slot = slot;
	snprintf(v->dev_name, sizeof(v->dev_name), "edsdev%d", slot);
	snprintf(v->mp, sizeof(v->mp), "/eds%d/", slot);

	int r = ext4_device_register(&v->bd, v->dev_name);
	if (r == EOK) {
		r = ext4_mount(v->dev_name, v->mp, true);
		int mounted = r == EOK;
		if (r == EOK && !(flags & EDSEXT4_SKIP_JOURNAL)) {
			r = load_journal(v);
			if (r == EOK && v->jmap.n) {
				/* Remount so that nothing read before the replay stays cached. */
				ext4_umount(v->mp);
				r = ext4_mount(v->dev_name, v->mp, true);
				mounted = r == EOK;
			}
		}
		if (r != EOK) {
			if (mounted)
				ext4_umount(v->mp);
			ext4_device_unregister(v->dev_name);
		}
	}
	if (r == EOK)
		g_slots[slot] = v;
	pthread_mutex_unlock(&g_lock);

	if (r != EOK) {
		free_journal(v);
		free(v);
		*err = r;
		return NULL;
	}
	return v;
}

void edsext4_umount(edsext4_vol *v)
{
	if (!v)
		return;
	pthread_mutex_lock(&g_lock);
	ext4_umount(v->mp);
	ext4_device_unregister(v->dev_name);
	g_slots[v->slot] = NULL;
	pthread_mutex_unlock(&g_lock);
	free_journal(v);
	free(v);
}

void edsext4_get_journal_info(edsext4_vol *v, edsext4_journal_info *ji)
{
	*ji = v->ji;
}

/* ---- preparing for writes (journal replay to the device) ---- */

#define COMPAT_ORPHAN_FILE 0x1000u         /* not in lwext4's headers */
#define RO_COMPAT_ORPHAN_PRESENT 0x10000u
#define SB_ORPHAN_FILE_INUM 0x280          /* s_orphan_file_inum */
#define ORPHAN_BLOCK_MAGIC 0x0b10ca04u
#define MAX_ORPHAN_FILE_BLOCKS 8192
#define SB_STATE_VALID 1
#define SB_STATE_ERROR 2

#define RW_COMPAT (EXT4_FCOM_HAS_JOURNAL | EXT4_FCOM_EXT_ATTR | EXT4_FCOM_RESIZE_INODE | \
		   EXT4_FCOM_DIR_INDEX | COMPAT_ORPHAN_FILE)
#define RW_INCOMPAT (EXT4_FINCOM_FILETYPE | EXT4_FINCOM_EXTENTS | EXT4_FINCOM_FLEX_BG | \
		     EXT4_FINCOM_64BIT | EXT4_FINCOM_CSUM_SEED | EXT4_FINCOM_RECOVER)
#define RW_RO_COMPAT (EXT4_FRO_COM_SPARSE_SUPER | EXT4_FRO_COM_LARGE_FILE | EXT4_FRO_COM_HUGE_FILE | \
		      EXT4_FRO_COM_GDT_CSUM | EXT4_FRO_COM_DIR_NLINK | EXT4_FRO_COM_EXTRA_ISIZE | \
		      EXT4_FRO_COM_METADATA_CSUM | RO_COMPAT_ORPHAN_PRESENT)

static uint32_t rd_le32(const uint8_t *p)
{
	return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24;
}

static void wr_le32(uint8_t *p, uint32_t x)
{
	p[0] = (uint8_t)x; p[1] = (uint8_t)(x >> 8); p[2] = (uint8_t)(x >> 16); p[3] = (uint8_t)(x >> 24);
}

/* EOK and *empty = whether the orphan file lists no inodes. Caller holds g_lock, v mounted. */
static int orphan_file_empty(edsext4_vol *v, struct ext4_fs *fs, int *empty)
{
	struct ext4_sblock *sb = &fs->sb;
	uint32_t ino = rd_le32((const uint8_t *)sb + SB_ORPHAN_FILE_INUM);
	uint32_t bs = ext4_sb_get_block_size(sb);
	int csum = ext4_sb_feature_ro_com(sb, EXT4_FRO_COM_METADATA_CSUM);
	struct ext4_inode_ref ref;
	*empty = 0;
	if (ino == 0 || ino > ext4_get32(sb, inodes_count))
		return EUCLEAN;
	int r = ext4_fs_get_inode_ref(fs, ino, &ref);
	if (r != EOK)
		return r;
	uint64_t n = ext4_inode_get_size(sb, ref.inode) / bs;
	uint8_t *buf = malloc(bs);
	if (!buf)
		r = ENOMEM;
	else if (n == 0 || n > MAX_ORPHAN_FILE_BLOCKS)
		r = EUCLEAN;
	uint8_t le[8];
	wr_le32(le, ino);
	uint32_t seed = ext4_crc32c(ext4_sb_csum_seed(sb), le, 4);
	wr_le32(le, ext4_inode_get_generation(ref.inode));
	seed = ext4_crc32c(seed, le, 4);
	int used = 0;
	for (uint64_t i = 0; i < n && r == EOK; i++) {
		ext4_fsblk_t fb = 0;
		r = ext4_fs_get_inode_dblk_idx(&ref, (ext4_lblk_t)i, &fb, false);
		if (r == EOK && (fb == 0 || fb >= ext4_sb_get_blocks_cnt(sb)))
			r = EUCLEAN;
		if (r == EOK) /* through the overlay: the contents after the replay */
			r = bd_bread(&v->bd, buf, fb * (bs / PH_BSIZE), bs / PH_BSIZE);
		if (r != EOK)
			break;
		if (rd_le32(buf + bs - 8) != ORPHAN_BLOCK_MAGIC) {
			r = EUCLEAN;
			break;
		}
		if (csum) {
			wr_le32(le, (uint32_t)fb);
			wr_le32(le + 4, (uint32_t)(fb >> 32));
			uint32_t c = ext4_crc32c(seed, le, 8);
			if (ext4_crc32c(c, buf, bs - 8) != rd_le32(buf + bs - 4)) {
				r = EUCLEAN;
				break;
			}
		}
		for (uint32_t o = 0; o < bs - 8 && !used; o++)
			used = buf[o] != 0;
	}
	free(buf);
	ext4_fs_put_inode_ref(&ref);
	if (r == EOK)
		*empty = !used;
	return r;
}

/* Fills res->refusal from the (replayed) superblock. */
static int check_writable(edsext4_vol *v, edsext4_recovery *res)
{
	struct ext4_fs *fs = vol_fs(v);
	if (!fs)
		return EIO;
	struct ext4_sblock *sb = &fs->sb;
	uint32_t ro = ext4_get32(sb, features_read_only);
	uint16_t state = ext4_get16(sb, state);
	int journal = ext4_sb_feature_com(sb, EXT4_FCOM_HAS_JOURNAL);

	res->refused_compat = ext4_get32(sb, features_compatible) & ~RW_COMPAT;
	res->refused_incompat = ext4_get32(sb, features_incompatible) & ~RW_INCOMPAT;
	res->refused_ro_compat = ro & ~RW_RO_COMPAT;
	if (res->refused_compat || res->refused_incompat || res->refused_ro_compat ||
	    (journal && ext4_get32(sb, journal_inode_number) == 0))
		res->refusal = EDSEXT4_RW_FEATURES;
	else if (ext4_get32(sb, rev_level) == 0 ||
		 ext4_sb_get_blocks_cnt(sb) > v->iface.ph_bcnt * PH_BSIZE / ext4_sb_get_block_size(sb))
		res->refusal = EDSEXT4_RW_GEOMETRY;
	else if ((state & SB_STATE_ERROR) || v->jmap.jerrno || v->jmap.failed_commit)
		res->refusal = EDSEXT4_RW_ERRORS;
	else if (!(state & SB_STATE_VALID) || (v->ji.needed_recovery && !journal))
		res->refusal = EDSEXT4_RW_NOT_CLEAN;
	else if (ext4_get32(sb, last_orphan))
		res->refusal = EDSEXT4_RW_ORPHANS;
	else if (ro & RO_COMPAT_ORPHAN_PRESENT) {
		int empty = 0;
		int r = orphan_file_empty(v, fs, &empty);
		if (r != EOK)
			return r;
		if (!empty)
			res->refusal = EDSEXT4_RW_ORPHANS;
	}
	return EOK;
}

/* Clears "needs recovery" and "orphans present" in the primary superblock on the device. */
static int clear_recovery_flags(edsext4_read_fn rd, edsext4_write_fn wr, void *ctx)
{
	uint8_t b[EXT4_SUPERBLOCK_SIZE];
	struct ext4_sblock *sb = (struct ext4_sblock *)b;
	int r = rd(ctx, EXT4_SUPERBLOCK_OFFSET, b, sizeof(b));
	if (r)
		return r;
	if (!ext4_sb_check(sb)) /* includes the checksum */
		return EUCLEAN;
	uint32_t inc = ext4_get32(sb, features_incompatible), ro = ext4_get32(sb, features_read_only);
	ext4_set32(sb, features_incompatible, inc & ~(uint32_t)EXT4_FINCOM_RECOVER);
	ext4_set32(sb, features_read_only, ro & ~RO_COMPAT_ORPHAN_PRESENT);
	if (ro & EXT4_FRO_COM_METADATA_CSUM)
		wr_le32(b + offsetof(struct ext4_sblock, checksum),
			ext4_crc32c(EXT4_CRC32_INIT, b, offsetof(struct ext4_sblock, checksum)));
	return wr(ctx, EXT4_SUPERBLOCK_OFFSET, b, sizeof(b));
}

int edsext4_recover(edsext4_read_fn rd, edsext4_write_fn wr, edsext4_flush_fn flush, void *ctx,
		    uint64_t size_bytes, edsext4_recovery *res)
{
	int r;
	memset(res, 0, sizeof(*res));
	edsext4_vol *v = edsext4_mount(rd, ctx, size_bytes, &r);
	if (!v)
		return r;
	res->journal = v->ji;
	pthread_mutex_lock(&g_lock);
	struct ext4_fs *fs = vol_fs(v);
	int orphan_flag = fs && ext4_sb_feature_ro_com(&fs->sb, RO_COMPAT_ORPHAN_PRESENT);
	r = check_writable(v, res);
	pthread_mutex_unlock(&g_lock);
	if (r == EOK && res->refusal)
		r = EROFS;
	if (r == EOK && (v->ji.needed_recovery || orphan_flag)) {
		/* Each step is durable before the next one makes it impossible to repeat. lwext4 is not
		 * involved: its (read-only) mount is dropped below without writing. */
		res->recovered = 1;
		if (v->jmap.n) {
			r = edsj_apply(&v->jg, &v->jmap, wr, ctx);
			if (r == EOK)
				r = flush(ctx);
		}
		if (r == EOK && v->jmap.active) {
			r = edsj_mark_empty(&v->jg, &v->jmap, wr, ctx);
			if (r == EOK)
				r = flush(ctx);
		}
		if (r == EOK)
			r = clear_recovery_flags(rd, wr, ctx);
		if (r == EOK)
			r = flush(ctx);
	}
	edsext4_umount(v);
	return r;
}

int64_t edsext4_readlink(edsext4_vol *v, const char *path, char *buf, size_t len)
{
	char res[PATH_MAX_LEN], full[PATH_MAX_LEN];
	pthread_mutex_lock(&g_lock);
	int r = resolve_path(v, path, 0, res, sizeof(res));
	if (r == EOK)
		r = build_path(v, res, full, sizeof(full));
	struct ext4_sblock *sb = NULL;
	struct ext4_inode inode;
	uint32_t ino = 0;
	uint64_t lsz = 0;
	if (r == EOK)
		r = ext4_get_sblock(v->mp, &sb);
	if (r == EOK)
		r = ext4_raw_inode_fill(full, &ino, &inode);
	if (r == EOK && (ext4_inode_get_mode(sb, &inode) & 0xF000) != EXT4_INODE_MODE_SOFTLINK)
		r = EINVAL;
	if (r == EOK) {
		lsz = ext4_inode_get_size(sb, &inode);
		if (lsz >= PATH_MAX_LEN)
			r = ENAMETOOLONG;
	}
	size_t n = 0;
	if (r == EOK && lsz)
		r = ext4_readlink(full, res, (size_t)lsz, &n);
	pthread_mutex_unlock(&g_lock);
	if (r != EOK)
		return -(int64_t)r;
	memcpy(buf, res, n < len ? n : len);
	return (int64_t)n;
}

static int stat_locked(edsext4_vol *v, const char *path, edsext4_stat *st)
{
	char p[PATH_MAX_LEN];
	int r = resolved_full_path(v, path, p, sizeof(p));
	if (r != EOK)
		return r;
	struct ext4_sblock *sb = NULL;
	struct ext4_inode inode;
	uint32_t ino = 0;
	r = ext4_get_sblock(v->mp, &sb);
	if (r == EOK)
		r = ext4_raw_inode_fill(p, &ino, &inode);
	if (r == EOK) {
		uint32_t mode = ext4_inode_get_mode(sb, &inode) & 0xF000;
		st->type = mode == EXT4_INODE_MODE_DIRECTORY ? EDSEXT4_T_DIR
			 : mode == EXT4_INODE_MODE_FILE    ? EDSEXT4_T_FILE
							   : EDSEXT4_T_OTHER;
		st->size = ext4_inode_get_size(sb, &inode);
		st->mtime = (int64_t)ext4_inode_get_modif_time(&inode);
	}
	return r;
}

int edsext4_stat_path(edsext4_vol *v, const char *path, edsext4_stat *st)
{
	pthread_mutex_lock(&g_lock);
	int r = stat_locked(v, path, st);
	pthread_mutex_unlock(&g_lock);
	return r;
}

/* The lwext4 fs behind a mount point (ext4_sblock is embedded in struct ext4_fs). */
static struct ext4_fs *vol_fs(const edsext4_vol *v)
{
	struct ext4_sblock *sb = NULL;
	if (ext4_get_sblock(v->mp, &sb) != EOK || !sb)
		return NULL;
	return (struct ext4_fs *)((char *)sb - offsetof(struct ext4_fs, sb));
}

typedef struct { char *name; uint32_t ino; } dent;

int edsext4_list(edsext4_vol *v, const char *path, edsext4_dirent_cb cb, void *ctx)
{
	return edsext4_list2(v, path, 0, cb, ctx);
}

int edsext4_list2(edsext4_vol *v, const char *path, int flags, edsext4_dirent_cb cb, void *ctx)
{
	char p[PATH_MAX_LEN];
	ext4_dir d;
	dent *ents = NULL;
	size_t n = 0, cap = 0;
	pthread_mutex_lock(&g_lock);
	struct ext4_fs *fs = vol_fs(v);
	int r = fs ? resolved_full_path(v, path, p, sizeof(p)) : EIO;
	if (r == EOK)
		r = ext4_dir_open(&d, p);
	if (r != EOK) {
		pthread_mutex_unlock(&g_lock);
		return r;
	}
	/* Pass 1: names and inode numbers (no other lookups while the directory is open).
	 * ext4_dir_entry_next() returns NULL both at the end and when a read fails: without the
	 * error count a failing drive would show a partial or empty directory. */
	unsigned long io0 = v->io_errors;
	const ext4_direntry *de;
	while ((de = ext4_dir_entry_next(&d)) != NULL) {
		size_t nl = de->name_length;
		if ((nl == 1 && de->name[0] == '.') ||
		    (nl == 2 && de->name[0] == '.' && de->name[1] == '.'))
			continue;
		if (n == cap) {
			size_t nc = cap ? cap * 2 : 64;
			dent *ne = realloc(ents, nc * sizeof(dent));
			if (!ne) { r = ENOMEM; break; }
			ents = ne;
			cap = nc;
		}
		char *nm = malloc(nl + 1);
		if (!nm) { r = ENOMEM; break; }
		memcpy(nm, de->name, nl);
		nm[nl] = 0;
		ents[n].name = nm;
		ents[n].ino = de->inode;
		n++;
	}
	ext4_dir_close(&d);
	if (r == EOK && v->io_errors != io0)
		r = EIO;

	/* Pass 2: type/size/mtime straight from each inode (one inode read, no path lookups).
	 * Symlinks are followed (typed as their target | EDSEXT4_F_SYMLINK); broken links,
	 * loops and special files are left out. */
	for (size_t i = 0; i < n; i++) {
		if (r == 0) {
			struct ext4_inode_ref ref;
			int gr = ext4_fs_get_inode_ref(fs, ents[i].ino, &ref);
			if (gr != EOK)
				r = gr; /* I/O error (e.g. drive unplugged): stop, don't grind through the rest */
			else {
				uint32_t mode = ext4_inode_get_mode(&fs->sb, ref.inode) & 0xF000;
				edsext4_stat st;
				st.type = mode == EXT4_INODE_MODE_DIRECTORY ? EDSEXT4_T_DIR
					: mode == EXT4_INODE_MODE_FILE ? EDSEXT4_T_FILE : EDSEXT4_T_OTHER;
				st.size = ext4_inode_get_size(&fs->sb, ref.inode);
				st.mtime = (int64_t)ext4_inode_get_modif_time(ref.inode);
				ext4_fs_put_inode_ref(&ref);
				if (mode == EXT4_INODE_MODE_SOFTLINK) {
					char lp[PATH_MAX_LEN];
					int k = snprintf(lp, sizeof(lp), "%s/%s", path, ents[i].name);
					edsext4_stat own = st;
					int sr = k > 0 && (size_t)k < sizeof(lp) ? stat_locked(v, lp, &st) : ENAMETOOLONG;
					if (sr == EOK && st.type != EDSEXT4_T_OTHER) {
						st.type |= EDSEXT4_F_SYMLINK;
						r = cb(ctx, ents[i].name, strlen(ents[i].name), &st);
					} else if (sr == EIO) {
						r = EIO; /* the device failed, the link is not "broken" */
					} else if (flags & EDSEXT4_LIST_BROKEN_LINKS) {
						own.type = EDSEXT4_T_OTHER | EDSEXT4_F_SYMLINK;
						r = cb(ctx, ents[i].name, strlen(ents[i].name), &own);
					}
				} else if (st.type != EDSEXT4_T_OTHER)
					r = cb(ctx, ents[i].name, strlen(ents[i].name), &st);
			}
		}
		free(ents[i].name);
	}
	free(ents);
	pthread_mutex_unlock(&g_lock);
	return r;
}

edsext4_file *edsext4_open(edsext4_vol *v, const char *path, int *err)
{
	char p[PATH_MAX_LEN];
	edsext4_file *f = calloc(1, sizeof(*f));
	if (!f) {
		*err = ENOMEM;
		return NULL;
	}
	f->v = v;
	pthread_mutex_lock(&g_lock);
	*err = resolved_full_path(v, path, p, sizeof(p));
	if (*err == EOK)
		*err = ext4_fopen2(&f->f, p, O_RDONLY);
	pthread_mutex_unlock(&g_lock);
	if (*err != EOK) {
		free(f);
		return NULL;
	}
	return f;
}

int64_t edsext4_pread(edsext4_file *f, uint64_t pos, void *buf, size_t len)
{
	size_t rc = 0;
	pthread_mutex_lock(&g_lock);
	uint64_t sz = ext4_fsize(&f->f);
	int r = EOK;
	if (pos < sz) {
		if (len > sz - pos)
			len = (size_t)(sz - pos);
		r = ext4_fseek(&f->f, (int64_t)pos, SEEK_SET);
		if (r == EOK)
			r = ext4_fread(&f->f, buf, len, &rc);
	}
	pthread_mutex_unlock(&g_lock);
	return r == EOK ? (int64_t)rc : -(int64_t)r;
}

uint64_t edsext4_fsize(edsext4_file *f)
{
	pthread_mutex_lock(&g_lock);
	uint64_t s = ext4_fsize(&f->f);
	pthread_mutex_unlock(&g_lock);
	return s;
}

void edsext4_close(edsext4_file *f)
{
	if (!f)
		return;
	pthread_mutex_lock(&g_lock);
	ext4_fclose(&f->f);
	pthread_mutex_unlock(&g_lock);
	free(f);
}

int edsext4_space(edsext4_vol *v, uint64_t *total, uint64_t *free_bytes)
{
	struct ext4_mount_stats s;
	pthread_mutex_lock(&g_lock);
	int r = ext4_mount_point_stats(v->mp, &s);
	pthread_mutex_unlock(&g_lock);
	if (r == EOK) {
		*total = s.blocks_count * (uint64_t)s.block_size;
		*free_bytes = s.free_blocks_count * (uint64_t)s.block_size;
	}
	return r;
}
