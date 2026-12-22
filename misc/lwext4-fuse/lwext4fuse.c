/* lwext4fuse: mounts an ext2/3/4 image or block device through FUSE using only the lwext4 sources
 * in app/src/main/native/lwext4 (the kernel's ext4 driver is not involved). A test tool: its
 * purpose is to find out whether lwext4 corrupts a file system when it does the things it claims
 * to support.
 *
 * Policy: refuse rather than guess.
 *  - Images with features lwext4 does not fully implement are not mounted read-write (--ro or
 *    --check-only still work). See check_features().
 *  - Operations lwext4 can't do (xattrs, fallocate, special rename flags, ...) fail with ENOTSUP.
 *  - Operations lwext4 can't do directly but that have a safe emulation (growing a file with
 *    truncate or by writing past EOF, rename over an existing name) are emulated; growing writes
 *    zeros instead of leaving holes, so it's limited by --max-extend.
 *
 * usage: lwext4fuse [--ro] [--force] [--no-journal] [--writeback] [--sync] [--check-only]
 *                   [--max-extend MiB] <device|image> <mountpoint> [-f] [-d] [-o fuse-options]
 * Single threaded (lwext4 isn't thread safe). Needs libfuse3.
 */
#define FUSE_USE_VERSION 31
#define _GNU_SOURCE
#include <fuse.h>

#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include "ext4.h"
#include "ext4_inode.h"
#include "ext4_super.h"

#ifndef RENAME_NOREPLACE
#define RENAME_NOREPLACE 1
#endif

#define MP "/m"
#define MPSLASH "/m/"
#define DEVNAME "lwdev"
#define PBUF (PATH_MAX + 16)
#define NAME_LIMIT 255

static struct {
	const char *dev;
	int ro, force, no_journal, writeback, sync_io, check_only;
	uint64_t max_extend;
	int fd;
	struct ext4_blockdev bd;
	struct ext4_blockdev_iface iface;
	uint8_t *pbuf;
	struct ext4_sblock *sb;
	int journal_started;
	unsigned long long nread, nwrite;
} G = {.max_extend = 256ull << 20, .fd = -1};

/* ------------------------------------------------------------------ block device */

static int bd_open(struct ext4_blockdev *bd) { (void)bd; return EOK; }
static int bd_close(struct ext4_blockdev *bd) { (void)bd; return EOK; }

static int bd_bread(struct ext4_blockdev *bd, void *buf, uint64_t blk, uint32_t cnt)
{
	(void)bd;
	size_t want = (size_t)cnt * 512, got = 0;
	while (got < want) {
		ssize_t n = pread(G.fd, (char *)buf + got, want - got, (off_t)(blk * 512 + got));
		if (n < 0 && errno == EINTR) continue;
		if (n <= 0) return n < 0 ? errno : EIO;
		got += (size_t)n;
	}
	G.nread++;
	return EOK;
}

static int bd_bwrite(struct ext4_blockdev *bd, const void *buf, uint64_t blk, uint32_t cnt)
{
	(void)bd;
	size_t want = (size_t)cnt * 512, put = 0;
	while (put < want) {
		ssize_t n = pwrite(G.fd, (const char *)buf + put, want - put, (off_t)(blk * 512 + put));
		if (n < 0 && errno == EINTR) continue;
		if (n <= 0) return n < 0 ? errno : EIO;
		put += (size_t)n;
	}
	G.nwrite++;
	return EOK;
}

/* ------------------------------------------------------------------ feature gate */

#define COMPAT_OK (EXT4_FCOM_HAS_JOURNAL | EXT4_FCOM_EXT_ATTR | EXT4_FCOM_RESIZE_INODE | EXT4_FCOM_DIR_INDEX)
#define INCOMPAT_OK (EXT4_FINCOM_FILETYPE | EXT4_FINCOM_EXTENTS | EXT4_FINCOM_FLEX_BG | EXT4_FINCOM_64BIT | \
		     EXT4_FINCOM_CSUM_SEED | EXT4_FINCOM_RECOVER)
#define ROCOMPAT_OK (EXT4_FRO_COM_SPARSE_SUPER | EXT4_FRO_COM_LARGE_FILE | EXT4_FRO_COM_HUGE_FILE | \
		     EXT4_FRO_COM_GDT_CSUM | EXT4_FRO_COM_DIR_NLINK | EXT4_FRO_COM_EXTRA_ISIZE | \
		     EXT4_FRO_COM_METADATA_CSUM)

/* Returns 0 if the file system may be mounted read-write; otherwise prints why and returns -1. */
static int check_features(struct ext4_sblock *sb, int quiet)
{
	uint32_t c = ext4_get32(sb, features_compatible), i = ext4_get32(sb, features_incompatible),
		 r = ext4_get32(sb, features_read_only);
	int bad = 0;
	if (!quiet)
		fprintf(stderr, "lwext4fuse: features compat=%#x incompat=%#x ro_compat=%#x state=%#x\n", c, i, r,
			ext4_get16(sb, state));
	if (c & ~COMPAT_OK) { fprintf(stderr, "lwext4fuse: unsupported compat features %#x\n", c & ~COMPAT_OK); bad = 1; }
	if (i & ~INCOMPAT_OK) { fprintf(stderr, "lwext4fuse: unsupported incompat features %#x\n", i & ~INCOMPAT_OK); bad = 1; }
	if (r & ~ROCOMPAT_OK) { fprintf(stderr, "lwext4fuse: unsupported ro_compat features %#x\n", r & ~ROCOMPAT_OK); bad = 1; }
	if (ext4_get32(sb, last_orphan)) {
		fprintf(stderr, "lwext4fuse: orphan inode list is not empty (lwext4 ignores it): run e2fsck first\n");
		bad = 1;
	}
	if (ext4_get32(sb, rev_level) == 0) { fprintf(stderr, "lwext4fuse: revision 0 file systems are not supported\n"); bad = 1; }
	if (ext4_get32(sb, journal_dev)) { fprintf(stderr, "lwext4fuse: external journal\n"); bad = 1; }
	return bad ? -1 : 0;
}

/* ------------------------------------------------------------------ helpers */

static int mkpath(char *out, const char *p)
{
	/* kernel names are at most 1024 bytes per component; ext4 allows 255 */
	size_t n = strlen(p);
	if (n + sizeof(MP) >= PBUF) return -ENAMETOOLONG;
	const char *c = p;
	while (*c) {
		const char *e = strchr(c + 1, '/');
		size_t len = e ? (size_t)(e - c) - 1 : strlen(c) - 1;
		if (*c == '/' && len > NAME_LIMIT) return -ENAMETOOLONG;
		if (!e) break;
		c = e;
	}
	snprintf(out, PBUF, MP "%s", p);
	return 0;
}
#define PATH(var, p) char var[PBUF]; do { int _r = mkpath(var, p); if (_r) return _r; } while (0)
#define E(r) do { int _e = (r); if (_e != EOK) return -_e; } while (0)

static int fill_stat(const char *lp, struct stat *st)
{
	struct ext4_inode in;
	uint32_t ino;
	int r = ext4_raw_inode_fill(lp, &ino, &in);
	if (r != EOK) return -r;
	memset(st, 0, sizeof *st);
	st->st_ino = ino;
	st->st_mode = ext4_inode_get_mode(G.sb, &in);
	st->st_nlink = ext4_inode_get_links_cnt(&in);
	st->st_uid = ext4_inode_get_uid(&in);
	st->st_gid = ext4_inode_get_gid(&in);
	st->st_size = (off_t)ext4_inode_get_size(G.sb, &in);
	st->st_blocks = (blkcnt_t)ext4_inode_get_blocks_count(G.sb, &in);
	st->st_blksize = ext4_sb_get_block_size(G.sb);
	st->st_atime = ext4_inode_get_access_time(&in);
	st->st_mtime = ext4_inode_get_modif_time(&in);
	st->st_ctime = ext4_inode_get_change_inode_time(&in);
	if (S_ISCHR(st->st_mode) || S_ISBLK(st->st_mode)) st->st_rdev = ext4_inode_get_dev(&in);
	if (S_ISLNK(st->st_mode) && st->st_blocks == 0) st->st_blocks = 0;
	return 0;
}

static int dir_is_empty(const char *lp, int *empty)
{
	ext4_dir d;
	int r = ext4_dir_open(&d, lp);
	if (r != EOK) return r;
	*empty = 1;
	const ext4_direntry *de;
	while ((de = ext4_dir_entry_next(&d))) {
		if (!de->inode) continue;
		if (de->name_length == 1 && de->name[0] == '.') continue;
		if (de->name_length == 2 && de->name[0] == '.' && de->name[1] == '.') continue;
		*empty = 0;
		break;
	}
	ext4_dir_close(&d);
	return EOK;
}

static void own_new(const char *lp, mode_t mode)
{
	const struct fuse_context *cx = fuse_get_context();
	if (mode != (mode_t)-1) ext4_mode_set(lp, mode & 07777);
	ext4_owner_set(lp, cx->uid, cx->gid);
}

/* ------------------------------------------------------------------ file handles */

struct fh { ext4_file f; };

/* ext4_fseek refuses to go past the size cached in the handle, which goes stale when another
 * handle changed the file. Re-read the real size. */
static int sync_size(const char *lp, ext4_file *f, uint64_t *size)
{
	struct stat st;
	int r = fill_stat(lp, &st);
	if (r) return r;
	f->fsize = (uint64_t)st.st_size;
	*size = f->fsize;
	return 0;
}

static int zero_fill(ext4_file *f, uint64_t from, uint64_t to)
{
	static uint8_t zeros[65536];
	int r = ext4_fseek(f, from, SEEK_SET);
	if (r != EOK) return -r;
	while (from < to) {
		size_t n = to - from > sizeof zeros ? sizeof zeros : (size_t)(to - from), w = 0;
		r = ext4_fwrite(f, zeros, n, &w);
		if (r != EOK) return -r;
		if (w != n) return -EIO;
		from += n;
	}
	return 0;
}

/* grow with zeros; on failure cut back to the old size so a failed truncate changes nothing */
static int extend_to(const char *lp, ext4_file *f, uint64_t from, uint64_t to)
{
	if (to - from > G.max_extend) return -EFBIG;
	int r = zero_fill(f, from, to);
	if (r) {
		uint64_t cur;
		if (sync_size(lp, f, &cur) == 0 && cur > from) ext4_ftruncate(f, from);
	}
	return r;
}

static int do_truncate(const char *lp, ext4_file *f, uint64_t size)
{
	uint64_t cur;
	int r = sync_size(lp, f, &cur);
	if (r) return r;
	if (size < cur) E(ext4_ftruncate(f, size));
	else if (size > cur) return extend_to(lp, f, cur, size);
	return 0;
}

/* ------------------------------------------------------------------ operations */

static int op_getattr(const char *p, struct stat *st, struct fuse_file_info *fi)
{
	(void)fi;
	PATH(lp, p);
	return fill_stat(lp, st);
}

static int op_readlink(const char *p, char *buf, size_t size)
{
	PATH(lp, p);
	size_t n = 0;
	if (!size) return -EINVAL;
	E(ext4_readlink(lp, buf, size - 1, &n));
	buf[n] = 0;
	return 0;
}

static int op_mknod(const char *p, mode_t mode, dev_t dev)
{
	PATH(lp, p);
	if (ext4_inode_exist(lp, EXT4_DE_UNKNOWN) == EOK) return -EEXIST;
	switch (mode & S_IFMT) {
	case S_IFREG: {
		ext4_file f;
		E(ext4_fopen2(&f, lp, O_WRONLY | O_CREAT));
		ext4_fclose(&f);
		break;
	}
	case S_IFIFO: E(ext4_mknod(lp, EXT4_DE_FIFO, 0)); break;
	case S_IFSOCK: E(ext4_mknod(lp, EXT4_DE_SOCK, 0)); break;
	case S_IFCHR: E(ext4_mknod(lp, EXT4_DE_CHRDEV, (uint32_t)dev)); break;
	case S_IFBLK: E(ext4_mknod(lp, EXT4_DE_BLKDEV, (uint32_t)dev)); break;
	default: return -EINVAL;
	}
	own_new(lp, mode);
	return 0;
}

static int op_mkdir(const char *p, mode_t mode)
{
	PATH(lp, p);
	E(ext4_dir_mk(lp));
	own_new(lp, mode);
	return 0;
}

static int op_unlink(const char *p)
{
	PATH(lp, p);
	E(ext4_fremove(lp));
	return 0;
}

static int op_rmdir(const char *p)
{
	PATH(lp, p);
	struct stat st;
	int r = fill_stat(lp, &st);
	if (r) return r;
	if (!S_ISDIR(st.st_mode)) return -ENOTDIR;
	int empty;
	E(dir_is_empty(lp, &empty));
	if (!empty) return -ENOTEMPTY;   /* ext4_dir_rm would remove the whole tree */
	E(ext4_dir_rm(lp));
	return 0;
}

static int op_symlink(const char *target, const char *p)
{
	PATH(lp, p);
	if (strlen(target) >= ext4_sb_get_block_size(G.sb)) return -ENAMETOOLONG;
	E(ext4_fsymlink(target, lp));
	own_new(lp, (mode_t)-1);
	return 0;
}

static int op_rename(const char *from, const char *to, unsigned flags)
{
	PATH(lf, from);
	PATH(lt, to);
	if (flags & ~RENAME_NOREPLACE) return -ENOTSUP;   /* RENAME_EXCHANGE, RENAME_WHITEOUT */
	struct stat sf, stt;
	int r = fill_stat(lf, &sf);
	if (r) return r;
	if (!strcmp(from, to)) return 0;
	size_t lenf = strlen(from);
	if (S_ISDIR(sf.st_mode) && !strncmp(to, from, lenf) && to[lenf] == '/') return -EINVAL;
	r = fill_stat(lt, &stt);
	if (r == 0) {
		if (flags & RENAME_NOREPLACE) return -EEXIST;
		if (sf.st_ino == stt.st_ino) return 0;   /* two names of the same file: POSIX says do nothing */
		if (S_ISDIR(sf.st_mode)) {
			if (!S_ISDIR(stt.st_mode)) return -ENOTDIR;
			int empty;
			E(dir_is_empty(lt, &empty));
			if (!empty) return -ENOTEMPTY;
			E(ext4_dir_rm(lt));
		} else {
			if (S_ISDIR(stt.st_mode)) return -EISDIR;
			E(ext4_fremove(lt));
		}
	} else if (r != -ENOENT) {
		return r;
	}
	E(ext4_frename(lf, lt));
	return 0;
}

static int op_link(const char *from, const char *to)
{
	PATH(lf, from);
	PATH(lt, to);
	struct stat st;
	int r = fill_stat(lf, &st);
	if (r) return r;
	if (S_ISDIR(st.st_mode)) return -EPERM;
	if (st.st_nlink >= 65000) return -EMLINK;
	if (ext4_inode_exist(lt, EXT4_DE_UNKNOWN) == EOK) return -EEXIST;
	E(ext4_flink(lf, lt));
	return 0;
}

static int op_chmod(const char *p, mode_t mode, struct fuse_file_info *fi)
{
	(void)fi;
	PATH(lp, p);
	E(ext4_mode_set(lp, mode));
	ext4_ctime_set(lp, (uint32_t)time(NULL));
	return 0;
}

static int op_chown(const char *p, uid_t uid, gid_t gid, struct fuse_file_info *fi)
{
	(void)fi;
	PATH(lp, p);
	uint32_t u, g;
	E(ext4_owner_get(lp, &u, &g));
	if (uid != (uid_t)-1) u = uid;
	if (gid != (gid_t)-1) g = gid;
	E(ext4_owner_set(lp, u, g));
	ext4_ctime_set(lp, (uint32_t)time(NULL));
	return 0;
}

static int op_truncate(const char *p, off_t size, struct fuse_file_info *fi)
{
	PATH(lp, p);
	if (size < 0) return -EINVAL;
	if (fi && fi->fh) return do_truncate(lp, &((struct fh *)fi->fh)->f, (uint64_t)size);
	struct stat st;
	int r = fill_stat(lp, &st);
	if (r) return r;
	if (S_ISDIR(st.st_mode)) return -EISDIR;
	if (!S_ISREG(st.st_mode)) return -EINVAL;
	ext4_file f;
	E(ext4_fopen2(&f, lp, O_RDWR));
	r = do_truncate(lp, &f, (uint64_t)size);
	ext4_fclose(&f);
	if (r == 0) ext4_mtime_set(lp, (uint32_t)time(NULL));
	return r;
}

static int op_open(const char *p, struct fuse_file_info *fi)
{
	PATH(lp, p);
	struct fh *h = calloc(1, sizeof *h);
	if (!h) return -ENOMEM;
	int r = ext4_fopen2(&h->f, lp, fi->flags & O_ACCMODE);
	if (r != EOK) { free(h); return -r; }
	/* libfuse hands O_TRUNC to open() (atomic truncate): the file system has to do it */
	if (fi->flags & O_TRUNC) {
		r = (fi->flags & O_ACCMODE) == O_RDONLY ? 0 : do_truncate(lp, &h->f, 0);
		if (r) { ext4_fclose(&h->f); free(h); return r; }
	}
	fi->fh = (uint64_t)(uintptr_t)h;
	return 0;
}

static int op_create(const char *p, mode_t mode, struct fuse_file_info *fi)
{
	PATH(lp, p);
	int exists = ext4_inode_exist(lp, EXT4_DE_UNKNOWN) == EOK;
	if (exists && (fi->flags & O_EXCL)) return -EEXIST;
	struct fh *h = calloc(1, sizeof *h);
	if (!h) return -ENOMEM;
	int r = ext4_fopen2(&h->f, lp, (fi->flags & O_ACCMODE) | O_CREAT);
	if (r != EOK) { free(h); return -r; }
	if (!exists) own_new(lp, mode);
	else if (fi->flags & O_TRUNC) {
		r = do_truncate(lp, &h->f, 0);
		if (r) { ext4_fclose(&h->f); free(h); return r; }
	}
	fi->fh = (uint64_t)(uintptr_t)h;
	return 0;
}

static int op_read(const char *p, char *buf, size_t size, off_t off, struct fuse_file_info *fi)
{
	PATH(lp, p);
	ext4_file *f = &((struct fh *)fi->fh)->f;
	uint64_t cur;
	int r = sync_size(lp, f, &cur);
	if (r) return r;
	if (off < 0) return -EINVAL;
	if ((uint64_t)off >= cur) return 0;
	if (size > cur - (uint64_t)off) size = (size_t)(cur - (uint64_t)off);
	E(ext4_fseek(f, (uint64_t)off, SEEK_SET));
	size_t got = 0;
	E(ext4_fread(f, buf, size, &got));
	return (int)got;
}

static int op_write(const char *p, const char *buf, size_t size, off_t off, struct fuse_file_info *fi)
{
	PATH(lp, p);
	ext4_file *f = &((struct fh *)fi->fh)->f;
	uint64_t cur;
	int r = sync_size(lp, f, &cur);
	if (r) return r;
	if (off < 0) return -EINVAL;
	if (!size) return 0;
	if ((uint64_t)off > cur) {
		r = extend_to(lp, f, cur, (uint64_t)off);
		if (r) return r;
	}
	E(ext4_fseek(f, (uint64_t)off, SEEK_SET));
	size_t put = 0;
	r = ext4_fwrite(f, buf, size, &put);
	if (r != EOK && put == 0) return -r;
	return (int)put;
}

static int op_statfs(const char *p, struct statvfs *sv)
{
	(void)p;
	struct ext4_mount_stats s;
	E(ext4_mount_point_stats(MPSLASH, &s));
	memset(sv, 0, sizeof *sv);
	sv->f_bsize = sv->f_frsize = s.block_size;
	sv->f_blocks = s.blocks_count;
	sv->f_bfree = sv->f_bavail = s.free_blocks_count;
	sv->f_files = s.inodes_count;
	sv->f_ffree = sv->f_favail = s.free_inodes_count;
	sv->f_namemax = NAME_LIMIT;
	return 0;
}

static int op_flush(const char *p, struct fuse_file_info *fi) { (void)p; (void)fi; return 0; }

static int op_release(const char *p, struct fuse_file_info *fi)
{
	(void)p;
	struct fh *h = (struct fh *)(uintptr_t)fi->fh;
	if (h) { ext4_fclose(&h->f); free(h); }
	return 0;
}

static int op_fsync(const char *p, int datasync, struct fuse_file_info *fi)
{
	(void)p; (void)datasync; (void)fi;
	E(ext4_cache_flush(MPSLASH));
	if (fsync(G.fd) && errno != EINVAL) return -errno;
	return 0;
}

static int op_readdir(const char *p, void *buf, fuse_fill_dir_t fill, off_t off, struct fuse_file_info *fi,
		      enum fuse_readdir_flags fl)
{
	(void)off; (void)fi; (void)fl;
	PATH(lp, p);
	ext4_dir d;
	E(ext4_dir_open(&d, lp));
	const ext4_direntry *de;
	int rc = 0;
	while (!rc && (de = ext4_dir_entry_next(&d))) {
		if (!de->inode) continue;
		char name[NAME_LIMIT + 1];
		memcpy(name, de->name, de->name_length);
		name[de->name_length] = 0;
		struct stat st;
		memset(&st, 0, sizeof st);
		st.st_ino = de->inode;
		switch (de->inode_type) {
		case EXT4_DE_REG_FILE: st.st_mode = S_IFREG; break;
		case EXT4_DE_DIR: st.st_mode = S_IFDIR; break;
		case EXT4_DE_CHRDEV: st.st_mode = S_IFCHR; break;
		case EXT4_DE_BLKDEV: st.st_mode = S_IFBLK; break;
		case EXT4_DE_FIFO: st.st_mode = S_IFIFO; break;
		case EXT4_DE_SOCK: st.st_mode = S_IFSOCK; break;
		case EXT4_DE_SYMLINK: st.st_mode = S_IFLNK; break;
		default: st.st_mode = 0;
		}
		if (fill(buf, name, &st, 0, 0)) rc = -ENOMEM;
	}
	ext4_dir_close(&d);
	return rc;
}

static int op_utimens(const char *p, const struct timespec tv[2], struct fuse_file_info *fi)
{
	(void)fi;
	PATH(lp, p);
	uint32_t now = (uint32_t)time(NULL);
	if (tv[0].tv_nsec != UTIME_OMIT) E(ext4_atime_set(lp, tv[0].tv_nsec == UTIME_NOW ? now : (uint32_t)tv[0].tv_sec));
	if (tv[1].tv_nsec != UTIME_OMIT) E(ext4_mtime_set(lp, tv[1].tv_nsec == UTIME_NOW ? now : (uint32_t)tv[1].tv_sec));
	ext4_ctime_set(lp, now);
	return 0;
}

/* explicit refusals (the libfuse default is ENOSYS; ENOTSUP is what callers expect) */
static int op_setxattr(const char *p, const char *n, const char *v, size_t s, int f) { (void)p; (void)n; (void)v; (void)s; (void)f; return -ENOTSUP; }
static int op_getxattr(const char *p, const char *n, char *v, size_t s) { (void)p; (void)n; (void)v; (void)s; return -ENOTSUP; }
static int op_listxattr(const char *p, char *l, size_t s) { (void)p; (void)l; (void)s; return -ENOTSUP; }
static int op_removexattr(const char *p, const char *n) { (void)p; (void)n; return -ENOTSUP; }
static int op_fallocate(const char *p, int m, off_t o, off_t l, struct fuse_file_info *fi) { (void)p; (void)m; (void)o; (void)l; (void)fi; return -EOPNOTSUPP; }

static void *op_init(struct fuse_conn_info *conn, struct fuse_config *cfg)
{
	(void)conn;
	cfg->use_ino = 1;
	cfg->nullpath_ok = 0;
	cfg->kernel_cache = 0;
	cfg->attr_timeout = 0;     /* the kernel never serves stale sizes */
	cfg->entry_timeout = 0;
	cfg->negative_timeout = 0;
	return NULL;
}

static void shutdown_fs(void)
{
	if (G.fd < 0) return;
	if (G.journal_started) { int r = ext4_journal_stop(MPSLASH); if (r) fprintf(stderr, "lwext4fuse: journal_stop: %s\n", strerror(r)); }
	int r = ext4_cache_flush(MPSLASH);
	if (r) fprintf(stderr, "lwext4fuse: cache flush: %s\n", strerror(r));
	r = ext4_umount(MPSLASH);
	if (r) fprintf(stderr, "lwext4fuse: umount: %s\n", strerror(r));
	ext4_device_unregister(DEVNAME);
	fsync(G.fd);
	close(G.fd);
	G.fd = -1;
	fprintf(stderr, "lwext4fuse: unmounted (%llu block reads, %llu writes)\n", G.nread, G.nwrite);
}

static void op_destroy(void *u) { (void)u; shutdown_fs(); }

static const struct fuse_operations ops = {
	.init = op_init, .destroy = op_destroy, .getattr = op_getattr, .readlink = op_readlink, .mknod = op_mknod,
	.mkdir = op_mkdir, .unlink = op_unlink, .rmdir = op_rmdir, .symlink = op_symlink, .rename = op_rename,
	.link = op_link, .chmod = op_chmod, .chown = op_chown, .truncate = op_truncate, .open = op_open,
	.create = op_create, .read = op_read, .write = op_write, .statfs = op_statfs, .flush = op_flush,
	.release = op_release, .fsync = op_fsync, .readdir = op_readdir, .utimens = op_utimens,
	.setxattr = op_setxattr, .getxattr = op_getxattr, .listxattr = op_listxattr, .removexattr = op_removexattr,
	.fallocate = op_fallocate,
};

/* ------------------------------------------------------------------ mount */

static int open_fs(void)
{
	G.fd = open(G.dev, (G.ro || G.check_only ? O_RDONLY : O_RDWR) | (G.sync_io ? O_DSYNC : 0));
	if (G.fd < 0) { fprintf(stderr, "lwext4fuse: %s: %s\n", G.dev, strerror(errno)); return -1; }
	off_t size = lseek(G.fd, 0, SEEK_END);
	if (size < 4096) { fprintf(stderr, "lwext4fuse: %s: too small\n", G.dev); return -1; }
	G.pbuf = malloc(512);
	G.iface.open = bd_open; G.iface.bread = bd_bread; G.iface.bwrite = bd_bwrite; G.iface.close = bd_close;
	G.iface.ph_bsize = 512; G.iface.ph_bcnt = (uint64_t)size / 512; G.iface.ph_bbuf = G.pbuf;
	G.bd.bdif = &G.iface; G.bd.part_offset = 0; G.bd.part_size = (uint64_t)size / 512 * 512;
	int r = ext4_device_register(&G.bd, DEVNAME);
	if (r) { fprintf(stderr, "lwext4fuse: register: %s\n", strerror(r)); return -1; }

	/* First look at it read-only: nothing is written before the feature gate has passed. */
	r = ext4_mount(DEVNAME, MPSLASH, true);
	if (r) { fprintf(stderr, "lwext4fuse: mount (read-only): %s\n", strerror(r)); return -1; }
	ext4_get_sblock(MPSLASH, &G.sb);
	uint32_t inc = ext4_get32(G.sb, features_incompatible);
	uint32_t com = ext4_get32(G.sb, features_compatible);
	uint16_t state = ext4_get16(G.sb, state);
	int gate = check_features(G.sb, G.check_only);
	if (G.check_only) {
		ext4_umount(MPSLASH);
		ext4_device_unregister(DEVNAME);
		return gate;
	}
	if (G.ro) return 0;
	if (gate) {
		if (!G.force) { fprintf(stderr, "lwext4fuse: refusing to mount read-write (use --ro to read, --force to override)\n"); return -1; }
		fprintf(stderr, "lwext4fuse: --force: mounting read-write anyway\n");
	}
	int need_recovery = !!(inc & EXT4_FINCOM_RECOVER);
	int has_journal = !!(com & EXT4_FCOM_HAS_JOURNAL);
	if ((state & EXT4_SUPERBLOCK_STATE_ERROR_FS) && !has_journal && !G.force) {
		fprintf(stderr, "lwext4fuse: file system was not unmounted cleanly and has no journal: run e2fsck (or --force)\n");
		return -1;
	}
	ext4_umount(MPSLASH);
	r = ext4_mount(DEVNAME, MPSLASH, false);
	if (r) { fprintf(stderr, "lwext4fuse: mount (read-write): %s\n", strerror(r)); return -1; }
	ext4_get_sblock(MPSLASH, &G.sb);
	if (need_recovery) {
		fprintf(stderr, "lwext4fuse: replaying the journal\n");
		r = ext4_recover(MPSLASH);
		if (r) { fprintf(stderr, "lwext4fuse: journal recovery failed: %s\n", strerror(r)); ext4_umount(MPSLASH); return -1; }
	}
	if (!G.no_journal) {
		r = ext4_journal_start(MPSLASH);
		if (r) { fprintf(stderr, "lwext4fuse: journal start failed: %s\n", strerror(r)); ext4_umount(MPSLASH); return -1; }
		G.journal_started = 1;
	}
	if (G.writeback) ext4_cache_write_back(MPSLASH, true);
	return 0;
}

int main(int argc, char **argv)
{
	const char *mnt = NULL;
	char *fargv[64];
	int fa = 0;
	fargv[fa++] = argv[0];
	for (int i = 1; i < argc; i++) {
		const char *a = argv[i];
		if (!strcmp(a, "--ro")) G.ro = 1;
		else if (!strcmp(a, "--force")) G.force = 1;
		else if (!strcmp(a, "--no-journal")) G.no_journal = 1;
		else if (!strcmp(a, "--writeback")) G.writeback = 1;
		else if (!strcmp(a, "--sync")) G.sync_io = 1;
		else if (!strcmp(a, "--check-only")) G.check_only = 1;
		else if (!strcmp(a, "--max-extend") && i + 1 < argc) G.max_extend = strtoull(argv[++i], NULL, 10) << 20;
		else if (a[0] != '-' && !G.dev) G.dev = a;
		else if (a[0] != '-' && !mnt) mnt = a;
		else if (fa < 60) {
			fargv[fa++] = argv[i];
			if (!strcmp(a, "-o") && i + 1 < argc) fargv[fa++] = argv[++i];
		}
	}
	if (!G.dev || (!mnt && !G.check_only)) {
		fprintf(stderr, "usage: %s [--ro] [--force] [--no-journal] [--writeback] [--sync] [--check-only] [--max-extend MiB] <dev> <mnt> [-f] [-d] [-o opts]\n", argv[0]);
		return 2;
	}
	if (open_fs()) { if (G.fd >= 0) close(G.fd); return 1; }
	if (G.check_only) return 0;
	fargv[fa++] = (char *)mnt;
	fargv[fa++] = "-s";
	fargv[fa++] = "-o";
	fargv[fa++] = G.ro ? "default_permissions,fsname=lwext4,ro" : "default_permissions,fsname=lwext4";
	int rc = fuse_main(fa, fargv, &ops, NULL);
	shutdown_fs();   /* no-op if destroy already ran */
	return rc;
}
