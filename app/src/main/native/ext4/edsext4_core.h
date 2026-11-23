/*
 * EDS ext2/3/4 driver core (read-only), built on lwext4. Journal replay: edsext4_journal.c.
 * Copyright (C) 2026 EDS Lite contributors. GPLv2+.
 *
 * The core knows nothing about JNI. The volume is accessed through a
 * user-supplied read callback so the same code runs on Android (where the
 * callback reads from the decrypting EDS RandomAccessIO) and in the
 * desktop test harness (where it reads a plain image file).
 */
#ifndef EDSEXT4_CORE_H
#define EDSEXT4_CORE_H

#include <stdint.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Reads exactly len bytes at byte offset off. Returns 0 on success, errno otherwise. */
typedef int (*edsext4_read_fn)(void *ctx, uint64_t off, void *buf, size_t len);

typedef struct edsext4_vol edsext4_vol;
typedef struct edsext4_file edsext4_file;

#define EDSEXT4_T_OTHER 0
#define EDSEXT4_T_FILE  1
#define EDSEXT4_T_DIR   2
/* OR-ed into the list callback's type for an entry that is a symbolic link (type = its target's). */
#define EDSEXT4_F_SYMLINK 0x100

typedef struct {
	int type;          /* EDSEXT4_T_* */
	uint64_t size;
	int64_t mtime;     /* seconds since epoch */
} edsext4_stat;

/* Mounts read-only. On failure returns NULL and stores errno in *err.
 * If the volume was not unmounted cleanly, the committed journal transactions are replayed into
 * an in-memory overlay (the device is not written). A journal that can't be replayed fails the
 * mount (EUCLEAN: corrupt, ENOTSUP: e.g. fast commits / external journal) unless
 * EDSEXT4_SKIP_JOURNAL is given, which shows the last checkpointed state instead. */
edsext4_vol *edsext4_mount(edsext4_read_fn rd, void *ctx, uint64_t size_bytes, int *err);
#define EDSEXT4_SKIP_JOURNAL 1
edsext4_vol *edsext4_mount2(edsext4_read_fn rd, void *ctx, uint64_t size_bytes, int flags, int *err);

typedef struct {
	int needed_recovery;       /* the volume was not unmounted cleanly */
	int replayed;              /* the journal was replayed into the overlay */
	uint32_t transactions;     /* committed transactions replayed */
	uint64_t blocks;           /* distinct blocks in the overlay */
	uint32_t revoked;          /* logged blocks skipped because of revoke records */
} edsext4_journal_info;
void edsext4_get_journal_info(edsext4_vol *v, edsext4_journal_info *ji);
void edsext4_umount(edsext4_vol *v);

/* Paths are relative to the volume root; "" or "/" is the root. Symbolic links are followed,
 * confined to the volume (absolute targets start at its root, ".." stops there; ELOOP after 40). */
int edsext4_stat_path(edsext4_vol *v, const char *path, edsext4_stat *st);

/* Calls cb for each regular file / directory in the directory with its stat (skips ".", "..",
 * special files, broken links and loops; links carry their target's stat, type |
 * EDSEXT4_F_SYMLINK). One inode read per entry, no path lookups.
 * Stops and returns cb's value if it is non-zero. */
typedef int (*edsext4_dirent_cb)(void *ctx, const char *name, size_t name_len, const edsext4_stat *st);
int edsext4_list(edsext4_vol *v, const char *path, edsext4_dirent_cb cb, void *ctx);
/* flags: EDSEXT4_LIST_BROKEN_LINKS also reports links that don't resolve (broken, loops), as
 * EDSEXT4_T_OTHER | EDSEXT4_F_SYMLINK with the link's own size/mtime. */
#define EDSEXT4_LIST_BROKEN_LINKS 1
int edsext4_list2(edsext4_vol *v, const char *path, int flags, edsext4_dirent_cb cb, void *ctx);

/* Reads the target of the symbolic link at path (the last component is not followed). Returns the
 * target length (may exceed len: then it is truncated; no terminating 0) or -errno. */
int64_t edsext4_readlink(edsext4_vol *v, const char *path, char *buf, size_t len);

edsext4_file *edsext4_open(edsext4_vol *v, const char *path, int *err);
/* Returns bytes read (0 at EOF) or -errno. */
int64_t edsext4_pread(edsext4_file *f, uint64_t pos, void *buf, size_t len);
uint64_t edsext4_fsize(edsext4_file *f);
void edsext4_close(edsext4_file *f);

int edsext4_space(edsext4_vol *v, uint64_t *total, uint64_t *free_bytes);

#ifdef __cplusplus
}
#endif
#endif
