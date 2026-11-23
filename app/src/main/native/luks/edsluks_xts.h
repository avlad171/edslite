/*
 * EDS LUKS2 sector encryption: AES-XTS with plain64 IVs (dm-crypt "aes-xts-plain64").
 * Copyright (C) 2026 EDS Lite contributors. GPLv2+.
 *
 * Pure C (no JNI) so the desktop test tools link the same code as the app.
 * Key schedules live in a heap context that is wiped on free.
 */
#ifndef EDSLUKS_XTS_H
#define EDSLUKS_XTS_H

#include <stddef.h>
#include <stdint.h>

typedef struct luks_xts luks_xts;

/* keylen 32 (AES-128) or 64 (AES-256): key1 (data) || key2 (tweak). NULL on bad size / no memory. */
luks_xts *luks_xts_new(const uint8_t *key, size_t keylen);
void luks_xts_free(luks_xts *x);
/* In place; len a multiple of sector_size (512..4096, power of two). The first sector's IV is iv0,
 * a little-endian 64-bit number in 512-byte units, and each following sector's IV is
 * sector_size / 512 higher. That is dm-crypt's plain64 as cryptsetup sets it up for LUKS2 (no
 * iv_large_sectors): IV = iv_tweak + (byte offset in the segment) / 512, also for 4096-byte
 * sectors (verified against cryptsetup 2.8 / Linux 6.18). Return 0 or EINVAL. */
int luks_xts_decrypt(const luks_xts *x, uint8_t *buf, size_t len, uint32_t sector_size, uint64_t iv0);
int luks_xts_encrypt(const luks_xts *x, uint8_t *buf, size_t len, uint32_t sector_size, uint64_t iv0);
void luks_xts_wipe(void *p, size_t n);

#endif
