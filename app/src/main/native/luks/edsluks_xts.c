/*
 * EDS LUKS2 sector encryption: AES-XTS-plain64. See edsluks_xts.h.
 * Copyright (C) 2026 EDS Lite contributors. GPLv2+.
 *
 * NOTE: Gladman AES is table-based (not constant-time). TODO: ARMv8 Crypto Extensions for arm64.
 */
#include "edsluks_xts.h"

#include <errno.h>
#include <stdlib.h>

#include "aes.h"

struct luks_xts {
	aes_encrypt_ctx tweak;   /* key2: encrypts the IV */
	aes_decrypt_ctx dec;     /* key1 */
	aes_encrypt_ctx enc;     /* key1 */
};

void luks_xts_wipe(void *p, size_t n)
{
	volatile uint8_t *v = p;
	while (n--)
		*v++ = 0;
}

static void gf_mulx(uint8_t t[16])
{
	uint8_t carry = 0;
	for (int i = 0; i < 16; i++) {
		uint8_t c = t[i] >> 7;
		t[i] = (uint8_t)((t[i] << 1) | carry);
		carry = c;
	}
	if (carry)
		t[0] ^= 0x87;
}

static int luks_xts_crypt(const luks_xts *x, uint8_t *buf, size_t len, uint32_t sector_size, uint64_t iv0, int enc)
{
	if (!x || sector_size < 512 || sector_size > 4096 || (sector_size & (sector_size - 1)) || len % sector_size)
		return EINVAL;
	for (size_t off = 0; off < len; off += sector_size, iv0 += sector_size / 512) {
		uint8_t t[16] = {0};
		for (int i = 0; i < 8; i++)
			t[i] = (uint8_t)(iv0 >> (8 * i));
		aes_encrypt(t, t, &x->tweak);
		for (uint32_t b = 0; b < sector_size; b += 16) {
			uint8_t *p = buf + off + b;
			for (int i = 0; i < 16; i++) p[i] ^= t[i];
			if (enc)
				aes_encrypt(p, p, &x->enc);
			else
				aes_decrypt(p, p, &x->dec);
			for (int i = 0; i < 16; i++) p[i] ^= t[i];
			gf_mulx(t);
		}
		luks_xts_wipe(t, sizeof t);
	}
	return 0;
}

int luks_xts_decrypt(const luks_xts *x, uint8_t *buf, size_t len, uint32_t sector_size, uint64_t iv0)
{
	return luks_xts_crypt(x, buf, len, sector_size, iv0, 0);
}

int luks_xts_encrypt(const luks_xts *x, uint8_t *buf, size_t len, uint32_t sector_size, uint64_t iv0)
{
	return luks_xts_crypt(x, buf, len, sector_size, iv0, 1);
}

luks_xts *luks_xts_new(const uint8_t *key, size_t keylen)
{
	if (keylen != 32 && keylen != 64)
		return NULL;
	luks_xts *x = calloc(1, sizeof(*x));
	if (!x)
		return NULL;
	int half = (int)keylen / 2;
	if (aes_decrypt_key(key, half, &x->dec) != EXIT_SUCCESS ||
	    aes_encrypt_key(key, half, &x->enc) != EXIT_SUCCESS ||
	    aes_encrypt_key(key + half, half, &x->tweak) != EXIT_SUCCESS) {
		luks_xts_wipe(x, sizeof(*x));
		free(x);
		return NULL;
	}
	return x;
}

void luks_xts_free(luks_xts *x)
{
	if (x) {
		luks_xts_wipe(x, sizeof(*x));
		free(x);
	}
}
