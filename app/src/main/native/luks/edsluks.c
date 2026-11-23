/*
 * EDS LUKS2 native crypto: Argon2 KDF and AES-XTS (plain64 IV) sector encryption.
 * Copyright (C) 2026 EDS Lite contributors. GPLv2+.
 *
 * Java side: com.sovworks.eds.luks2.Luks2Native
 *
 * Key handling: XTS keys are expanded into AES key schedules held in native
 * memory and referenced by an opaque handle; freeing the handle wipes them.
 * Argon2 runs here because LUKS2 defaults use up to 1 GiB, which does not fit
 * in an Android Java heap.
 *
 * XTS itself is in edsluks_xts.c (pure C, shared with the desktop tests).
 * Encryption is exposed for the (future) write path; callers must keep
 * writes inside the data segment (Luks2Volume does the bounds checks).
 *
 * NOTE: Gladman AES is table-based (not constant-time). Fine for a phone
 * holding its own keys against remote attackers; a local cache-timing
 * attacker could do better. TODO: ARMv8 Crypto Extensions path for arm64.
 */
#include <errno.h>
#include <jni.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "edsluks_xts.h"
#include "argon2.h"

#define wipe luks_xts_wipe

/* ------------------------------------------------------------------ JNI */

#define JFN(name) Java_com_sovworks_eds_luks2_Luks2Native_##name

static jbyte *get_bytes(JNIEnv *env, jbyteArray a, jsize *len)
{
	*len = (*env)->GetArrayLength(env, a);
	return (*env)->GetByteArrayElements(env, a, NULL);
}

static void release_wiped(JNIEnv *env, jbyteArray a, jbyte *p, jsize len)
{
	/* Wipe our copy (if the VM made one) and don't copy it back. */
	wipe(p, (size_t)len);
	(*env)->ReleaseByteArrayElements(env, a, p, JNI_ABORT);
}

JNIEXPORT jint JNICALL JFN(getVersion)(JNIEnv *env, jclass cls)
{
	(void)env; (void)cls;
	return 1;
}

typedef struct { JNIEnv *env; jobject cb; jmethodID m; } prog_ctx;

/* Runs on the thread that called argon2 (between slices), so env is valid. */
static int on_progress(void *ctx, uint32_t done, uint32_t total)
{
	prog_ctx *pc = ctx;
	jboolean go = (*pc->env)->CallBooleanMethod(pc->env, pc->cb, pc->m, (jint)done, (jint)total);
	if ((*pc->env)->ExceptionCheck(pc->env)) {
		(*pc->env)->ExceptionClear(pc->env);
		return 1;
	}
	return go ? 0 : 1;
}

/* type: 1 = argon2i, 2 = argon2id. progress: optional Luks2Native.Progress (onProgress(done,
 * total) -> false cancels). Returns 0 or an ARGON2_* error code (<0). */
JNIEXPORT jint JNICALL JFN(argon2)(JNIEnv *env, jclass cls, jint type, jbyteArray pw, jbyteArray salt,
				   jint t, jint mKiB, jint lanes, jbyteArray out, jobject progress)
{
	(void)cls;
	jsize pl, sl, ol;
	jbyte *p = get_bytes(env, pw, &pl);
	jbyte *s = get_bytes(env, salt, &sl);
	ol = (*env)->GetArrayLength(env, out);
	uint8_t *o = malloc((size_t)ol);
	int r = ARGON2_MEMORY_ALLOCATION_ERROR;
	if (p && s && o) {
		argon2_context c;
		memset(&c, 0, sizeof c);
		c.out = o; c.outlen = (uint32_t)ol;
		c.pwd = (uint8_t *)p; c.pwdlen = (uint32_t)pl;
		c.salt = (uint8_t *)s; c.saltlen = (uint32_t)sl;
		c.t_cost = (uint32_t)t; c.m_cost = (uint32_t)mKiB;
		c.lanes = (uint32_t)lanes; c.threads = (uint32_t)lanes;
		c.version = ARGON2_VERSION_13;
		c.flags = ARGON2_DEFAULT_FLAGS; /* argon2 wipes its memory blocks itself */
		prog_ctx pc = {env, progress, NULL};
		if (progress)
			pc.m = (*env)->GetMethodID(env, (*env)->GetObjectClass(env, progress), "onProgress", "(II)Z");
		if (progress && !pc.m) {
			(*env)->ExceptionClear(env);
			r = ARGON2_INCORRECT_PARAMETER;
		} else {
			argon2_eds_set_progress(progress ? on_progress : NULL, &pc);
			r = argon2_ctx(&c, type == 1 ? Argon2_i : Argon2_id);
			argon2_eds_set_progress(NULL, NULL);
		}
		if (r == ARGON2_OK)
			(*env)->SetByteArrayRegion(env, out, 0, ol, (jbyte *)o);
	}
	if (o) { wipe(o, (size_t)ol); free(o); }
	if (p) release_wiped(env, pw, p, pl);
	if (s) (*env)->ReleaseByteArrayElements(env, salt, s, JNI_ABORT);
	return r;
}

JNIEXPORT jstring JNICALL JFN(argon2Error)(JNIEnv *env, jclass cls, jint code)
{
	(void)cls;
	return (*env)->NewStringUTF(env, argon2_error_message(code));
}

/* Returns handle or 0. The key array is wiped by the caller. */
JNIEXPORT jlong JNICALL JFN(xtsNew)(JNIEnv *env, jclass cls, jbyteArray key)
{
	(void)cls;
	jsize kl;
	jbyte *k = get_bytes(env, key, &kl);
	if (!k)
		return 0;
	luks_xts *x = luks_xts_new((uint8_t *)k, (size_t)kl);
	release_wiped(env, key, k, kl);
	return (jlong)(intptr_t)x;
}

JNIEXPORT void JNICALL JFN(xtsFree)(JNIEnv *env, jclass cls, jlong h)
{
	(void)env; (void)cls;
	luks_xts_free((luks_xts *)(intptr_t)h);
}

/* Decrypts buf[off, off+len) in place. Returns 0 or errno. */
JNIEXPORT jint JNICALL JFN(xtsDecrypt)(JNIEnv *env, jclass cls, jlong h, jbyteArray buf, jint off, jint len,
				       jint sectorSize, jlong iv0)
{
	(void)cls;
	if (!h || off < 0 || len < 0 || off + len > (*env)->GetArrayLength(env, buf))
		return EINVAL;
	jbyte *b = (*env)->GetPrimitiveArrayCritical(env, buf, NULL);
	if (!b)
		return ENOMEM;
	int r = luks_xts_decrypt((luks_xts *)(intptr_t)h, (uint8_t *)b + off, (size_t)len, (uint32_t)sectorSize, (uint64_t)iv0);
	(*env)->ReleasePrimitiveArrayCritical(env, buf, b, 0);
	return r;
}

/* Encrypts buf[off, off+len) in place. Returns 0 or errno. */
JNIEXPORT jint JNICALL JFN(xtsEncrypt)(JNIEnv *env, jclass cls, jlong h, jbyteArray buf, jint off, jint len,
				       jint sectorSize, jlong iv0)
{
	(void)cls;
	if (!h || off < 0 || len < 0 || off + len > (*env)->GetArrayLength(env, buf))
		return EINVAL;
	jbyte *b = (*env)->GetPrimitiveArrayCritical(env, buf, NULL);
	if (!b)
		return ENOMEM;
	int r = luks_xts_encrypt((luks_xts *)(intptr_t)h, (uint8_t *)b + off, (size_t)len, (uint32_t)sectorSize, (uint64_t)iv0);
	(*env)->ReleasePrimitiveArrayCritical(env, buf, b, 0);
	return r;
}
