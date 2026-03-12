/************************************************************************
 *   IRC - Internet Relay Chat, ircd/sha256.c
 *   Copyright (C) 2026 IRCnet.com team
 *
 *   SHA-256 implementation based on Brad Conte's crypto-algorithms
 *   (https://github.com/B-Con/crypto-algorithms), public domain.
 *
 *   This program is free software; you can redistribute it and/or modify
 *   it under the terms of the GNU General Public License as published by
 *   the Free Software Foundation; either version 1, or (at your option)
 *   any later version.
 *
 *   This program is distributed in the hope that it will be useful,
 *   but WITHOUT ANY WARRANTY; without even the implied warranty of
 *   MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 *   GNU General Public License for more details.
 *
 *   You should have received a copy of the GNU General Public License
 *   along with this program; if not, write to the Free Software
 *   Foundation, Inc., 675 Mass Ave, Cambridge, MA 02139, USA.
 */

#include <string.h>
#include <stddef.h>
#include "sha256.h"

/* --------------- types -------------------------------------------------- */

typedef unsigned char  u8;
typedef unsigned int   u32;

/* Use unsigned long long for 64-bit portability on 32-bit targets */
typedef unsigned long long u64;

/* --------------- helpers ------------------------------------------------ */

#define ROTR32(x, n)  (((x) >> (n)) | ((x) << (32 - (n))))

#define CH(x, y, z)   (((x) & (y)) ^ (~(x) & (z)))
#define MAJ(x, y, z)  (((x) & (y)) ^ ((x) & (z)) ^ ((y) & (z)))
#define EP0(x)        (ROTR32(x,  2) ^ ROTR32(x, 13) ^ ROTR32(x, 22))
#define EP1(x)        (ROTR32(x,  6) ^ ROTR32(x, 11) ^ ROTR32(x, 25))
#define SIG0(x)       (ROTR32(x,  7) ^ ROTR32(x, 18) ^ ((x) >>  3))
#define SIG1(x)       (ROTR32(x, 17) ^ ROTR32(x, 19) ^ ((x) >> 10))

/* --------------- SHA-256 round constants -------------------------------- */

static const u32 K[64] = {
	0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5,
	0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
	0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
	0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
	0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc,
	0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
	0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
	0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
	0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
	0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
	0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3,
	0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
	0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5,
	0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
	0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
	0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
};

/* --------------- SHA-256 internal state --------------------------------- */

typedef struct {
	u8  data[64];   /* current message block                    */
	u32 datalen;    /* bytes accumulated in data[]              */
	u64 bitlen;     /* total message length in bits             */
	u32 state[8];   /* running hash state H0..H7                */
} SHA256_CTX;

/* --------------- low-level block transform ------------------------------ */

static void sha256_transform(SHA256_CTX *ctx, const u8 *block)
{
	u32 a, b, c, d, e, f, g, h;
	u32 t1, t2;
	u32 m[64];
	int i;

	/* Prepare message schedule */
	for (i = 0; i < 16; i++) {
		m[i]  = ((u32)block[i * 4    ] << 24)
		       | ((u32)block[i * 4 + 1] << 16)
		       | ((u32)block[i * 4 + 2] <<  8)
		       |  (u32)block[i * 4 + 3];
	}
	for (; i < 64; i++) {
		m[i] = SIG1(m[i - 2]) + m[i - 7] + SIG0(m[i - 15]) + m[i - 16];
	}

	/* Initialize working variables */
	a = ctx->state[0];
	b = ctx->state[1];
	c = ctx->state[2];
	d = ctx->state[3];
	e = ctx->state[4];
	f = ctx->state[5];
	g = ctx->state[6];
	h = ctx->state[7];

	/* 64 rounds */
	for (i = 0; i < 64; i++) {
		t1 = h + EP1(e) + CH(e, f, g) + K[i] + m[i];
		t2 = EP0(a) + MAJ(a, b, c);
		h = g;
		g = f;
		f = e;
		e = d + t1;
		d = c;
		c = b;
		b = a;
		a = t1 + t2;
	}

	/* Add compressed chunk to current hash value */
	ctx->state[0] += a;
	ctx->state[1] += b;
	ctx->state[2] += c;
	ctx->state[3] += d;
	ctx->state[4] += e;
	ctx->state[5] += f;
	ctx->state[6] += g;
	ctx->state[7] += h;
}

/* --------------- SHA-256 API -------------------------------------------- */

static void sha256_init(SHA256_CTX *ctx)
{
	ctx->datalen = 0;
	ctx->bitlen  = 0;

	/* Standard SHA-256 initial hash values (first 32 bits of the
	 * fractional parts of the square roots of the first 8 primes) */
	ctx->state[0] = 0x6a09e667;
	ctx->state[1] = 0xbb67ae85;
	ctx->state[2] = 0x3c6ef372;
	ctx->state[3] = 0xa54ff53a;
	ctx->state[4] = 0x510e527f;
	ctx->state[5] = 0x9b05688c;
	ctx->state[6] = 0x1f83d9ab;
	ctx->state[7] = 0x5be0cd19;
}

static void sha256_update(SHA256_CTX *ctx, const u8 *data, size_t len)
{
	size_t i;

	for (i = 0; i < len; i++) {
		ctx->data[ctx->datalen++] = data[i];
		if (ctx->datalen == 64) {
			sha256_transform(ctx, ctx->data);
			ctx->bitlen += 512;
			ctx->datalen = 0;
		}
	}
}

static void sha256_final(SHA256_CTX *ctx, u8 *out)
{
	u32 i;

	/* Pad the message */
	i = ctx->datalen;
	ctx->data[i++] = 0x80;  /* append bit '1' */

	if (ctx->datalen >= 56) {
		/* Not enough room for length field; pad to end of block,
		 * transform, then pad a second block */
		while (i < 64)
			ctx->data[i++] = 0x00;
		sha256_transform(ctx, ctx->data);
		i = 0;
	}

	/* Pad to 56 bytes (leaving room for 8-byte length) */
	while (i < 56)
		ctx->data[i++] = 0x00;

	/* Append total bit length as 64-bit big-endian */
	ctx->bitlen += (u64)ctx->datalen * 8;
	ctx->data[56] = (u8)(ctx->bitlen >> 56);
	ctx->data[57] = (u8)(ctx->bitlen >> 48);
	ctx->data[58] = (u8)(ctx->bitlen >> 40);
	ctx->data[59] = (u8)(ctx->bitlen >> 32);
	ctx->data[60] = (u8)(ctx->bitlen >> 24);
	ctx->data[61] = (u8)(ctx->bitlen >> 16);
	ctx->data[62] = (u8)(ctx->bitlen >>  8);
	ctx->data[63] = (u8)(ctx->bitlen      );
	sha256_transform(ctx, ctx->data);

	/* Produce the final hash in big-endian byte order */
	for (i = 0; i < 4; i++) {
		out[i     ] = (u8)(ctx->state[0] >> (24 - i * 8));
		out[i +  4] = (u8)(ctx->state[1] >> (24 - i * 8));
		out[i +  8] = (u8)(ctx->state[2] >> (24 - i * 8));
		out[i + 12] = (u8)(ctx->state[3] >> (24 - i * 8));
		out[i + 16] = (u8)(ctx->state[4] >> (24 - i * 8));
		out[i + 20] = (u8)(ctx->state[5] >> (24 - i * 8));
		out[i + 24] = (u8)(ctx->state[6] >> (24 - i * 8));
		out[i + 28] = (u8)(ctx->state[7] >> (24 - i * 8));
	}
}

/* --------------- Public interface --------------------------------------- */

void sha256(const unsigned char *data, size_t len, unsigned char *out)
{
	SHA256_CTX ctx;

	sha256_init(&ctx);
	sha256_update(&ctx, data, len);
	sha256_final(&ctx, out);

	/* Scrub state */
	memset(&ctx, 0, sizeof(ctx));
}

/*
 * HMAC-SHA-256 per RFC 2104.
 *
 *   HMAC(K, m) = SHA256((K' XOR opad) || SHA256((K' XOR ipad) || m))
 *
 * where K' is K zero-padded (or hashed, if |K| > 64) to the block size.
 */
void hmac_sha256(const unsigned char *key, size_t keylen,
                 const unsigned char *data, size_t datalen,
                 unsigned char *out)
{
	SHA256_CTX ctx;
	u8 k[64];            /* normalised key, padded to block size */
	u8 ipad[64];
	u8 opad[64];
	u8 inner[32];        /* SHA256(ipad || data)                 */
	int i;

	/* Step 1: normalise key to exactly 64 bytes */
	memset(k, 0, sizeof(k));
	if (keylen > 64) {
		/* Hash long keys */
		sha256(key, keylen, k);
	} else {
		memcpy(k, key, keylen);
	}

	/* Step 2: derive ipad and opad */
	for (i = 0; i < 64; i++) {
		ipad[i] = k[i] ^ 0x36;
		opad[i] = k[i] ^ 0x5c;
	}

	/* Step 3: inner hash — SHA256(ipad || data) */
	sha256_init(&ctx);
	sha256_update(&ctx, ipad, 64);
	sha256_update(&ctx, data, datalen);
	sha256_final(&ctx, inner);

	/* Step 4: outer hash — SHA256(opad || inner) */
	sha256_init(&ctx);
	sha256_update(&ctx, opad, 64);
	sha256_update(&ctx, inner, 32);
	sha256_final(&ctx, out);

	/* Scrub sensitive material */
	memset(k,     0, sizeof(k));
	memset(ipad,  0, sizeof(ipad));
	memset(opad,  0, sizeof(opad));
	memset(inner, 0, sizeof(inner));
	memset(&ctx,  0, sizeof(ctx));
}
