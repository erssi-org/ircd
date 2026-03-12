/*
 * SHA-256 and HMAC-SHA-256 implementation.
 * Based on Brad Conte's crypto-algorithms (public domain).
 */
#ifndef SHA256_H
#define SHA256_H

#include <stddef.h>

/* Raw SHA-256: produces 32-byte digest */
void sha256(const unsigned char *data, size_t len, unsigned char *out);

/* HMAC-SHA-256: keyed hash, produces 32-byte digest */
void hmac_sha256(const unsigned char *key, size_t keylen,
                 const unsigned char *data, size_t datalen,
                 unsigned char *out);

#endif /* SHA256_H */
