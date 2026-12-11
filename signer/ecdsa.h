// Fixed-width ECDSA operations for the TKey signer.
#ifndef TKEY_ECDSA_H
#define TKEY_ECDSA_H

#include <bearssl.h>
#include <stddef.h>
#include <stdint.h>

enum { SCALAR_MAX = 66, DIGEST_MAX = 64, CDI_SIZE = 32 };

// BearSSL implementation with optimized generator multiplication on all three curves.
extern const br_ec_impl tkey_ec_fixed_base;

struct curve {
    int id;
    size_t scalar_size;
    size_t digest_size;
    const br_hash_class *hash;
};

// Resolve wire IDs 1, 2 and 3 to the supported curve and hash pairs.
const struct curve *get_curve(uint8_t id);

// Derive a curve-specific scalar from the application CDI using HMAC-DRBG.
size_t derive_key(const struct curve *curve, uint8_t id,
                  const uint8_t cdi[CDI_SIZE], uint8_t scalar[SCALAR_MAX]);

// Export a compressed SEC 1 public key. Output has room for 1 + SCALAR_MAX bytes.
size_t public_key(const br_ec_private_key *key, uint8_t *compressed);

// Sign the curve's fixed-length digest and return fixed-width big-endian r || s.
size_t sign_digest(const struct curve *curve, const br_ec_private_key *key,
                   const uint8_t *digest, uint8_t *signature);

// Clear sensitive storage through volatile writes.
void wipe(void *buffer, size_t size);

#endif
