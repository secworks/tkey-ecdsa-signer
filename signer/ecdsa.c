// BearSSL i31 ECDSA backend for the TKey signer.
#include "ecdsa.h"

#include <string.h>

static const struct curve curves[] = {
    {BR_EC_secp256r1, 32, 32, &br_sha256_vtable},
    {BR_EC_secp384r1, 48, 48, &br_sha384_vtable},
    {BR_EC_secp521r1, 66, 64, &br_sha512_vtable},
};

const struct curve *get_curve(uint8_t id) {
    if (id == 0 || id > sizeof(curves) / sizeof(curves[0])) {
        return NULL;
    }
    return &curves[id - 1];
}

void wipe(void *buffer, size_t size) {
    volatile uint8_t *bytes = buffer;
    while (size > 0) {
        *bytes++ = 0;
        size--;
    }
}

size_t derive_key(const struct curve *curve, uint8_t id,
                  const uint8_t cdi[CDI_SIZE], uint8_t scalar[SCALAR_MAX]) {
    uint8_t seed[CDI_SIZE + sizeof("TKey ECDSA scalar v1") + 1] = "TKey ECDSA scalar v1";
    br_hmac_drbg_context drbg;
    seed[sizeof(seed) - CDI_SIZE - 1] = id;
    memcpy(seed + sizeof(seed) - CDI_SIZE, cdi, CDI_SIZE);
    br_hmac_drbg_init(&drbg, &br_sha256_vtable, seed, sizeof(seed));
    const size_t size = br_ec_keygen(&drbg.vtable, &tkey_ec_fixed_base, NULL, scalar, curve->id);
    wipe(&drbg, sizeof(drbg));
    wipe(seed, sizeof(seed));
    return size;
}

size_t public_key(const br_ec_private_key *key, uint8_t *compressed) {
    uint8_t point[1 + 2 * SCALAR_MAX];
    const size_t size = br_ec_compute_pub(&tkey_ec_fixed_base, NULL, point, key);
    if (size != 1 + 2 * key->xlen) {
        return 0;
    }
    compressed[0] = 2 + (point[size - 1] & 1);
    memcpy(compressed + 1, point + 1, key->xlen);
    return 1 + key->xlen;
}

size_t sign_digest(const struct curve *curve, const br_ec_private_key *key,
                   const uint8_t *digest, uint8_t *signature) {
    return br_ecdsa_i31_sign_raw(&tkey_ec_fixed_base, curve->hash, digest, key, signature);
}
