// Check public key derivation and deterministic signatures against RFC 6979.
#ifdef LIBECC_TEST
#include <libecc/curves/known/ec_params_secp256r1.h>
#include <libecc/curves/known/ec_params_secp384r1.h>
#include <libecc/curves/known/ec_params_secp521r1.h>
#include <libecc/sig/sig_algs.h>
#else
#include "ecdsa.h"
#endif

#include "test_log.h"

#ifndef __riscv
#include <stdio.h>
#endif

struct vector {
    const char *scalar;
    const char *x;
    const char *y;
    const char *signature;
};

#include "vectors.h"

static const size_t widths[] = {32, 48, 66};
static const uint8_t message[] = "sample";

#ifdef __riscv
void print_count(uint32_t count);

// Read the low 32 bits of the QEMU retired instruction counter.
static uint32_t instructions(void) {
    uint32_t count;
    __asm__ volatile ("rdinstret %0" : "=r"(count) : : "memory");
    return count;
}
#endif

// Convert one uppercase hex digit from a compiled-in RFC vector.
static uint8_t nibble(char digit) {
    if (digit <= '9') {
        return (uint8_t)(digit - '0');
    }
    return (uint8_t)(digit - 'A' + 10);
}

// Decode fixed-length test data.
static void decode(uint8_t *out, const char *hex, size_t length) {
    for (size_t i = 0; i < length; i++) {
        out[i] = (uint8_t)(16 * nibble(hex[2 * i]) + nibble(hex[2 * i + 1]));
    }
}

// Compare binary test output with the RFC's hex values.
static int matches(const uint8_t *actual, const char *hex, size_t length) {
    for (size_t i = 0; i < length; i++) {
        if (actual[i] != 16 * nibble(hex[2 * i]) + nibble(hex[2 * i + 1])) {
            return 0;
        }
    }
    return 1;
}

// Check one curve's public key and signature. In QEMU print signing instructions.
static int check(size_t index) {
    const struct vector *vector = &vectors[index];
    const size_t width = widths[index];
    uint8_t scalar[66];
    uint8_t signature[132];
    decode(scalar, vector->scalar, width);
#ifdef LIBECC_TEST
    static const ec_str_params *const parameters[] = {
        &secp256r1_str_params, &secp384r1_str_params, &secp521r1_str_params,
    };
    static const hash_alg_type hashes[] = {SHA256, SHA384, SHA512};
    ec_params params;
    ec_key_pair key;
    uint8_t point[132];
    if (import_params(&params, parameters[index]) != 0 ||
        ec_key_pair_import_from_priv_key_buf(&key, &params, scalar, (uint8_t)width, DECDSA) != 0 ||
        ec_pub_key_export_to_aff_buf(&key.pub_key, point, (uint8_t)(2 * width)) != 0 ||
        !matches(point, vector->x, width) || !matches(point + width, vector->y, width)) {
        return 1;
    }
#ifdef __riscv
    const uint32_t start = instructions();
#endif
    const int signed_ok = ec_sign(signature, (uint8_t)(2 * width), &key,
                                  message, sizeof(message) - 1, DECDSA, hashes[index], NULL, 0) == 0;
#else
    const struct curve *curve = get_curve((uint8_t)(index + 1));
    const br_ec_private_key key = {curve->id, scalar, width};
    uint8_t point[67];
#ifdef __riscv
    const uint32_t public_start = instructions();
#endif
    const size_t point_size = public_key(&key, point);
#ifdef __riscv
    print_count(instructions() - public_start);
#endif
    if (point_size != 1 + width || !matches(point + 1, vector->x, width) ||
        point[0] != 2 + (nibble(vector->y[2 * width - 1]) & 1)) {
        return 1;
    }
    br_hash_compat_context hash;
    uint8_t digest[DIGEST_MAX];
    curve->hash->init(&hash.vtable);
    curve->hash->update(&hash.vtable, message, sizeof(message) - 1);
    curve->hash->out(&hash.vtable, digest);
#ifdef __riscv
    const uint32_t start = instructions();
#endif
    const int signed_ok = sign_digest(curve, &key, digest, signature) == 2 * width;
#endif
#ifdef __riscv
    print_count(instructions() - start);
#endif
    return signed_ok && matches(signature, vector->signature, 2 * width) ? 0 : 2;
}

// Run all three vectors and return a curve and stage-specific failure code.
int main(void) {
#ifdef TEST_VERBOSE
    static const char *const labels[] = {
        "RFC 6979 P-256/SHA-256 (sample)",
        "RFC 6979 P-384/SHA-384 (sample)",
        "RFC 6979 P-521/SHA-512 (sample)",
    };
#endif
    for (size_t index = 0; index < sizeof(vectors) / sizeof(vectors[0]); index++) {
        TEST_LOG(labels[index]);
        const int result = check(index);
        if (result != 0) {
            return (int)(10 * (index + 1)) + result;
        }
    }
#ifndef __riscv
#ifdef LIBECC_TEST
    const char *backend = "libecc";
#else
    const char *backend = "BearSSL";
#endif
    printf("PASS %s / RFC 6979 sample: %zu public keys and %zu signatures (P-256, P-384, P-521)\n",
           backend, sizeof(vectors) / sizeof(vectors[0]), sizeof(vectors) / sizeof(vectors[0]));
#endif
    return 0;
}
