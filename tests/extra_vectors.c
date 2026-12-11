// Additional known-answer tests for the signer's BearSSL backend.
#include "ecdsa.h"
#include "test_log.h"

#ifndef __riscv
#include <stdio.h>
#else
void print_count(uint32_t count);
void print_test_total(const char *label, uint32_t count);
#endif

struct point_vector {
    const char *name;
    uint8_t curve_id;
    const char *scalar;
    const char *x;
    const char *y;
};

struct signing_vector {
    const char *name;
    uint8_t curve_id;
    const char *scalar;
    const char *x;
    const char *y;
    const char *message;
    const char *signature;
};

#include "extra_vectors.h"

// Convert an ASCII hex digit from a known-answer fixture.
static uint8_t nibble(char digit) {
    if (digit <= '9') {
        return (uint8_t)(digit - '0');
    }
    return (uint8_t)((digit | 0x20) - 'a' + 10);
}

// Decode a fixed-size hex fixture.
static void decode(uint8_t *out, const char *hex, size_t size) {
    for (size_t i = 0; i < size; i++) {
        out[i] = (uint8_t)(16 * nibble(hex[2 * i]) + nibble(hex[2 * i + 1]));
    }
}

// Compare binary output to a fixed-size hex fixture.
static int matches(const uint8_t *out, const char *hex, size_t size) {
    for (size_t i = 0; i < size; i++) {
        if (out[i] != 16 * nibble(hex[2 * i]) + nibble(hex[2 * i + 1])) {
            return 0;
        }
    }
    return 1;
}

// Verify both coordinates of the uncompressed point from the active backend.
static int check_point(const br_ec_private_key *key, const char *x, const char *y) {
    uint8_t point[1 + 2 * SCALAR_MAX];
    const size_t width = key->xlen;
    return br_ec_compute_pub(&tkey_ec_fixed_base, NULL, point, key) == 1 + 2 * width &&
           point[0] == 4 && matches(point + 1, x, width) &&
           matches(point + 1 + width, y, width);
}

// Feed bytes from the hex fixture to the same hash selection used by the app.
static void digest_message(const struct curve *curve, const char *hex, uint8_t *digest) {
    br_hash_compat_context context;
    curve->hash->init(&context.vtable);
    while (*hex != '\0') {
        uint8_t byte;
        decode(&byte, hex, sizeof(byte));
        curve->hash->update(&context.vtable, &byte, sizeof(byte));
        hex += 2;
    }
    curve->hash->out(&context.vtable, digest);
}

// Report the source label on the host or the one-based case number in QEMU.
static int failed(const char *name, size_t index) {
#ifndef __riscv
    fprintf(stderr, "ECDSA vector %zu (%s) failed\n", index, name);
#else
    (void)name;
    print_count((uint32_t)index);
#endif
    return 1;
}

// Check every imported public point and deterministic signature.
int main(void) {
    uint8_t scalar[SCALAR_MAX];
    uint32_t rfc_cases = 0;
    uint32_t nist_points = 0;
    for (size_t i = 0; i < sizeof(extra_points) / sizeof(extra_points[0]); i++) {
        const struct point_vector *vector = &extra_points[i];
        TEST_LOG(vector->name);
        nist_points += vector->name[0] == 'K';
        const struct curve *curve = get_curve(vector->curve_id);
        decode(scalar, vector->scalar, curve->scalar_size);
        const br_ec_private_key key = {curve->id, scalar, curve->scalar_size};
        if (!check_point(&key, vector->x, vector->y)) {
            return failed(vector->name, i + 1);
        }
    }
    for (size_t i = 0; i < sizeof(extra_signatures) / sizeof(extra_signatures[0]); i++) {
        const struct signing_vector *vector = &extra_signatures[i];
        TEST_LOG(vector->name);
        rfc_cases += vector->name[0] == 'R';
        const struct curve *curve = get_curve(vector->curve_id);
        uint8_t digest[DIGEST_MAX];
        uint8_t signature[2 * SCALAR_MAX];
        decode(scalar, vector->scalar, curve->scalar_size);
        const br_ec_private_key key = {curve->id, scalar, curve->scalar_size};
        digest_message(curve, vector->message, digest);
        if (!check_point(&key, vector->x, vector->y) ||
            sign_digest(curve, &key, digest, signature) != 2 * key.xlen ||
            !matches(signature, vector->signature, 2 * key.xlen)) {
            return failed(vector->name, i + 1 + sizeof(extra_points) / sizeof(extra_points[0]));
        }
    }
    const uint32_t point_cases = sizeof(extra_points) / sizeof(extra_points[0]);
    const uint32_t signature_cases = sizeof(extra_signatures) / sizeof(extra_signatures[0]);
#ifdef __riscv
    print_test_total("PASS BearSSL / RFC 6979 test: key and signature cases", rfc_cases);
    print_test_total("PASS BearSSL / NIST ACVP DetECDSA: key and signature cases", signature_cases - rfc_cases);
    print_test_total("PASS BearSSL / NIST CAVP KeyPair: public points", nist_points);
    print_test_total("PASS BearSSL / NIST CAVP SigGen: public points", point_cases - nist_points);
#else
    printf("PASS BearSSL / RFC 6979 test: %u public keys and %u signatures\n", rfc_cases, rfc_cases);
    printf("PASS BearSSL / NIST ACVP DetECDSA: %u public keys and %u signatures\n",
           signature_cases - rfc_cases, signature_cases - rfc_cases);
    printf("PASS BearSSL / NIST CAVP: %u KeyPair public points, %u SigGen public points\n",
           nist_points, point_cases - nist_points);
#endif
    return 0;
}
