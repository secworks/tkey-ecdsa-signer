// Differential tests for the optimized fixed-base multiplication.
#include "ecdsa.h"
#include "test_log.h"

#include <stdio.h>
#include <string.h>

// Compare the entire uncompressed point with the upstream generic backend.
static int check_point(const struct curve *curve, const uint8_t *scalar) {
    uint8_t actual[1 + 2 * SCALAR_MAX];
    uint8_t expected[1 + 2 * SCALAR_MAX];
    const size_t size = 1 + 2 * curve->scalar_size;
    return tkey_ec_fixed_base.mulgen(actual, scalar, curve->scalar_size, curve->id) == size &&
           br_ec_prime_i31.mulgen(expected, scalar, curve->scalar_size, curve->id) == size &&
           memcmp(actual, expected, size) == 0;
}

// Cover scalar 1, the largest scalar, single bits and deterministic full-width keys.
static int check_curve(uint8_t id, size_t *count) {
    const struct curve *curve = get_curve(id);
    size_t size;
    const unsigned char *order = br_ec_prime_i31.order(curve->id, &size);
    uint8_t scalar[SCALAR_MAX] = {0};
    if (size != curve->scalar_size) {
        return 0;
    }
    scalar[size - 1] = 1;
    if (!check_point(curve, scalar)) {
        return 0;
    }
    memcpy(scalar, order, size);
    scalar[size - 1]--;
    if (!check_point(curve, scalar)) {
        return 0;
    }
    *count += 2;
    for (size_t bit = 1; bit < (size - 1) * 8; bit += 17) {
        memset(scalar, 0, size);
        scalar[size - 1 - bit / 8] = (uint8_t)(1u << (bit % 8));
        if (!check_point(curve, scalar)) {
            return 0;
        }
        (*count)++;
    }
    uint8_t cdi[CDI_SIZE] = {0};
    for (uint8_t sample = 0; sample < 16; sample++) {
        cdi[0] = sample;
        if (derive_key(curve, id, cdi, scalar) != size || !check_point(curve, scalar)) {
            return 0;
        }
        (*count)++;
    }
    return 1;
}

// Fail with the curve ID if any optimized result differs from the reference.
int main(void) {
#ifdef TEST_VERBOSE
    static const char *const labels[] = {"P-256", "P-384", "P-521"};
    TEST_LOG("Fixed-base comparison: scalar 1, order - 1, single bits and derived keys");
#endif
    for (uint8_t id = 1; id <= 3; id++) {
        size_t count = 0;
        TEST_LOG(labels[id - 1]);
        if (!check_curve(id, &count)) {
            fprintf(stderr, "fixed-base test failed for curve ID %u\n", (unsigned)id);
            return 1;
        }
        static const uint32_t bits[] = {256, 384, 521};
        printf("PASS BearSSL / P-%u fixed-base comparison: %zu public points\n", bits[id - 1], count);
    }
    return 0;
}
