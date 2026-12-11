// Differential tests for the optimized fixed-base multiplication.
#include "ecdsa.h"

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
static int check_curve(uint8_t id) {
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
    for (size_t bit = 1; bit < (size - 1) * 8; bit += 17) {
        memset(scalar, 0, size);
        scalar[size - 1 - bit / 8] = (uint8_t)(1u << (bit % 8));
        if (!check_point(curve, scalar)) {
            return 0;
        }
    }
    uint8_t cdi[CDI_SIZE] = {0};
    for (uint8_t sample = 0; sample < 16; sample++) {
        cdi[0] = sample;
        if (derive_key(curve, id, cdi, scalar) != size || !check_point(curve, scalar)) {
            return 0;
        }
    }
    return 1;
}

// Fail with the curve ID if any optimized result differs from the reference.
int main(void) {
    for (uint8_t id = 1; id <= 3; id++) {
        if (!check_curve(id)) {
            fprintf(stderr, "fixed-base test failed for curve ID %u\n", (unsigned)id);
            return 1;
        }
    }
    puts("Optimized and upstream public points match for all three curves.");
    return 0;
}
