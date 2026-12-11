// Fixed-base multiplication for P-384 and P-521 using BearSSL i31 field operations.
// Include the pinned implementation to share its internal point representation.
#include "ecdsa.h"
#include "ec/ec_prime_i31.c"

#include "comb_tables.h"

// Mixed Jacobian-affine addition, derived from BearSSL's code_add with Z2 = 1.
// The notice in the included BearSSL source applies to this adaptation.
static const uint16_t code_add_affine[] = {
    MMUL(t4, P1z, P1z),
    MMUL(t2, P2x, t4),
    MMUL(t5, P1z, t4),
    MMUL(t4, P2y, t5),
    MSUB(t2, P1x),
    MSUB(t4, P1y),
    MMUL(t7, t2, t2),
    MMUL(t6, P1x, t7),
    MMUL(t5, t7, t2),
    MMUL(P1x, t4, t4),
    MSUB(P1x, t5),
    MSUB(P1x, t6),
    MSUB(P1x, t6),
    MSUB(t6, P1x),
    MMUL(t1, t5, P1y),
    MMUL(P1y, t4, t6),
    MSUB(P1y, t1),
    MMUL(t1, P1z, t2),
    MSET(P1z, t1),
    ENDCODE
};

struct comb {
    const uint32_t *table;
    size_t rows;
    size_t words;
};

static const struct comb comb384 = {p384_comb, P384_COMB_ROWS, P384_COMB_WORDS};
static const struct comb comb521 = {p521_comb, P521_COMB_ROWS, P521_COMB_WORDS};

// Read all entries in order. A volatile load preserves identical memory accesses.
static void select_point(jacobian *point, const uint32_t *entries, size_t words, uint32_t index) {
    const volatile uint32_t *table = entries;
    for (uint32_t entry = 1; entry <= COMB_ENTRIES; entry++) {
        const uint32_t mask = 0 - EQ(entry, index);
        for (size_t coordinate = 0; coordinate < 2; coordinate++) {
            for (size_t word = 1; word <= words; word++) {
                point->c[coordinate][word] |= *table++ & mask;
            }
        }
    }
}

// Extract a row of the comb from a fixed-width, big-endian scalar.
static uint32_t comb_index(const unsigned char *scalar, size_t length,
                           size_t row, size_t rows) {
    uint32_t index = 0;
    for (size_t column = 0; column < COMB_WIDTH; column++) {
        const size_t bit = row + column * rows;
        const size_t byte = bit >> 3;
        if (byte < length) {
            index |= (uint32_t)((scalar[length - 1 - byte] >> (bit & 7)) & 1) << column;
        }
    }
    return index;
}

// Accumulate one comb row, masking out either empty operand.
static uint32_t accumulate(jacobian *accumulator, jacobian *affine,
                           const curve_params *params, const uint32_t *table,
                           size_t words, uint32_t index, uint32_t empty) {
    jacobian sum;
    const uint32_t nonzero = NEQ(index, 0);
    memset(affine->c[0] + 1, 0, words * sizeof(uint32_t));
    memset(affine->c[1] + 1, 0, words * sizeof(uint32_t));
    select_point(affine, table, words, index);
    memcpy(&sum, accumulator, sizeof(sum));
    // The shifted prefix and the new comb row occupy disjoint bits.
    // For 0 < scalar < order, nonempty operands are distinct and their sum
    // is below the order. The masked copies handle the empty operands.
    run_code(&sum, affine, params, code_add_affine);
    CCOPY(nonzero & empty, accumulator, affine, sizeof(*accumulator));
    CCOPY(nonzero & ~empty, accumulator, &sum, sizeof(*accumulator));
    return empty & ~nonzero;
}

// Multiply G by a valid scalar. The application supplies full-width scalars.
static size_t fixed_mulgen(unsigned char *out, const unsigned char *scalar,
                           size_t length, int curve) {
    if (curve == BR_EC_secp256r1) {
        return br_ec_p256_m31.mulgen(out, scalar, length, curve);
    }
    const struct comb *const comb = curve == BR_EC_secp384r1 ? &comb384 : &comb521;
    const curve_params *const params = id_to_curve(curve);
    const size_t size = (params->p[0] - (params->p[0] >> 5) + 7) >> 3;
    if (length != size) {
        return api_mulgen(out, scalar, length, curve);
    }

    jacobian accumulator;
    jacobian affine;
    uint32_t empty = 1;

    point_zero(&accumulator, params);
    point_zero(&affine, params);
    set_one(affine.c[2], params->p);
    br_i31_to_monty(affine.c[2], params->p);
    const size_t stride = (comb->rows + COMB_GROUPS - 1) / COMB_GROUPS;
    const size_t table_words = 2 * comb->words * COMB_ENTRIES;
    for (size_t row = stride; row > 0; row--) {
        point_double(&accumulator, params);
        const uint32_t *table = comb->table;
        for (size_t comb_row = row - 1; comb_row < comb->rows; comb_row += stride) {
            const uint32_t index = comb_index(scalar, length, comb_row, comb->rows);
            empty = accumulate(&accumulator, &affine, params, table, comb->words, index, empty);
            table += table_words;
        }
    }
    point_encode(out, &accumulator, params);
    return 1 + 2 * size;
}

const br_ec_impl tkey_ec_fixed_base = {
    (uint32_t)0x03800000,
    &api_generator,
    &api_order,
    &api_xoff,
    &api_mul,
    &fixed_mulgen,
    &api_muladd
};
