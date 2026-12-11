// Minimal memory and output routines for QEMU virt, separate from the device app.
#include <stddef.h>
#include <stdint.h>

// Write the requested nonoverlapping bytes.
void *memcpy(void *restrict dst, const void *restrict src, size_t length) {
    uint8_t *out = dst;
    const uint8_t *in = src;
    for (size_t i = 0; i < length; i++) {
        out[i] = in[i];
    }
    return dst;
}

// Fill the destination with one byte.
void *memset(void *dst, int value, size_t length) {
    uint8_t *out = dst;
    for (size_t i = 0; i < length; i++) {
        out[i] = (uint8_t)value;
    }
    return dst;
}

// libecc blinding input for public test vectors only. Never linked into the TKey app.
int get_random(uint8_t *buffer, uint16_t length) {
    static uint32_t state = 0x84ed952b;
    for (size_t i = 0; i < length; i++) {
        state ^= state << 13;
        state ^= state >> 17;
        state ^= state << 5;
        buffer[i] = (uint8_t)state;
    }
    return 0;
}

// Print a test label to the QEMU UART.
void print_test_line(const char *text) {
    volatile uint8_t *uart = (volatile uint8_t *)0x10000000;
    while (*text != '\0') {
        *uart = (uint8_t)*text++;
    }
    *uart = '\n';
}

// Print a decimal test total after its label.
void print_test_total(const char *label, uint32_t count) {
    volatile uint8_t *uart = (volatile uint8_t *)0x10000000;
    uint8_t digits[10];
    size_t size = 0;
    while (*label != '\0') {
        *uart = (uint8_t)*label++;
    }
    *uart = ':';
    *uart = ' ';
    do {
        digits[size++] = (uint8_t)('0' + count % 10);
        count /= 10;
    } while (count != 0);
    while (size > 0) {
        *uart = digits[--size];
    }
    *uart = '\n';
}

// Print a fixed-width hexadecimal instruction count to the QEMU UART.
void print_count(uint32_t count) {
    volatile uint8_t *uart = (volatile uint8_t *)0x10000000;
    for (uint32_t shift = 32; shift > 0; shift -= 4) {
        *uart = (uint8_t)"0123456789abcdef"[(count >> (shift - 4)) & 15];
    }
    *uart = '\n';
}

// RV32 Zmmul does not provide division. libecc uses it for reciprocal setup.
uint32_t __udivsi3(uint32_t value, uint32_t divisor) {
    uint32_t quotient = 0;
    uint32_t remainder = 0;
    for (uint32_t i = 0; i < 32; i++) {
        const uint32_t carry = remainder >> 31;
        remainder = (remainder << 1) | (value >> 31);
        value <<= 1;
        const uint32_t subtract = carry | (uint32_t)(remainder >= divisor);
        remainder -= divisor & (0 - subtract);
        quotient = (quotient << 1) | subtract;
    }
    return quotient;
}
