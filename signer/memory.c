// memmove for BearSSL in the freestanding builds.
#include <stdint.h>
#include <string.h>

// Move bytes safely when source and destination overlap.
void *memmove(void *dst, const void *src, size_t length) {
    uint8_t *out = dst;
    const uint8_t *in = src;
    if ((uintptr_t)out <= (uintptr_t)in) {
        for (size_t i = 0; i < length; i++) {
            out[i] = in[i];
        }
    } else {
        while (length > 0) {
            length--;
            out[length] = in[length];
        }
    }
    return dst;
}
