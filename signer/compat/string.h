// String and memory declarations for the freestanding build.
#ifndef TKEY_COMPAT_STRING_H
#define TKEY_COMPAT_STRING_H

#include <stddef.h>

void *memcpy(void *restrict dst, const void *restrict src, size_t length);
void *memmove(void *dst, const void *src, size_t length);
void *memset(void *dst, int value, size_t length);
int memcmp(const void *left, const void *right, size_t length);
size_t strlen(const char *string);

#endif
