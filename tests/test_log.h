// Optional case-level output for host and QEMU test binaries.
#ifndef TKEY_TEST_LOG_H
#define TKEY_TEST_LOG_H

#ifdef TEST_VERBOSE
#ifdef __riscv
void print_test_line(const char *text);
#define TEST_LOG(text) print_test_line(text)
#else
#include <stdio.h>
#define TEST_LOG(text) puts(text)
#endif
#else
#define TEST_LOG(text) ((void)0)
#endif

#endif
