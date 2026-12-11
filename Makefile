CC = clang
HOST_CC ?= cc
OBJCOPY ?= llvm-objcopy
QEMU ?= qemu-system-riscv32
GO ?= go
PYTHON ?= python3
CURVE ?= P-384
SDK ?= .deps/tkey-libs
BEAR ?= vendor/bearssl
LIBECC ?= .deps/libecc
-include config.mk

RVFLAGS := --target=riscv32-unknown-none-elf -march=rv32iczmmul -mabi=ilp32 -mcmodel=medany -mno-relax
CFLAGS_COMMON := -std=c99 -Os -ffunction-sections -fdata-sections -Isigner
RV_TEST_ARCH := -march=rv32iczmmul_zicsr
RVCC := $(CC) $(RVFLAGS) -ffreestanding -Isigner/compat
RVLINK := $(RVFLAGS) -fuse-ld=lld -nostdlib -Wl,--gc-sections
BEAR_RV_OPT := -O3 -flto
BEAR_FLAGS := -I$(BEAR)/inc -I$(BEAR)/src -Ibuild
BEAR_SRC := $(addprefix $(BEAR)/src/, \
 int/i31_add.c int/i31_bitlen.c int/i31_decmod.c int/i31_decode.c int/i31_encode.c \
 int/i31_fmont.c int/i31_iszero.c int/i31_modpow.c int/i31_montmul.c int/i31_muladd.c \
 int/i31_ninv31.c int/i31_rshift.c int/i31_sub.c int/i31_tmont.c \
 int/i32_div32.c codec/ccopy.c ec/ec_keygen.c ec/ec_pubkey.c ec/ec_p256_m31.c ec/ec_secp256r1.c ec/ec_secp384r1.c ec/ec_secp521r1.c \
 ec/ecdsa_i31_bits.c ec/ecdsa_i31_sign_raw.c hash/sha2small.c hash/sha2big.c hash/dig_size.c \
 mac/hmac.c rand/hmac_drbg.c codec/dec32be.c codec/enc32be.c codec/dec64be.c codec/enc64be.c)
LIBECC_FLAGS := -I$(LIBECC)/include -DLIBECC_TEST -DWORDSIZE=32 \
 -DWITH_LIBECC_CONFIG_OVERRIDE -DWITH_CURVE_SECP256R1 -DWITH_CURVE_SECP384R1 -DWITH_CURVE_SECP521R1 \
 -DWITH_SIG_DECDSA -DWITH_HASH_SHA256 -DWITH_HASH_SHA384 -DWITH_HASH_SHA512 -DWITH_HMAC
LIBECC_SRC := $(foreach dir,curves fp nn hash sig utils,$(wildcard $(LIBECC)/src/$(dir)/*.c))
SDK_LIBS := $(SDK)/libcrt0.a $(SDK)/libcommon.a
BEAR_BACKEND := signer/ecdsa.c signer/fixed_base.c $(BEAR_SRC)
BEAR_HEADERS := signer/ecdsa.h build/comb_tables.h $(wildcard $(BEAR)/inc/*.h) \
 $(BEAR)/src/config.h $(BEAR)/src/inner.h
BASE_SOURCE := $(BEAR)/src/ec/ec_prime_i31.c
ifeq ($(VERBOSE),1)
TEST_SUFFIX := -verbose
TEST_FLAGS := -DTEST_VERBOSE
endif
QEMU_ARGS := -machine virt -cpu rv32,m=false,zmmul=true -icount shift=0,align=off,sleep=off \
 -bios none -display none -serial stdio -monitor none -kernel

.PHONY: all verify-checksum help test test-rv32 test-client hardware-client test-device clean
all: verify-checksum

help:
	@printf '%s\n' \
	  'Run ./build.sh first to fetch and build pinned dependencies.' \
	  '  all              Build the TKey app and verify its SHA-256 checksum.' \
	  '  verify-checksum  Compare the built app with the SHA-256 reference in the repository.' \
	  '  test             Run host cryptographic and client tests.' \
	  '  test-rv32        Check both libraries and measure instructions and stack in QEMU.' \
	  '  test-client      Run NIST CAVP and Wycheproof verification tests in Go.' \
	  '  VERBOSE=1        Show individual test cases for host and QEMU tests.' \
	  '  hardware-client  Build the TKey client.' \
	  '  test-device      Load the app, touch once, and verify CURVE (default P-384).' \
	  '  clean            Remove local build outputs.' \
	  '  help             Show this help.'

build:
	mkdir -p $@

build/comb_tables.h: tools/comb_tables.py $(BEAR)/src/ec/ec_secp384r1.c $(BEAR)/src/ec/ec_secp521r1.c | build
	$(PYTHON) tools/comb_tables.py $(BEAR)/src/ec 6 4 > $@.tmp
	mv $@.tmp $@

build/tkey-ecdsa-signer.elf: signer/main.c signer/memory.c $(BEAR_BACKEND) $(BEAR_HEADERS) $(BASE_SOURCE) signer/app.lds $(SDK_LIBS) | build
	$(RVCC) $(CFLAGS_COMMON) $(BEAR_RV_OPT) -Wall -Wextra $(BEAR_FLAGS) -I$(SDK)/include $(RVLINK) \
	  -T signer/app.lds -Wl,-Map,$(@:.elf=.map) -Wl,-u,_start $(filter-out $(BASE_SOURCE),$(filter %.c %.a,$^)) -o $@

build/tkey-ecdsa-signer.bin: build/tkey-ecdsa-signer.elf
	$(OBJCOPY) -O binary $< $@

verify-checksum: build/tkey-ecdsa-signer.bin tkey-ecdsa-signer.bin.sha256
	shasum -a 256 -c tkey-ecdsa-signer.bin.sha256

build/bear-test$(TEST_SUFFIX): tests/vectors.c $(BEAR_BACKEND) tests/vectors.h $(BEAR_HEADERS) $(BASE_SOURCE) tests/test_log.h | build
	@$(HOST_CC) $(CFLAGS_COMMON) $(TEST_FLAGS) -Wall -Wextra $(BEAR_FLAGS) $(filter-out $(BASE_SOURCE),$(filter %.c,$^)) -o $@

build/bear-extra-test$(TEST_SUFFIX): tests/extra_vectors.c tests/extra_vectors.h $(BEAR_BACKEND) $(BEAR_HEADERS) $(BASE_SOURCE) tests/test_log.h | build
	@$(HOST_CC) $(CFLAGS_COMMON) $(TEST_FLAGS) -Wall -Wextra $(BEAR_FLAGS) $(filter-out $(BASE_SOURCE),$(filter %.c,$^)) -o $@

build/fixed-base-test$(TEST_SUFFIX): tests/fixed_base_test.c $(BEAR_BACKEND) $(BEAR_HEADERS) $(BASE_SOURCE) tests/test_log.h | build
	@$(HOST_CC) $(CFLAGS_COMMON) $(TEST_FLAGS) -Wall -Wextra $(BEAR_FLAGS) $(filter-out $(BASE_SOURCE),$(filter %.c,$^)) -o $@

build/libecc-test$(TEST_SUFFIX): tests/vectors.c $(LIBECC_SRC) $(LIBECC)/src/external_deps/rand.c $(LIBECC)/src/external_deps/print.c tests/vectors.h tests/test_log.h | build
	@$(HOST_CC) $(CFLAGS_COMMON) $(TEST_FLAGS) $(LIBECC_FLAGS) -DWITH_STDLIB $(filter %.c,$^) -o $@

test: build/bear-test$(TEST_SUFFIX) build/bear-extra-test$(TEST_SUFFIX) build/libecc-test$(TEST_SUFFIX) build/fixed-base-test$(TEST_SUFFIX) test-client
	@./build/bear-test$(TEST_SUFFIX)
	@./build/bear-extra-test$(TEST_SUFFIX)
	@./build/libecc-test$(TEST_SUFFIX)
	@./build/fixed-base-test$(TEST_SUFFIX)

build/bear-rv32$(TEST_SUFFIX).elf: tests/start.S tests/runtime.c tests/vectors.c signer/memory.c $(BEAR_BACKEND) tests/vectors.h $(BEAR_HEADERS) $(BASE_SOURCE) tests/test_log.h | build
	@$(RVCC) $(CFLAGS_COMMON) $(TEST_FLAGS) $(BEAR_RV_OPT) $(BEAR_FLAGS) $(RVLINK) $(RV_TEST_ARCH) -Wl,-Ttext=0x80000000 $(filter-out $(BASE_SOURCE),$(filter %.c %.S,$^)) -o $@

build/bear-extra-rv32$(TEST_SUFFIX).elf: tests/start.S tests/runtime.c tests/extra_vectors.c tests/extra_vectors.h signer/memory.c $(BEAR_BACKEND) $(BEAR_HEADERS) $(BASE_SOURCE) tests/test_log.h | build
	@$(RVCC) $(CFLAGS_COMMON) $(TEST_FLAGS) $(BEAR_RV_OPT) $(BEAR_FLAGS) $(RVLINK) $(RV_TEST_ARCH) -Wl,-Ttext=0x80000000 $(filter-out $(BASE_SOURCE),$(filter %.c %.S,$^)) -o $@

build/libecc-rv32$(TEST_SUFFIX).elf: tests/start.S tests/runtime.c tests/vectors.c $(LIBECC_SRC) tests/vectors.h tests/test_log.h | build
	@$(RVCC) $(CFLAGS_COMMON) $(TEST_FLAGS) -Itests/compat $(LIBECC_FLAGS) $(RVLINK) $(RV_TEST_ARCH) -Wl,-Ttext=0x80000000 $(filter %.c %.S,$^) -o $@

test-rv32: build/bear-rv32$(TEST_SUFFIX).elf build/bear-extra-rv32$(TEST_SUFFIX).elf build/libecc-rv32$(TEST_SUFFIX).elf
	@printf '%s\n' 'Hex counts in curve order P-256, P-384, P-521. Each run ends with peak observed stack bytes.'
	@printf '%s\n' 'BearSSL (public key then signing per curve):'
	@$(QEMU) $(QEMU_ARGS) build/bear-rv32$(TEST_SUFFIX).elf
	@printf '%s\n' 'libecc (32-bit words, signing only):'
	@$(QEMU) $(QEMU_ARGS) build/libecc-rv32$(TEST_SUFFIX).elf

	@printf '%s\n' 'Additional BearSSL RFC 6979 and NIST vectors (final hex value is stack bytes):'
	@$(QEMU) $(QEMU_ARGS) build/bear-extra-rv32$(TEST_SUFFIX).elf

test-client: | build
ifeq ($(VERBOSE),1)
	@cd client && $(GO) test -v -count=1 ./...
else
	@log=$$(mktemp build/client-tests.XXXXXXXX); \
	  trap 'rm -f "$$log"' EXIT; \
	  if (cd client && $(GO) test -v -count=1 ./...) > "$$log" 2>&1; then \
	    awk '/TEST SUMMARY: / {sub(/^.*TEST SUMMARY: /, ""); print}' "$$log"; \
	  else cat "$$log"; exit 1; fi
endif

hardware-client: | build
	cd client && $(GO) build -o ../build/tkey-ecdsa-sign .

test-device: verify-checksum hardware-client
	./build/tkey-ecdsa-sign -test-device -curve "$(CURVE)" -port "$(TKEY_PORT)"

clean:
	rm -rf build
