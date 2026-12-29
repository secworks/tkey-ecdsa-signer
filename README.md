# TKey ECDSA signer


An ECDSA P-256, P-384 and P-521 signer application for the Tillitis
Tkey device.

## Status
First version completed. Tested on real HW, runs through a large
numbers of std test cases. Functionally correct. Not tested for
side-channels, not battle tested through usage. Be careful.

## Introduction
This is a cryptographic sign application for the
[Tillitis](https://www.tillitis.se/)
[Tkey](https://www.tillitis.se/products/tkey/) device.

The application implements the NIST ECDSA P-256, P-384 and P-521
curves as specified in NIST [FIPS 186-5, the Digital Signature
Standard (DSS)](https://csrc.nist.gov/pubs/fips/186-5/final).

The Tkey device application loaded onto the device supports
P-256/SHA-256, P-384/SHA-384 and P-521/SHA-512. The client application
running on the host loads the device application, selects a curve
after loading, hashes the input file and verifies the returned
signature using Go's standard library. Generating a signature requires a
physical touch on the Tkey device touch sensor.

## Cryptographic functionality
The application uses the [BearSSL](https://www.bearssl.org/) library
by Thomas Pornin for the actual ECDSA implementation.

Generator multiplication for P-256 uses BearSSL's specialised
implementation and fixed-base comb tables over its i31 field
operations. For P-384 and P-521 comb uses six columns and four
groups, with an affine table for each group.

Tables are generated at build time. The lookup scans every entry with
a mask instead of indexing by scalar bits. The first public-key
request selects the curve for the loaded app instance. The app derives
the scalar using HMAC-DRBG seeded with the application CDI, a
versioned label and the curve ID. BearSSL's key generation rejects
scalars outside the valid range.

The app uses the loader, framing, and touch approach from the sibling project, applications
- [TKey Ed448 signer](https://github.com/secworks/tkey-ed448-signer)
- [TKey Falcon signer](https://github.com/secworks/tkey-falcon-signer).

## Performance

Measured cycles:
| RV32/QEMU retired instructions | Original generic i31 | Optimised BearSSL |
| --- | ---: | ---: |
| P-256 public key | 18,609,327 | 5,317,303 |
| P-256 signing | 20,461,303 | 7,103,075 |
| P-384 public key | 46,618,179 | 10,573,126 |
| P-384 signing | 51,631,872 | 15,540,894 |
| P-521 public key | 97,497,588 | 22,468,703 |
| P-521 signing | 107,991,583 | 33,010,990 |


Measured performance on a Tkey device running at 18 MHz:
```
P-256: public key 0.909 s (16361906 device ticks)
P-256: signing 1.204 s (21674718 device ticks)
P-256: signature verified

P-384: public key 1.771 s (31874869 device ticks)
P-384: touch the TKey when it flashes green.
P-384: signing 2.584 s (46516855 device ticks)
P-384: signature verified

P-521: public key 3.724 s (67026738 device ticks)
P-521: signing 5.442 s (97956105 device ticks)
P-521: signature verified
```

## How to use

Use `make help` to list targets. P-384 is the default for an unselected
app. To select P-521, pass `-curve P-521` to the client or run
`make test-device CURVE=P-521`. For a first hardware run, reconnect the
TKey so the firmware loader is active.

```sh
./build/tkey-ecdsa-sign -curve P-384 -public-key-only > p384.pem
./build/tkey-ecdsa-sign -curve P-384 message.txt > message.sig
openssl dgst -sha384 -verify p384.pem -signature message.sig message.txt
```

When loaded onto the device started, the device application will
generate the keypair for the specified curve. Default curve is P-384.

The device LED is solid Yellow during key generation and Blue when
ready. The LED will flash Green when touch is needed to start the
signing operation.

Reload the same image to select a different curve.  The same TKey and
application binary produce the same keys when loaded with the same
firmware inputs, including any user-supplied secret.

The generated The signature is ASN.1 DER and the public key is in PEM
format. Pass `-port` to select the TKey's serial device.

### Signer identity and USS

The client constructs a USS prefix to separate file-signing identities
from SSH identities that use the same device app. Each curve has its
own prefix. P-384 is the default.

| Curve | USS prefix |
| --- | --- |
| P-256 | `tkey-ecdsa-signer:v1:p256` |
| P-384 | `tkey-ecdsa-signer:v1:p384` |
| P-521 | `tkey-ecdsa-signer:v1:p521` |

When loading the app, the client library hashes the prefix, one NUL byte
(`0x00`), and any user USS bytes with BLAKE2s and sends the digest to the
firmware. Use `-uss-file FILE` to append raw bytes from a file, or
`-uss-file -` to read them from stdin. With no user USS, the prefix and
NUL byte alone are used.

A running app continues to use its existing curve and signing key.
To change the curve or USS, or to apply the prefix after loading with
an older client, unplug and reconnect the TKey before loading the app
again.

## Build

The reference device binary is reproduced with LLVM 23.1.8. Put Clang,
LLD, `llvm-ar` and `llvm-objcopy` from that release on PATH, along with
Python 3.8 or later. Clang and LLD must use the same LLVM version for
the device build, which uses LTO. On macOS with Homebrew's versioned
LLVM and LLD installed, select them before building:

```sh
export PATH="$(brew --prefix llvm@23)/bin:$(brew --prefix lld@23)/bin:$PATH"
```

The client also requires Go 1.25 or newer. From a fresh checkout:

```sh
./build.sh
make hardware-client
```

The device binary is `build/tkey-ecdsa-signer.bin`. The repository root
contains its SHA-256 digest in `tkey-ecdsa-signer.bin.sha256`. The
default build verifies the image against this checksum, as does
`make verify-checksum`. Builds and `make clean` leave the reference file
in place.

BearSSL 0.6 is included in `vendor/bearssl/`. The bootstrap fetches the
pinned libecc and Tillitis SDK revisions into `.deps/`.

The binary is 109,732 bytes and include all three generator tables.

The optimised QEMU harness touched 4,604 bytes of stack during the
vector run. The device and optimised BearSSL RV32 test use `-O3
-flto`; the original and libecc figures use `-Os`. QEMU counts
instructions; run `make test-device` for current physical TKey
timings.  Physical side-channel resistance has not been evaluated. The
public NIST fixtures provide conformance checks and do not grant CAVP
validation.

## Tests

The project use a large number of tests from RFC 6979, NIST CAVP, FIPS
18-5, Wycheproof and libecc to verify the functionality and
compatibility with other implementations. Tests can be executed with
the following make targets:

```sh
make test
make test-rv32
make test-device
```

`make test` runs the host C and Go suites. `make test-rv32` runs the C
suites on QEMU's RV32 Zmmul core with integer division disabled.
`make test-client` runs the Go suite alone. Fixtures are included in the
repository, so the test runners use local files.

The default test output reports the checks run and their case counts.
Use `make test test-rv32 VERBOSE=1` to print the C test case labels and
Go subtests. `make test-client VERBOSE=1` limits the verbose run to Go.
Use the default QEMU run for instruction and stack comparisons.

| Fixtures | Coverage | Runner |
| --- | --- | --- |
| RFC 6979 Appendix A.2.5–A.2.7 | Exact public points and deterministic signatures for the `sample` and `test` messages on all three supported curve/hash pairs | BearSSL host and RV32; the three original `sample` cases also run against libecc |
| NIST ACVP DetECDSA FIPS 186-5 | 33 cases, checking both affine public coordinates and exact deterministic `r\|s` | BearSSL host and RV32 |
| NIST CAVP ECDSA | 30 `KeyPair.rsp` and 45 `SigGen.txt` public points derived from the supplied private scalars | BearSSL host and RV32 |
| NIST CAVP ECDSA | 45 `SigVer.rsp`, 45 positive `SigGen.txt` verification cases and 36 `PKV.rsp` public-point checks | Go host |
| Wycheproof ECDSA | 2,390 valid and invalid signatures in fixed-width P1363 or DER encoding | Go host |

The curve/hash pairs are P-256/SHA-256, P-384/SHA-384 and P-521/SHA-512.
The host C suite also compares optimised public points against upstream
i31 for edge cases, sparse scalars, and derived keys. The Go P1363 tests
exercise the same public-key decoding and signature verification paths
as the client. The DER tests exercise Go's verifier for the file format
the client emits.

For `test-device`, replug into loader mode first and touch once.  The
client loads the shared image and verifies a signature on the selected
curve.  Set `TKEY_PORT` when you need to select a specific serial
device.  The client reports the device time spent generating the
public key and signing. The public-key time is recorded when the
client first selects the curve.  Signing time starts after touch. The
device reads its countdown timer around each operation, and the
measurements exclude serial I/O and host-side verification. The client
prints raw ticks and seconds using the nominal 24 MHz (Castor) or 18
MHz (earlier hardware) timer rate.

### libecc comparison tests

[libecc](https://github.com/libecc/libecc) is used to access and verify additional tests.

`make test` and `make test-rv32` each compile and run a libecc variant
of our `tests/vectors.c`. libecc is a test dependency only. The TKey
device image uses BearSSL, and the Go client verifies signatures with
Go's standard library.

The libecc test variant uses libecc's P-256, P-384 and P-521 curve
parameters and C APIs to:

- Import the curve parameters and the RFC test private key, then derive
  and export the public point as affine coordinates.

- Hash the message with SHA-256, SHA-384 or SHA-512 and sign it using
  libecc's deterministic ECDSA implementation (`DECDSA`).

The test harness compares the public coordinates and raw signature with the
RFC 6979 values in `tests/vectors.h`. The inputs and expected results
come from RFC 6979, and the harness is part of this repository.

## Device protocol

The app reports `tk1 ecds`, protocol version 1. It uses the Tillitis
Framing Protocol. Lengths below exclude the framing header byte.

| Request | Code and frame length | Response |
| --- | --- | --- |
| App identity | `0x09`, 1 byte | `0x0a`, 32 bytes, 8-byte name, little-endian uint32 version and nominal timer rate in Hz, then the active curve ID |
| Public key | `0x01`, 4 bytes, curve ID | `0x02`, 128 bytes, compressed SEC 1 point followed by its little-endian uint32 tick count |
| Sign digest | `0x07`, 128 bytes, curve ID then digest | `0x08` then `0x0c`, 128 bytes each, fixed-width big-endian R and S, with a little-endian uint32 tick count after S |

Curve IDs 1, 2 and 3 mean P-256, P-384 and P-521, respectively.  The
app reports its active curve ID at identity data offset 16. Zero means
no curve has been selected. The first valid public-key request selects
a curve. Once selected, the app rejects requests for other curves
until reloaded. Signing requires an earlier public-key request.  The
respective scalar widths are 32, 48 and 66 bytes.

Both signature frames use the request ID. The timer rate is a
little-endian uint32 at offset 12 in the identity data after the
response code. A zero rate indicates that the device app does not
supply timing data. Requests and replies are padded with zeroes by the
sender. A touch timeout returns a framing NOK. The device app has no
ROM hash command.

## Licenses

The project license is BSD-2-Clause. The dependency sources fetched
by the bootstrap include their upstream notices. BearSSL uses MIT.
libecc is available under BSD or GPLv2.

## References

- [RFC 6979](https://www.rfc-editor.org/rfc/rfc6979#appendix-A.2) supplies
  the test keys, messages and signatures. The additional `test` cases
  are stored in `tests/extra_vectors.h`.

- [NIST ACVP DetECDSA](https://github.com/usnistgov/ACVP-Server/tree/c719d09ba78c58c8a2083f0967c23fafb2e088bc/gen-val/json-files/DetECDSA-SigGen-FIPS186-5)
  supplies the matching standard, non-component cases in
  `internalProjection.json`. SP 800-106 groups expect randomized
  message processing and are outside the device's signing interface.

- [NIST CAVP ECDSA
  archive](https://csrc.nist.gov/Projects/cryptographic-algorithm-validation-program/digital-signatures#test-vectors)
  supplies the legacy cases. Signatures use supplied nonces and are
  tested through verification. The deterministic signing API derives
  its nonce.

- [C2SP Wycheproof](https://github.com/C2SP/wycheproof/tree/c0cfeee0654850a5f407628a00381e6e685227cd/testvectors_v1)
  supplies six ECDSA fixtures, one per encoding for each curve/hash
  pair. The JSON in `client/testdata/` retains all case IDs, messages,
  signatures, expected results and public keys from those fixtures.
  The Apache-2.0 license is included alongside them.

---
