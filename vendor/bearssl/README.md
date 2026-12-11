# BearSSL 0.6

Unmodified source and headers from the [BearSSL 0.6 release](https://bearssl.org/bearssl-0.6.tar.gz).
The release archive has SHA-256
`6705bba1714961b41a728dfc5debbe348d2966c117649392f8c8139efc83ff14`.

Only the sources required by the signer and its BearSSL reference tests
are included. The headers follow the upstream include chain. See
[LICENSE.txt](LICENSE.txt) for the upstream MIT license. The signer builds
its P-384 and P-521 comb tables from the vendored curve constants.
