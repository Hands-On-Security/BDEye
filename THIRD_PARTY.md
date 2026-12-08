# Third-party policy and notices

BDEye's parser implementation is independent. No Dislocker GPL implementation
files or mechanically translated functions are included. Public format facts,
Microsoft API documentation and the supplied independent reversing report guided
the code. Source research and development-only differential tooling do not become
runtime dependencies.

Runtime dependencies use permissive licenses. The pinned full inventory is in
[docs/DEPENDENCIES.md](docs/DEPENDENCIES.md) and machine-readable
[docs/dependencies.json](docs/dependencies.json); copied package license/notice
files are under docs/third-party-licenses and belong in distributed packages.
Cargo.lock records exact versions and registry checksums. The optional EWF feature
is isolated and disabled by default.

Primary choices: serde/serde_json for typed serialization; clap for CLI; uuid for
Windows GUID encoding; chrono for exact FILETIME conversion; sha2 for SHA-256;
crc32fast for CRC32; RustCrypto aes/ccm for authenticated metadata-key decryption;
zeroize for temporary key buffers; RustCrypto cms/der/x509-cert for bounded CMS and certificate
parsing; Google authenticode 0.6.0 (MIT/Apache-2.0) for the PE digest walk;
RustCrypto rsa/sha1/sha2 for public-key signature verification; libc for query-only Unix IOCTLs. These avoid a native OpenSSL/VC runtime
installation. This is not a claim that every dependency has been security audited.

The optional Apache-2.0 ewf 0.4.10 reader adds pure-Rust decompression/cache/threading.
Its public corpus tests were repeated at the adapter boundary against independent
libewf values. Large hostile acquisition validation remains outstanding. No
libewf code or native library is linked into BDEye.

Research-only materials:

- libbde format document: GNU FDL 1.3+, read as reference, not bundled wholesale.
- Dislocker: GPL source used as a behavioral reference for numerical-password
  derivation and authenticated VMK/FVEK datums; no implementation code is included.
- Dissect FVE: AGPL reference schema/behavior and development-only differential tool.
- Signify/cryptography/asn1crypto: optional development-only signature oracles and fixture generation; not shipped or invoked at runtime.
- libbde/libewf Python bindings: development-only external validation; not shipped.
- Supplied Microsoft binaries: proprietary, local read-only data, excluded from Git.
- Supplied report/script: user-provided research inputs, excluded from distribution.
- Microsoft CA certificates: downloaded only for fingerprint identity/reference;
  the distribution bundles identity/hash facts, not fetched executables.

BDEye's original code is GPL-3.0-only with an author-attribution term. See
[LICENSE-NOTICE.md](LICENSE-NOTICE.md). Third-party code and notices retain the
licenses listed above.


RSA operations in BDEye are verification with public keys; private-key signing or
decryption is not exposed. The dependency's private-operation timing risks do not
justify claiming a private-key crypto capability here. Algorithms and resource
limits are explicit; there is no dependency-security-audit claim.
