# Parser fuzzing

Install cargo-fuzz and a nightly toolchain, then run from the repository root:

```
cargo +nightly fuzz run datums -- -max_len=65536
cargo +nightly fuzz run headers -- -max_len=1048576
cargo +nightly fuzz run pe -- -max_len=1048576
```

Targets call bounded parsers directly. The datum target reaches backup/hint decoding,
including malformed UTF-16 and nested records, plus EOW descriptors/bitmaps. These targets compile with Rust 1.90.0 on macOS ARM64; a sustained
fuzz campaign has not yet been performed. The separate fuzz/Cargo.lock pins
development-only fuzzing dependencies (libfuzzer-sys: MIT OR Apache-2.0, arbitrary:
MIT OR Apache-2.0, jobserver: MIT OR Apache-2.0); they are not linked into bdeye. Ordinary tests include bounded
malformed inputs and deterministic mutations. Do not put private evidence in a
committed fuzz corpus.
