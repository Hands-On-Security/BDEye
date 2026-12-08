# Builds and WinFE deployment

## Normal builds

Rust 1.90.0 is pinned by rust-toolchain.toml; Cargo.lock pins resolved dependencies.

```
cargo fmt --all --check
cargo clippy --locked --workspace --all-targets --all-features -- -D warnings
cargo test --locked --workspace --all-features
cargo build --locked --release --bin bdeye
cargo build --locked --release --bin bdeye --features ewf
```

The optional EWF adapter adds pure-Rust decompression/threading dependencies, not a
native DLL. No runtime dependency on libewf, libbde, Dislocker or Python is present.
Those tools are development-only comparison oracles.

`scripts/cargo-local` selects a workspace-local toolchain under `tmp/` when one
has been prepared on the development host. It is not an installation script;
other builders should use the pinned Rust toolchain through normal `cargo`.

## Targets

- x86_64-pc-windows-msvc
- aarch64-pc-windows-msvc
- x86_64-unknown-linux-musl
- aarch64-unknown-linux-musl
- x86_64-apple-darwin
- aarch64-apple-darwin

The Linux packages are statically linked against musl, so they do not depend on
the host's glibc version.

On a macOS build host with Xcode Command Line Tools, MinGW-w64 and a running
Docker daemon, run `scripts/build-all.sh` to build the macOS, Windows x86-64 and
Linux x86-64 CLI binaries in one step. ARM64 Windows and Linux binaries come from
CI only. The script installs the needed Rust targets, builds both macOS architectures
locally, cross-builds Windows x86-64 with MinGW, and builds Linux x86-64 inside
the versioned `rust:1.90.0` Docker image. It writes named binaries and `SHA256SUMS`
to `output/binaries/`. It uses `--all-features`, including EWF support. Docker
may download its image on the first run.

The script's Windows output is a MinGW build. For WinFE deployment, the native
Windows MSVC build in CI remains the preferred choice because it statically
links the CRT. The script does not execute the cross-built Windows or Linux
binaries; test them on their target platforms before deployment.

Use a native platform builder for release linking. `cargo check --target ...` only
checks target-specific code; it does not produce or execute a target binary.
GitHub Actions runs native checks/tests and packages the EWF-enabled build on each
platform. Native GitHub runs are recorded in [VALIDATION.md](VALIDATION.md).
Download the matching artifact from a successful run in the repository's
Actions tab, extract it, and check the archive against its `.sha256` sidecar.
Packages include docs, synthetic practice data and dependency notices. Ordinary
CI artifacts expire after 14 days; release assets are attached to the published
release after the native jobs succeed.

Publishing a GitHub release triggers the same six native build/test jobs from
the release tag. Only after all six succeed does the workflow verify the package
checksums and attach all archives and checksum sidecars to that release. Publish a
release from a tag at the desired commit on `main`; the workflow file must already
exist on the repository's default branch. No release is created automatically by a
push, so publishing the release remains the explicit distribution step.

## Windows / WinPE / WinFE

Use MSVC (x86_64, or aarch64 for ARM64 devices) and `.cargo/config.toml`'s
`+crt-static`. ARM64 WinPE cannot emulate x64, so ARM64 devices need the
aarch64 build. Build tools are needed on
the build host only. The target system needs the executable and normal Windows
system APIs, not a separately installed VC runtime. Copy third-party notices with
the package. The first native CI MSVC release import review found only Windows system DLLs;
actual deployment on WinFE remains outstanding. See VALIDATION.md.

Disk access uses read-only `OpenOptions` with read/write **sharing**, which does
not grant write access to BDEye. Sharing is necessary for Windows volume handles.
No disk attributes, offline state, read-only flags, volume locks or mounts change.
Length is queried using IOCTL_DISK_GET_LENGTH_INFO, sector size from geometry and
STORAGE_ACCESS_ALIGNMENT_DESCRIPTOR, optional model/serial/bus from storage
properties. Missing optional descriptors are warnings. Missing essential device
length is an explicit error; a device's reported sector size is not ignored.

TPM discovery dynamically loads TBS from System32 only. Minimal PE images without
TBS still support disk inspection. Only fixed TPM 1.2/2.0 GetCapability commands are submitted; they read public
manufacturer/vendor/version properties. Optional SetupAPI (dynamically loaded),
SMBIOS and CPUID add device/platform observations. ACPI data is
queried without modifying firmware. No PowerShell, WMI, CIM or .NET is required.
WinPE optional-component names/availability vary; verify TBS availability against
the chosen ADK/WinFE build before promising TPM enrichment.

## Provenance

The text header and `--version` show the package version and build ID. In a Git
checkout the ID is the first 12 commit hex digits, with `-dirty` for an uncommitted
build. Without Git metadata, it is `build-` plus `SOURCE_DATE_EPOCH` or the build
clock's Unix seconds. Reports/manifests include this ID, the full Git commit when
available, build target, dirty state and SOURCE_DATE_EPOCH when provided. Runtime
report time is UTC. For release builds, start from a committed clean checkout.
Build-time Git status can become stale in an incremental development build;
`cargo clean -p bdeye-core` forces its
build script to resample. A build date is not invented when SOURCE_DATE_EPOCH is
absent. No runtime update/version check contacts the network.
