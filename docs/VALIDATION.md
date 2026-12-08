# Validation status

This page separates checks run on the current source from earlier independent
format comparisons. A successful build or synthetic test does not establish
physical-device or WinFE behavior.

## Current source checks (2026-12-08)

On macOS ARM64 with Rust 1.90.0, the current checkout passed:

```sh
cargo fmt --all --check
cargo clippy --locked --workspace --all-targets --all-features -- -D warnings
cargo test --locked --workspace --all-features
cargo build --locked --release --bin bdeye --all-features
```

The all-feature workspace run passed 75 tests. Two tests needing private
BitLocker/PE fixtures and one needing the separate EWF comparison corpus were
ignored by default. Those inputs are not bundled with the repository. The release
build here is a macOS ARM64 executable; it does not validate the six GitHub target
packages or their runtime behavior.

The release executable was run read-only against
`HoS-Windows-BitLockered.dmg`. It found the GPT BitLocker partition at
`0xd900000`, three byte-identical and CRC-valid metadata copies, XTS-AES-128,
one TPM protector selecting PCR 7/11 and one numerical recovery protector with
a recorded Saved-to-file backup. The disk-wide inspection found the EFI boot
manager and verified its image, signed-content and RSA signature mathematics;
platform trust was not evaluated. The README's text examples come from this run.
`dump-metadata` on the same image wrote one exact-byte `.bin`, one synthetic
`.raw` and both manifests. Its JSON manifest lists all three physical metadata
locations and two artifacts. The export directory was removed after this check.

## Feature evidence

| Area | What has been checked | Boundary |
|---|---|---|
| GPT/MBR, sector sizes and metadata copies | Synthetic 512/4096-byte layouts, malformed data, byte-identical and divergent copies; real HoS image | A matching CRC is not authenticity. |
| Key-material derivation | Synthetic recovery password → VMK → FVEK and VMK → recovery password/FVEK; wrong credentials and divergent FVEKs | No real recovery password/VMK decryption result is claimed here. |
| Clear-key alert | Synthetic clear keys, authenticated VMK/FVEK/recovery password and captured reboot flags | No real suspended volume has been validated. |
| Backup records and hints | Real partial BitLocker metadata with Printed, Saved-to-file and Microsoft-account records; masked hint checked against source bytes | A recorded success does not prove the external backup still exists. |
| TPM binding `0x001e` and `0x0022` | Windows writer/boot-reader analysis, HoS image PCR-value replay, synthetic single/multiple-binding and malformed-record tests | Replay is internal consistency, not a live TPM comparison or proof of source authenticity. |
| Metadata export | Exact `.bin` bytes and relocated `.raw` carrier tested synthetically and on the real HoS image; earlier carriers compared with Dissect FVE and libbde | The synthetic carrier is an analysis file, not a mountable volume. |
| Boot signatures | Synthetic and supplied Microsoft PE files compared with Signify/cryptography; real HoS image boot manager inspected | Firmware policy, revocation and certificate trust are not decided. |
| E01/EWF | Sampled ranges of public single- and multi-segment EWF/EWF2 images matched libewf | Broad acquisition-vendor and full-image validation remains open. |
| Windows and Linux builds | Native GitHub jobs run for pushes and published releases; local cross-target checks | No physical disk, WinFE boot or live host TPM run has been validated. |

The [TPM datum analysis](research/tpm-datum-001e.md) records the Windows functions,
binary hashes and image replay behind the `0x001e` interpretation. The
[backup-record analysis](research/recovery-backup-metadata.md),
[clear-key evidence](research/clear-key.md) and
[recovery-password derivation](research/vmk-recovery-password.md) describe their
respective formats and test limits.

## Independent comparisons and build records

- [PE signature comparison](../testdata/expected/authenticode-cross-validation.json):
  Signify/cryptography results for synthetic and supplied Microsoft binaries.
- [Metadata export comparison](../testdata/expected/export-cross-validation.json):
  Dissect FVE and libbde results for the earlier three-carrier exporter. Current
  exports collapse byte-identical copies to one carrier.
- [EWF comparison](../testdata/expected/ewf-libewf-oracle.json): sampled ranges
  checked against libewf. The optional corpus test is ignored when the corpus is
  absent.

## Release checks still requiring target hardware

Run the packaged Windows MSVC binary inside the actual WinFE image, inspect
read-only physical disks and volumes, compare device geometry and identifiers
against acquisition records, and exercise the current-host TPM path on hardware.
Controlled volumes should cover TPM combinations, clear-key suspension, multiple
recovery protectors, divergent copies and backup outcomes. Test a real ESP and
representative segmented EWF acquisitions on the platforms where they will be
used. See the [release checklist](RELEASE-CHECKLIST.md).

Known parser and verification limits are recorded in
[unknown fields](research/unknown-fields.md),
[EWF scope](research/e01.md) and
[boot-signature scope](research/secure-boot-signatures.md).
