# BDEye

**BitLocker evidence inspection by [Hands-On Security](https://hands-on-security.com).**
Project page: [hos.direct/bdeye](https://hos.direct/bdeye).

BDEye examines a disk image or device without mounting the BitLocker volume. It
shows partition boundaries, metadata copies, key protectors, recovery-backup
records, TPM PCR bindings and EFI boot-manager signatures. Given a numerical
recovery password or VMK, it authenticates and displays the VMK, recovery password
and FVEK values that can be derived from the metadata. A clear-key protector
triggers a prominent alert and automatic key derivation.

The commands below read the source. Reports and metadata exports are written only
when you request an output path.

## Examine a BitLocker image

This output was captured from the Hands-On Security Windows image. The image is
not bundled; run these commands from its directory or set `IMAGE` to its path.
The bracketed build ID varies by binary; the examples use a placeholder.

```sh
IMAGE="HoS-Windows-BitLockered.dmg"
bdeye partitions "$IMAGE"
```

```text
       .--------.
   ----<  o  o  >----
       '--------'
         BDEye v1.0.0 [<build-id>]

BitLocker evidence, made readable.
by Hands-On Security | hands-on-security.com
Based in Switzerland, teaching internationally

Use only on systems and evidence you are authorized to examine.

PARTITIONS | HoS-Windows-BitLockered.dmg
  Scheme: gpt | 4 partitions

  Partition 1
    EFI System Partition | Basic data partition
    Start: 0x100000 | Size: 200.0 MiB

  Partition 2
    Microsoft Reserved | Microsoft reserved partition
    Start: 0xc900000 | Size: 16.0 MiB

  Partition 3 | BITLOCKER
    Microsoft Basic Data | Basic data partition
    Start: 0xd900000 | Size: 118.3 GiB

  Partition 4
    Windows Recovery
    Start: 0x1da1000000 | Size: 743.0 MiB
```

The BitLocker volume starts at `0xd900000`. Inspecting that offset gives the
protector and copy summary without boot-manager output:

```sh
bdeye inspect "$IMAGE" --offset 0xd900000
```

```text
       .--------.
   ----<  o  o  >----
       '--------'
         BDEye v1.0.0 [<build-id>]

BitLocker evidence, made readable.
by Hands-On Security | hands-on-security.com
Based in Switzerland, teaching internationally

Use only on systems and evidence you are authorized to examine.

INSPECT | HoS-Windows-BitLockered.dmg

BITLOCKER VOLUME | offset 0xd900000
  Metadata copies: 3/3 structurally parsed and CRC-valid

  Metadata copies 1, 2, 3
    Volume state: Encrypted → Encrypted
    Volume ID: 619b1e8c-6de1-4ab7-867c-390a314f8934
    Encryption: XTS-AES-128 (0x8004)

    TPM
      Protector ID: 9f0f70ce-b00f-4ed9-b7e4-e4213c12fe77
      Modified: 2026-01-27 17:19:40.846 UTC
      TPM platform validation PCRs: 7 (Secure Boot state), 11 (BitLocker access control)

    Numerical Recovery Password
      Protector ID: 3c3757ed-1ed8-47f3-8ed0-c29917a1f300
      Modified: 2026-01-27 17:20:08.058 UTC
      Recovery backup: Saved to file (recorded success)
```

The three metadata copies have identical captured bytes, so BDEye prints one
decoded result and keeps all three source locations in expert and JSON output.
“Saved to file” is a recorded backup outcome; it does not reveal the file path or
prove the backup still exists. The PCR numbers describe this protector's platform
validation profile, not the TPM of the machine running BDEye.

Use `bdeye inspect "$IMAGE" --partition 3` to include the partition summary and
EFI boot-manager analysis in the same report. Use `--expert` to see source offsets,
raw metadata, TPM binding details and stored PCR values; use `--json` for the
structured report.

## Recover and compare key material

Supply an eight-group BitLocker recovery password directly:

```sh
bdeye keymaterial recovery "$IMAGE" --partition 3 --password '<eight-six-digit-groups>'
```

The command authenticates the password against matching protectors before showing
the VMK and FVEK. With a captured 32-byte VMK, use:

```sh
bdeye keymaterial vmk "$IMAGE" --partition 3 --vmk '<64-hex-characters>'
```

That path attempts to recover the numerical password and FVEK. Both commands
report which metadata copy supplied a result. If copies differ, compare the FVEKs
before concluding that the volume encryption key remained the same. `--copy 2`
selects one physical copy. `--json` includes the authenticated values and offsets.

For a runnable command with a known password, the bundled **synthetic** image has
disposable keys:

```sh
bdeye keymaterial recovery testdata/synthetic/keymaterial.raw \
  --password 002816-008470-014124-019778-025432-031086-036740-042394 --copy 1
```

```text
       .--------.
   ----<  o  o  >----
       '--------'
         BDEye v1.0.0 [<build-id>]

BitLocker evidence, made readable.
by Hands-On Security | hands-on-security.com
Based in Switzerland, teaching internationally

Use only on systems and evidence you are authorized to examine.

KEY MATERIAL | testdata/synthetic/keymaterial.raw

VOLUME 0x0 | metadata copy 1
  AUTHENTICATED KEY CHAIN
    RECOVERY PASSWORD  002816-008470-014124-019778-025432-031086-036740-042394
    Recovery key ID   12345678-1234-5678-9abc-def012345678
    VMK  000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f
    FVEK (algorithm 0x8005): 202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f
```

The [test-data guide](testdata/README.md) explains the fixture and its
deliberately divergent second copy.

## Other useful commands

| Command | Result |
|---|---|
| `bdeye devices --partitions` | List accessible disks, geometry, partition boundaries and BitLocker signatures. |
| `bdeye metadata tree "$IMAGE" --partition 3` | Show the typed metadata hierarchy, raw datum bytes and offsets. |
| `bdeye metadata search "$IMAGE" --partition 3 Microsoft` | Find matching metadata names and values with source paths. |
| `bdeye dump-metadata "$IMAGE" --partition 3 --out case-metadata` | Write exact captured metadata `.bin`, synthetic analysis `.raw` and provenance manifests to a **new** directory. |
| `bdeye boot "$IMAGE"` | Examine the EFI boot manager and its embedded signatures. |
| `bdeye inspect "$IMAGE" --host-tpm` | Add TPM observations from the **current** machine; ordinary image inspection does not query it. |

Forensic images can be RAW/DD or, in EWF-enabled builds, E01/EWF. Keep all E01
segments together. Windows, macOS and Linux builds also accept directly accessible
devices. A physical disk may require administrator or root privileges. BDEye opens
sources for reading and does not set disk attributes, unlock a volume, mount it or
decrypt its files.

## Read the result

- **Clear key:** a critical alert appears when an unprotected clear-key protector
  is present. `OFFLINE ACCESS CONFIRMED` requires authenticated VMK and FVEK
  derivation; the alert then prints available keys and verified recovery passwords.
  A captured reboot counter is shown when the protector flags encode one.
- **Metadata copies:** CRC32 checks structure, not authenticity. Byte-identical
  copies share one decoded view; divergent copies remain separate, with no copy
  chosen as authoritative.
- **TPM binding:** normal output shows selected PCR indices. Expert and JSON output
  can show stored expected PCR values, linked measurement records and replay
  results. A replay match checks internal consistency of the saved records; it
  does not compare them with a live TPM. See the [TPM datum research](docs/research/tpm-datum-001e.md).
- **Boot signatures:** image digest, signed content, RSA signature and certificate
  links are checked separately. Firmware Secure Boot policy, revocation and trust
  are outside the offline result.

`--json` writes one JSON document to stdout without a text banner.
`--report case.json` writes a new JSON file alongside normal text or JSON output. These
reports can contain plaintext recovery passwords, VMKs, FVEKs and clear keys.
Existing report paths and export directories are never overwritten. See
[metadata export details](docs/research/metadata-export.md) for the carrier layout
and manifest fields.

## Exit status

| Code | Meaning |
|---:|---|
| 0 | Command completed; check any reported warnings. |
| 2 | Invalid command or input. |
| 3 | Source access or I/O failure. |
| 4 | Unsupported source or unavailable boot feature. |
| 5 | No recognized BitLocker volume. |
| 6 | Incomplete, malformed or inconsistent BitLocker metadata; a partial report may still be available. |
| 8 | Report or export failure. |

## Build and documentation

Rust 1.90.0 is pinned. From a checkout:

```sh
cargo build --locked --release --bin bdeye --all-features
cargo test --locked --workspace --all-features
./target/release/bdeye --help
```

`scripts/build-all.sh` produces local macOS, Windows x86-64 and Linux x86-64
executables when its build dependencies are installed. Published GitHub releases
run native build and test jobs for six targets. See [build and WinFE instructions](docs/BUILDING.md).

- [Student guide](docs/STUDENT-GUIDE.md): practice image and Windows/WinFE use.
- [Validation](docs/VALIDATION.md): tested behavior and remaining gaps.
- [Release checklist](docs/RELEASE-CHECKLIST.md): package and lab checks.
- [Architecture](docs/ARCHITECTURE.md) and [research notes](docs/research/):
  parser boundaries and format evidence.
- [License and Hands-On Security attribution](LICENSE-NOTICE.md) (GPLv3-only).
- [Third-party licenses](THIRD_PARTY.md).
