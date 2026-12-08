# BDEye student quick-start

BDEye reads BitLocker metadata without booting or mounting the installed Windows
system. Use the instructor-supplied package for your platform. It includes the
executable, this guide, license notices and small synthetic practice images.
No installation, Python, Dislocker, FUSE or network connection is required to run it.
The instructor should validate the package on the class's WinFE image and hardware.
See [validation status](VALIDATION.md).

## First five minutes: practice image

Extract the complete package. Open a command prompt in that folder. On Windows:

```bat
bdeye.exe --version
bdeye.exe inspect testdata\synthetic\partition.raw
bdeye.exe metadata tree testdata\synthetic\partition.raw
bdeye.exe metadata search testdata\synthetic\partition.raw 0x0015
bdeye.exe metadata search testdata\synthetic\partition.raw @
bdeye.exe inspect testdata\synthetic\partition.raw --report practice-report.json
bdeye.exe dump-metadata testdata\synthetic\partition.raw --out practice-export
```

On Linux/macOS use `./bdeye` and forward slashes. The practice image is synthetic;
its account hints, GUIDs and backup events describe no real person or disk.
Each report filename and export directory must be new. A `.raw` export is a
transformed analysis carrier; the matching `.bin` preserves captured metadata.
The export manifest explains every transformation and hash.

Expected observations: three identical metadata copies, TPM and two numerical
recovery protectors, separately associated backup records, and a masked hint.
The presence of recovery protectors does not mean normal boot requires recovery.
Normal text groups repeated metadata. Use `--expert` to inspect physical offsets,
hashes and raw datum records; `--json` preserves decoded copies and all physical
source locations.

## Examine a lab disk in WinFE

Start in the instructor's validated WinFE environment and identify the lab disk
by its model, serial and size. Disk numbers can change between machines/boots.
`bdeye.exe devices --partitions` lists every disk with these details, its drive
letters and which partitions carry a BitLocker signature.
Keep output on the designated case-output drive, separate from source evidence.

```bat
bdeye.exe devices --partitions
bdeye.exe partitions \\.\PhysicalDrive0
bdeye.exe inspect \\.\PhysicalDrive0
bdeye.exe inspect \\.\PhysicalDrive0 --partition 3 --report E:\case01\inspection.json
bdeye.exe metadata tree \\.\PhysicalDrive0 --partition 3
bdeye.exe dump-metadata \\.\PhysicalDrive0 --partition 3 --out E:\case01\metadata
```

Replace the disk, partition and output paths with the values for your lab. Create
the parent case directory first. Administrator privileges may be needed for device
reads. BDEye never automatically elevates or changes disk write-blocking attributes.
Application-level read-only access does not prevent another application or the OS
from writing to evidence; the instructor's acquisition environment handles that.

Image files work the same way:

```bat
bdeye.exe inspect "E:\case01\disk.dd"
bdeye.exe inspect "E:\case01\partition.raw"
bdeye.exe inspect "E:\case01\case.E01" --json
```

E01 requires an EWF-enabled build (the CI packages enable it). Keep all segments
in the same folder. Split RAW `.001/.002` images are not automatically joined;
opening `.001` reads that file alone. A partial capture may still contain useful
metadata, but missing copies must remain reported as missing.

## Interpret the result

- **Metadata copies:** three independent locations; matching CRCs are structural
  checks, not cryptographic authenticity. Divergent copies are never repaired or
  automatically selected as authoritative.
- **Clear-key alert:** a clear-key protector stores an unprotected key that can
  decrypt the VMK. When BDEye authenticates the VMK and FVEK, the alert says
  `OFFLINE ACCESS CONFIRMED` and displays available recovery passwords with their
  full recovery key IDs. Shared credentials are shown once; distinct FVEKs are
  labeled by metadata copy. An
  observed but damaged protector is labeled unverified. If the clear-key flags
  encode a reboot count, BDEye shows the captured value; otherwise it says
  `unknown`. An offline snapshot cannot establish the machine's current state.
- **Recorded recovery backup:** Windows recorded a category/status. Success does
  not prove the cloud copy, file or printout still exists. Printed includes PDF
  printers. Saved to file does not disclose the filename or path.
- **Microsoft-account hint:** the displayed asterisks are stored in the evidence.
  BDEye does not reconstruct the missing characters.
- **Times:** decoded UTC plus raw FILETIME in JSON. These reflect the examined
  system's clock when written, which can be wrong. Do not adjust raw timestamps
  silently; record any independently established clock offset in your case notes.
- **Unknown data:** retained with bytes and offsets in expert/JSON output.
- **JSON/reports:** can contain plaintext clear keys, VMKs, FVEKs and recovery
  passwords. Use the lab's normal
  case-data handling procedure. No online lookups or telemetry occur.

## Boot signing and the current host TPM

```bat
bdeye.exe boot \\.\PhysicalDrive0 --json
bdeye.exe boot "E:\case01\bootmgfw.efi" --file --json
bdeye.exe tpm --expert --report E:\case01\host-tpm.json
bdeye.exe inspect \\.\PhysicalDrive0 --host-tpm --json
```

The disk command reads the EFI filesystem; `--file` analyzes an already extracted
PE file. A valid signature verifies mathematics, not acceptance by firmware's
Secure Boot policy. Read trust and validity fields separately. `inspect` does
not collect the current host TPM by default; use `--host-tpm` to include it.
TPM results describe the machine running BDEye, not necessarily the machine
that produced an image. TPM protector metadata read from the image is always
part of the evidence report.
Unavailable TPM enrichment does not prevent BitLocker inspection.

## When something fails

Use `--verbose`, retain stderr and save JSON. Exit code 6 means incomplete,
malformed or inconsistent metadata; the partial report can still be useful.
See the [README exit-code table](../README.md#exit-status).
Do not change evidence attributes or repair a disk to make a warning disappear.
Record the exact BDEye version, command, platform, error and relevant source offsets
when reporting an issue to the instructor. Share acquired evidence only through
the course's approved private channel.
