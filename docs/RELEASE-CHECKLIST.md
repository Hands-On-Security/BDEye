# Release checklist

Use this checklist for each student or public package. Record the commit and
archive hash tested on the target platform; a local build does not establish that
the packaged Windows executable works in the class's WinFE environment.

## Source and package

1. Confirm `main` contains the intended code, documentation and synthetic
   practice files. Keep acquired disks, Windows binaries, case reports and local
   toolchains out of the repository and package.
2. Review [BDEye licensing and attribution](../LICENSE-NOTICE.md), third-party notices
   and the pinned dependency inventory for the exact commit being released.
3. Run formatting, Clippy, workspace tests and the all-feature release build as
   described in [BUILDING.md](BUILDING.md). Check `bdeye --help`, `--version`,
   text output and JSON output from that executable.
4. Verify the six native GitHub build jobs for the release tag. Retain the job
   URLs, archive names and SHA-256 sidecars. Compare each downloaded archive with
   its sidecar before distributing it.

## Forensic behavior

5. On the HoS image, run `partitions`, `inspect --partition 3` and `inspect
   --offset 0xd900000`. Confirm the BitLocker start, three matching metadata
   copies, XTS-AES-128, TPM PCR 7/11 and recorded Saved-to-file backup. Verify the
   source hash is unchanged.
6. On the synthetic corpus, test numerical recovery-password and VMK input,
   divergent FVEKs, clear-key alert, damaged metadata and `dump-metadata`. Check
   that JSON stays machine-readable and reports are never overwritten.
7. On a controlled Windows lab volume, compare protector IDs, backup categories
   and key derivation with Windows administration output. Include a suspended
   volume: verify the clear-key alert and any flag-encoded captured reboot count.
   If no counter is encoded, `unknown` is the correct offline result.
8. Check boot-manager signature fields separately from firmware trust. A verified
   RSA signature does not establish Secure Boot acceptance.

## Target environment

9. Boot the actual WinFE image and run the packaged Windows MSVC binary. Check
   `devices --partitions`, a direct disk, a direct volume and the practice image.
   Compare geometry, model, serial and partition offsets with acquisition records.
10. Confirm the environment's write-blocking method and write reports only to a
    separate case-output device. BDEye requests read-only access but cannot stop
    another process from modifying the source.
11. Test optional EWF/E01 and host-TPM paths on the platforms where the class
    will use them. Record unsupported functions and any missing Windows APIs.
12. Follow the [student guide](STUDENT-GUIDE.md) using the extracted package
    without a source checkout or network connection.

The release record should contain the date, tester, commit, BDEye version,
package hash, platform and WinFE build, test commands, exit codes, relevant
expected and actual results, source write-blocking method and unresolved issues.
Keep private case identifiers and acquired bytes in case records, not public issues.

GitHub Actions builds and packages on pushes to `main`, pull requests, manual
dispatch and published releases. A published release triggers the six native jobs
from its tag; checked packages are attached only after all jobs pass. The workflow
does not choose a release tag or publish one from a normal push.
