# Test corpus

`synthetic/` contains deterministically generated, non-acquired images with no
real keys or personal data. `scripts/generate-fixtures.py` reproduces them from
public binary layouts and the supplied report's synthetic backup/hint examples.
It is a development utility, not a runtime or ordinary Rust-test dependency.

- partition.raw: three identical CRC-valid metadata copies, TPM plus two numerical
  protectors, separate MSA/file/printed records, masked hint, unknown datum.
- disk-gpt512.dd and disk-gpt4096.dd: whole disks with valid primary/backup GPTs.
- divergent.raw: a changed second copy with CRC mismatch.
- tpm-binding.raw and tpm-sha1.raw: version-1 TPM binding extensions with SHA-256
  and SHA-1 expected PCR 7/11 values, respectively, and linked PCR-info records.
  Seven synthetic labeled event digests replay to PCR 7; PCR 11 has no events
  and remains zero. Sealed-blob bytes are inert text. The generator computes the
  expected digests independently using Python hashlib; no acquired measurements
  or TPM secrets are included.
- tpm-multiple-bindings.raw: one TPM protector with a primary `0x0006` +
  `0x001e` binding and an additional `0x0022` V1 binding, each with its own
  reciprocal PCR-info record. The additional sealed payload is inert text.
- keymaterial.raw: three valid metadata copies with disposable encrypted test
  keys; copy 2 has a distinct FVEK while sharing the VMK and recovery password.
  `keymaterial-expected.json` records the synthetic values. The development-only
  generator uses PyCryptodome and is not needed by Rust tests or BDEye itself.
- clear-key.raw: the same three-copy key chain with an additional unprotected
  clear-key protector. Inspection must alert and derive the VMK, per-copy FVEK
  and numerical recovery password without a supplied credential.
- clear-key-128.raw: the same clear-key chain using a 16-byte AES-128-CCM
  clear key instead of a 32-byte AES-256-CCM clear key.
- malformed-copy.raw: destroyed second information signature.
- manifest.json: deterministic SHA-256 and synthetic provenance.

`expected/` holds external-oracle facts/hashes, not external evidence bytes.
`local/` is ignored for private case fixtures. Do not commit acquired evidence,
Microsoft executables or the commissioned report without distribution permission.
Optional EWF validation uses BDEYE_EWF_CORPUS.

The opt-in `bdeye-core` private-evidence test expects the owner's
`BitLockerHeader.bin.001` and `bootmgfw.efi` in `BDEYE_LOCAL_FIXTURES`. It checks
two available real metadata copies, per-protector Printed backup association,
validation padding and the boot manager's verified 2023 signing chain link.
No private files, GUIDs or timestamps are embedded in the test source.

```sh
BDEYE_LOCAL_FIXTURES="$PWD/auxiliary material/WindowsArtifacts" cargo test --locked -p bdeye-core --test local_evidence -- --ignored
```

The test is specific to these supplied fixtures; an arbitrary WindowsArtifacts
folder is not expected to satisfy its assertions. A second ignored test requires
`BL-Header-MSACC.001` and `x64-bootmgfw.efi` in that same folder. It checks three
identical copies, file/MSA backups, the stored hint against direct source UTF-16LE
bytes, and the x64 boot manager's verified 2011 issuer link. No actual hint or
case identifier is committed.


`signed-pe.bin` is an inert synthetic PE layout with a valid SHA-256/RSA signature
and a two-certificate test chain. `scripts/generate-pe-fixture.py` uses fresh
disposable RSA keys (not retained), so regeneration changes its full-file hash.
Ordinary Rust tests consume the committed fixture, without Python. Its certificate
name deliberately resembles a Microsoft CA; fingerprint/chain classification must
still say Unknown. Expected public hashes are in expected/authenticode-cross-validation.json.
