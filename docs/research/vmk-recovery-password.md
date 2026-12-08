# Numerical recovery password, VMK and FVEK derivation

## Scope and evidence

This is a read-only metadata-key workflow. BDEye never selects an authoritative
copy, mounts a volume, decrypts sectors or writes to the evidence source. It
requires a complete, structurally parsed and CRC-valid metadata copy. CRC32 is a
format check; AES-CCM tag verification establishes that a supplied or derived key
authenticates the particular encrypted datum.

Primary references inspected in October 2026:

- Dislocker [`recovery_password.c`](https://github.com/Aorimn/dislocker/blob/develop/src/accesses/rp/recovery_password.c),
  [`stretch_key.c`](https://github.com/Aorimn/dislocker/blob/develop/src/accesses/stretch_key.c),
  [`vmk.c`](https://github.com/Aorimn/dislocker/blob/develop/src/metadata/vmk.c),
  [`fvek.c`](https://github.com/Aorimn/dislocker/blob/develop/src/metadata/fvek.c)
  and [`decrypt.c`](https://github.com/Aorimn/dislocker/blob/develop/src/encryption/decrypt.c).
  These were used to establish format and algorithm behavior, not copied or
  mechanically translated. Dislocker is GPL and is not linked into BDEye.
- The supplied `auxiliary material/bitlocker-recovery-password-decryptor.py`
  establishes the reverse path: VMK is the AES-256-CCM key for an encrypted
  recovery record; after authentication, the first 12 plaintext bytes are a
  key-datum header and the following 16 bytes are eight little-endian values.
- The supplied partial metadata fixture contains a numerical protector with a
  16-byte stretch salt, an encrypted 44-byte VMK datum, and nested encrypted
  recovery records of 28 and 44 ciphertext bytes. This confirms the parser
  hierarchy and record sizes, but no captured VMK or recovery password was
  supplied to validate actual decryption of that private fixture.

## Forward path

Each of eight six-digit groups must be below 720896, divisible by 11 and satisfy
the decimal check digit. Dividing each group by 11 yields a 16-bit unsigned
integer; concatenate its little-endian bytes to form the 16-byte raw password.
SHA-256 of those 16 bytes seeds a 1,048,576-round chain. Each round hashes an
88-byte structure: previous 32-byte result, initial 32-byte password hash,
16-byte protector salt and little-endian 64-bit round counter. The final
32-byte result is the AES-256-CCM key for the protector's encrypted VMK datum.
The authenticated plaintext is a type-1 key datum containing a 32-byte VMK.
That VMK authenticates and decrypts each root FVEK datum (role 3 or 12). FVEK
algorithm must agree with the dataset encryption method. All matching protectors
and physical copies retain their provenance and separate key values.

## Reverse path

A supplied 32-byte VMK first authenticates FVEK datums. Within each numerical
protector's stretch container, a role-18 encrypted datum authenticating under
that VMK and containing a 16-byte type-1 key payload represents the raw recovery
password. Multiply each little-endian 16-bit value by 11 and print it as six
digits; join eight groups with hyphens. BDEye then runs the forward derivation
to confirm that password opens the same protector VMK. Other encrypted child
records are not interpreted as recovery passwords. If a valid VMK authenticates an FVEK but the
recovery record is unavailable, the report retains the VMK/FVEK and marks the
recovery password unavailable. An authenticated recovery password without an
authenticated FVEK is similarly retained as a partial result.

## Reproduction and limits

`scripts/generate-keymaterial-fixture.py` uses development-only PyCryptodome to
independently AES-CCM-encrypt deterministic, disposable keys into
`testdata/synthetic/keymaterial.raw`. The second CRC-valid metadata copy has a
different FVEK while sharing the same VMK and recovery password. The CLI tests
assert both directions, all copy labels and keys, invalid recovery groups, wrong
credentials and unchanged evidence bytes. Run:

```sh
cargo test --locked -p bdeye-cli --test cli keymaterial
bdeye keymaterial recovery testdata/synthetic/keymaterial.raw --password-file recovery.txt --json
bdeye keymaterial vmk testdata/synthetic/keymaterial.raw --vmk-file vmk.txt --json
```

This validates the implementation against an independently generated synthetic
cryptographic fixture, not a real-volume unlock. Cases using other protector
families, malformed authentic plaintexts and every historical FVEK algorithm
need additional real or independent fixtures. Key equality across copies is
observable; whether Windows would use any one copy is not inferred.
