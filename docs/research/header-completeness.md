# BitLocker header coverage audit (2026-11-11)

## Scope and evidence

This audit covers the 512-byte on-disk BitLocker boot sector, the three
information/dataset copies, their validation allocations, and nested datums. It
does **not** claim every Windows release or undocumented future value has been
decoded. The parser retains exact source bytes, offsets and type IDs where a
meaning is unproved.

Evidence used:

- [libbde's public format description](https://github.com/libyal/libbde/blob/main/documentation/BitLocker%20Drive%20Encryption%20%28BDE%29%20format.asciidoc), volume-header and metadata tables.
- [Dislocker source](https://github.com/Aorimn/dislocker), especially datum definitions and length rules. Its public definitions stop before several newer Windows values.
- The owner's supplied `fveapi.dll` and `fvevol.sys`, analyzed with Ghidra 12.1.2 through `ghidra-rpc`. Names below are PDB/public-symbol names in those binaries, not inferred labels.
- The owner's private `HoS-Windows-BitLockered.dmg`, inspected without modifying or redistributing it. Its three copies are byte-identical and CRC-valid; it exercises a modern boot record and nested TPM PCR information, but not Vista, To Go or the newly identified diagnostic records.

## Implemented layouts

The `VolumeHeader.boot_record` model decodes every specified BPB field and the
Vista NTFS-like or modern/To-Go FAT-like extension. It retains jump bytes,
reserved fields, both boot-code ranges and the sector trailer. Modern and To-Go
metadata pointers and used-space-only EOW pointers are decoded at their
layout-specific offsets. `raw_hex` retains all 512 bytes, so unknown boot code
is never treated as absent.

The information header decodes signature, size, version, state words and three
pointers. A versioned extension distinguishes Vista's reserved 16 bytes and MFT
mirror cluster from modern encrypted-volume size, raw conversion field,
volume-header sector count and volume-header offset. The dataset model exposes
its complete 48-byte fixed header, start/end boundaries, and separate raw
extension and unused spans. Validation allocation, CRC, padding and nested
records remain copy-specific.

Windows `FveDatumIsValidBounded` uses a 38-entry descriptor table for value
types `0x00..0x25` (entry `0x24` is null). Each entry specifies a minimum fixed
size and whether nested datums start after it. The table and constructors in
the supplied binaries support these newly decoded records:

| Value type | Verified fixed size | Evidence-backed interpretation |
|---|---:|---|
| `0x16` | 88 | Recognized fixed record; bytes remain labeled raw because neither public source nor the supplied driver assigns their meaning. |
| `0x17` | 24 | GUID at datum +8; `FveDatumGuidCreate`. |
| `0x19` | 84 | Generic data record: version +8, data length +10, two GUIDs +12/+28, 16-unit UTF-16 label +44, timestamp +76, payload +84; `FveDatumGenericDataRecordCreate`. |
| `0x1f` | 104, nested | Mismatched TPM binding diagnostic; `FveLogMismatchedBindingInfoDatum` and `FveDatumMismatchedBindingInfoV1IsValid`. The driver's ETW field names identify context flags, VMK and binding IDs, creation scenario, seal/mismatch times, PCR bitmap, validity statuses, mismatch flags and PCR, expected/observed algorithms, event counts/types and mismatched event index. |
| `0x20` | 29, nested | PCR unseal diagnostic: version +8, date/time +10, Secure Boot state +18, TCG log hash algorithm +19, `AllFinalPcrValuesPcrBitmap` +21 and `AllPcrDatasPcrBitmap` +25; `FveLogPcrUnsealInfoDatum` and its ETW field names. |
| `0x21` | 14, nested | Hardware FVEK: version +8, record mode +10, wrapped key role `0x27`, optional challenge key role `0x28`, optional auxiliary keys roles `0x2b`/`0x2c`. The actual FVEK algorithm is in child `0x27`, not in the mode field; `FveDatumHwFvekCreateV1`, `FveDatumHwFvekGetFveKeyType`, and the mode-1 verification path. |
| `0x22` | 60, nested | Additional TPM binding: version +8, binding GUID +10, seal FILETIME +26, scenario +34, algorithm +38, linked PCR-info GUID +40, PCR bitmap +56, nested final-PCR array (role `0x1f`) and sealed payload (role `0x29`); `FveDatumTpmEncBlobInfoV1Create`. |
| `0x23` | 40 | Default-PCR-profile provisioning info: version +8, reserved word +10, scenario +12, creation FILETIME +16, default PCR-profile GUID +24; `FveDatumProvisioningInfoCreate` and the caller's standalone-metadata read/update path. |
| `0x25` | 12 | 32-bit simple value from Windows descriptor table. |

Unknown/future versions of nested diagnostics retain their complete payload
without applying the version-1 child offset. Asymmetric/exported/public-key
datums `0x0c..0x0e` are length-bounded opaque blobs, as in Dislocker; interpreting
their encrypted or external key formats requires separate evidence and often
cryptographic material. Every datum retains the complete raw bytes regardless
of its typed interpretation.

For `0x1f`, the fixed-field order from the ETW writer is: context flags +10,
VMK-info GUID +14, binding GUID +30, creation scenario +46, seal time +50,
mismatch time +58, PCR bitmap +66, TCG-log validity +70, binding-datum
validity +74, mismatch flags +78, mismatched PCR +82, expected and observed
hash algorithms +86/+88, expected and observed event counts +90/+92,
mismatched event index +94, and expected and observed event types +96/+100.
Nested roles `0x24`/`0x25` carry expected/observed digests; `0x20`/`0x21`
carry their labels, and `0x1f` carries sealed PCR values in this diagnostic
context. These names come from the driver's event strings at
`fvevol.sys` image base +`0x339a8..0x33b84` and matching data descriptors,
not from guessed cryptographic behavior.

## Reproduction and limits

Run `bdeye inspect IMAGE --json` for structured fields and `bdeye metadata tree
IMAGE` for the complete datum hierarchy. `bdeye inspect IMAGE --expert` includes
the boot record and all raw copy bytes. The synthetic offset and Windows-record
regressions are in `crates/bdeye-bitlocker/tests/metadata.rs`.

The supplied image confirms the modern field offsets (512-byte sector, 8 sectors
per cluster, three valid copies, XTS-AES-128). It does not validate the new
diagnostic records on a real volume. No TPM-only bypass follows from these
records: PCR selections and expected values are metadata about the seal; the
sealed VMK remains protected by TPM authorization. A clear-key protector is a
separate, already supported offline unlock condition.

The clear-key protector's common datum flags also proved meaningful: bit
`0x0004` marks a reboot counter in the high byte. Windows `fveapi.dll` reads
and decrements that value in `FveGetClearKeyCounter` and
`FveDecrementClearKeyCounter`. BDEye now shows the captured count when present;
it does not represent a current live-machine count. See [clear-key evidence](clear-key.md).

Remaining evidence gaps are exact semantics of some reserved/diagnostic fields,
real Vista and To-Go samples, conversion-in-progress and EOW logs, metadata
version 3, and future Windows extensions. These gaps make a claim of total
semantic completeness unsupportable from the current evidence.
