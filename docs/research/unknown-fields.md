# Known gaps and unresolved semantics

| Area | Current status / next evidence |
|---|---|
| Backup flags beyond 0x3 | UNKNOWN; raw retained, obtain Windows-version-tagged examples |
| Backup category beyond known five | UNKNOWN semantic value; keep numeric, warn on multi-bit record |
| Common datum +6 | Report treats as flags; older public doc says version. Preserve raw, do not conflate with backup flags |
| Dataset +38 upper encryption word | Preserved without inferred meaning |
| VMK_INFO +32 word/lower protector bits | Retained; need version-specific evidence |
| Record cardinality/history | Keep all records; observed writer replaces same-category hint, no history inferred |
| TPM sealed/asymmetric payloads | PCR selection and expected final values are typed; sealed/asymmetric key blobs remain opaque without TPM authorization/key material. |
| TPM protector datum `0x001e` | Identified as TPM encoded blob extension, linked to PCR information and expected final values. See [research note](tpm-datum-001e.md). |
| Windows diagnostic values `0x16`, `0x1f` | `0x16` has an 88-byte fixed header but no verified field meaning. `0x1f` is mismatched-binding information with fields named by the driver's ETW writer; individual flag/status bit encodings remain unproved. See [header audit](header-completeness.md). |
| PCR unseal diagnostic `0x20` | Driver confirms the fixed fields and nested PCR records. Its presence in the normal on-disk header has not been demonstrated. |
| Hardware FVEK `0x21` | Driver confirms the record mode at +10 and key children. The actual FVEK algorithm is in child role `0x27`; hardware-wrap behavior depends on platform support. |
| TPM encoded blob info `0x22` | Driver confirms the fixed fields and nested final-PCR-value and encoded-blob arrays. Some status/ID meanings remain raw pending stronger evidence. |
| Boot-record reserved/boot-code spans | Exact bytes retained by layout; executable boot code has no simple scalar interpretation. |
| EOW / area extensions | Headers/bitmaps and common extensions typed; descriptor CRC coverage, later extension meanings and conversion-log semantics still need real evidence |
| Corrupt Vista first metadata locator | No blind scan/repair; other copies may not be discoverable |
| GPT backup table | No fallback/repair; primary CRC is checked; invalid GPT header can stop discovery |
| PE signatures/chain/timestamp/revocation | RSA/image/content/link mathematics verified; ECDSA/PSS, timestamp, trust policy and revocation not implemented |
| TPM implementation topology | Native PNP/CPU/SMBIOS observations collected; corroborated hypotheses at most Medium; no real hardware validation |
| Device metadata on Linux/macOS | Size/sectors queried; Linux sysfs model/serial best effort; macOS identity enrichment beyond size/sectors remains unavailable |
| EWF image geometry/segments | Adapter does not expose backend's ordered segment inventory or geometry |

Real modern BitLocker partitions have since been inspected, including the owner's
`HoS-Windows-BitLockered.dmg`; see [validation status](../VALIDATION.md). Version-1/Vista,
To Go, TPM+PIN/startup-key combinations and diagnostic-record interpretations still
require matching real fixtures. Do not silently upgrade synthetic tests into
OBSERVED_REAL_VOLUME.
