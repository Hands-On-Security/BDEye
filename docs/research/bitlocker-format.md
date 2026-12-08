# BitLocker format implementation notes

Basis: **PUBLIC_SPECIFICATION** [libbde format documentation](https://github.com/libyal/libbde/blob/main/documentation/BitLocker%20Drive%20Encryption%20(BDE)%20format.asciidoc),
retrieved 2026-10-04; **SUPPLIED_REVERSE_ENGINEERING_REPORT** p. 2;
**DISSECT_BEHAVIOR** outer schema/CRC comparison. Implemented independently from
binary layouts, without translating GPL functions.

Modern volume header: 512-byte boot sector, signature at +3, all common BIOS
parameter-block fields +11..+35 and FAT-style extension fields +36..+89,
recognition GUID +160 and three u64 LE volume-relative offsets +176/+184/+192.
Recognized GUIDs: 4967d63b-2e29-4ad8-8399-f6a339e3d001 and used-space-only
92a84d3b-dd80-4d0e-9e4e-b1e3284eaed8. FAT BitLocker To Go uses recognition +424,
pointers +440/+448/+456. Vista starts with EB 52 90 and has metadata-1 cluster
number +56; subsequent pointers come from its information header. The Vista
NTFS-like extension +36..+83 is decoded separately. Boot code, reserved spans,
jump bytes and the sector trailer are retained exactly. Vista is not real-volume
validated and damaged first-copy discovery has no scan fallback. See the
[header coverage audit](header-completeness.md) for the complete field map and
Windows-binary evidence.

Information header is 64 bytes: signature +0, encoded size u16 +8, version u16
+10, state words +12/+14 and three pointers +32/+40/+48. In Vista v1, +16..+31
are reserved and +56 is the MFT-mirror cluster. In modern v2, +16 is encrypted
volume size, +24 a raw conversion field, +28 volume-header sectors and +56 the
volume-header offset. Version 3 currently uses the modern layout provisionally.
Versions 2/3 encode body size in 16-byte units; v1 uses bytes. The body begins
at the information header and ends before the validation structure. CRC32 covers
that exact body. Validation trailer starts with u16 size/version and u32 CRC.
Cryptographic validation datums in its trailing bytes are retained but not verified.

Dataset begins information +64. u32 LE fields: Size +0, Version +4, StartOffset
+8, EndOffset +12. GUID +16, nonce counter +32, encryption low u16 +36 and upper
u16 +38, creation FILETIME +40. BDEye traverses StartOffset..EndOffset after
containment checks. Older public docs describe +12 as size copy; the supplied
report establishes traversal semantics. Upper encryption bits are preserved
without claiming an unsupported meaning.

Datum common header is 8 bytes. Typed values cover key bytes, UTF-16, stretch
parameters, use-key container, encrypted CCM nonce/tag/blob, VMK_INFO, external
key info, area descriptors, backup/account records, PCR measurement records,
GUID and generic-data records, provisioning information, PCR-unseal diagnostics,
hardware FVEK and TPM blob information. Asymmetric/unknown payloads remain raw
with their role/type/offset context. The key-material
commands authenticate and decrypt supported numerical-recovery, VMK and FVEK
datums. Inspection also follows an observed clear-key protector automatically,
with copy-specific authenticated results. Neither path decrypts volume sectors.

For TPM bindings with the newer extension, the primary dataset can hold the
complete **stored PCR extension input chain for selected PCRs**. The TPM
protector's type `0x0006` selects PCR indices; its type `0x001e` carries saved
final PCR digests and a GUID link to a separate type `0x001d` PCR-info record.
That record nests type `0x001c` per-PCR sequences containing ordered type
`0x001b` events, each with a measurement digest and optional label. BDEye
replays these digests against the saved final values. This is not the full raw
TCG measured-boot event log: the header need not contain unselected PCRs or
the original event payloads from which the saved digests were computed. See
[the binary and image analysis](tpm-datum-001e.md).

VMK_INFO includes GUID datum+8, modification FILETIME +24, unknown u16 +32,
protection u16 +34, children +36. Known family values include clear 0, TPM 0x100,
external 0x200, TPM+external 0x300, TPM+PIN 0x500, TPM+PIN+external 0x700,
numerical 0x800 and password 0x2000. Combination names follow the documented
protector bit relationships; real fixtures for combinations remain needed. Lower
bits are not discarded. External-key info has GUID +8, timestamp +24, children +32.

Encryption values 0x8000..0x8005 map to historical CBC/diffuser, CBC and XTS 128/256
variants. Unknown values remain numeric. GUIDs use Windows mixed-endian decoding.
FILETIME uses exact 100 ns conversion and retains raw ticks/semantic labels.

SHA-256 copy identification covers the entire captured body plus declared
validation trailer, when valid length/bounds permit. This is separate from body
CRC. For unreadable/malformed copies the report explicitly states captured size
and errors; a 64-byte prefix hash is not represented as a complete-block hash.
No entire disk is automatically hashed.

GPT primary header and array CRCs are checked, partition arithmetic is bounded,
and 512/4096 RAW GPT layouts are inferred before a documented 512-byte MBR
fallback. Backup GPT repair/automatic fallback and unallocated-volume scanning
are not implemented. CRC failures leave visible warnings, not trusted assertions.

## Extended interpretation added after 492f398

**PUBLIC_SPECIFICATION / PUBLIC_RESEARCH_LAYOUTS / SYNTHETICALLY TESTED.**
The public libbde format, Dislocker's datum header definitions (layout reference
only), and Dissect's published FVE schema were compared without incorporating
implementation functions. Types 0x00–0x15 and 0x18 now have semantic names; unsupported
asymmetric/exported/public-key payloads remain explicitly opaque, with all bytes.

Additional typed fields:

| Value type | Datum-relative layout interpreted |
|---|---|
| 0x0001/3/4 | Key algorithm u16 +8, flags u16 +10; original combined u32 retained |
| 0x0006 | PCR-selection bitmap u32 +8, remaining sealed blob +12 |
| 0x0007 | 40-byte validation entries: type u16, policy u16, BCD type u32, 32-byte hash |
| 0x000a | flags u32 +8, 32-byte read/modify/write signature +12, child datums +44 |
| 0x000b | error/status u32 +8/+12, GUIDs +16/+32, flags u32 +48, trailing bytes |
| 0x0010/11/13 | u32 +8 plus trailing bytes; no unsupported semantic meaning assigned |
| 0x0012 | 20-byte concatenated-hash buffer +8 plus trailing bytes |
| 0x0014 | u64 +8 plus trailing bytes |
| 0x000f | volume-header range +8/+16; extension +24: version, size, unknown word, flags, conversion-log range, sector sizes |

Key flag labels (enhanced PIN 0x4, enhanced crypto 0x10, PBKDF2 0x40) come from
published research schemas; unknown bits remain explicit. These are parser labels,
not implemented KDFs. Area-extension conversion-log labels likewise follow the
research schema; libbde marks some meanings tentative. No conversion engine runs.
Common datum +6 remains neutral `flags_raw`: the supplied report and older public
specification differ in terminology. No interpretation of its unknown bits is invented.

Dataset header extension and unused bytes, typed validation-trailer datums,
partition-relative datum offsets, state names and role names are exposed. Physical
copy comparison excludes provenance offsets from semantic comparisons and records
up to 4096 differing fields per pair, with an explicit truncation indicator. Raw
copy hashes remain authoritative for byte equality, including padding/unknown data.
This never picks, merges or repairs a copy.

## Used-space-only metadata

The used-space-only recognition GUID enables two u64 volume-relative EOW descriptor
pointers at boot +200/+208. The parser follows each independently. It interprets
FVE-EOW headers, block-map headers and both FVE-EOWBR bitmap records per map, including
sequence numbers, LSB-first encrypted-block counts, record CRC32 and unknown words.
Neither bitmap is selected as authoritative by BDEye. All captured bytes/hashes and
absolute/partition offsets survive parsing errors. Conversion-log offsets/sizes
are exposed; log replay and sector conversion are outside inspection scope.

Bounds: descriptor size u16, at most 64 map offsets, physical sectors 512–65536,
records at most 1 MiB, 16 MiB total record reads per descriptor. Future larger maps
produce explicit errors instead of uncontrolled reads. Descriptor checksum coverage
is marked not evaluated pending real-volume evidence; bitmap/header CRC32 uses the
public format's zeroed-checksum-field rule. Synthetic tests cover both records,
CRC corruption, exact bit counts and truncation. No real EOW volume was supplied.

## Validation allocation padding observed in real metadata

**OBSERVED_REAL_VOLUME / DISSECT_BEHAVIOR (2026-10-04).** Two identical available
copies in the owner's private partial partition have a 15,968-byte body and a
49,568-byte version-2 validation allocation: 8-byte validation header, one complete
80-byte encrypted datum, then 49,480 zero bytes. Dissect independently accepts both
copies and their body CRCs. BDEye preserves the final all-zero unused span in
`validation_padding`, including raw bytes and source/partition/metadata offsets.
Only the trailing malformed all-zero span is recognized this way; legitimate
zero-ending ciphertext is not trimmed, nonzero malformed tails still fail, and
normal dataset datum parsing remains strict. Copy SHA-256 still covers the full
captured body plus declared validation allocation. See the synthetic regression
and opt-in private-evidence test; no private bytes are redistributed.
