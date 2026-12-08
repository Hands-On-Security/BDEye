# TPM datum `0x001e`: TPM binding extension and final PCR values

Status: **identified by Windows writer and boot-time reader; independently verified by replaying the image's PCR event digests**. Research date: 2026-10-27.

## Conclusion

Value type `0x001e` is Windows' **TPM encoded blob extension**, named `FveDatumTpmEncBlobEx` by the constructor and validator functions. It accompanies the sealed TPM blob in value type `0x0006`.

For the version-1 layout examined here, it records:

- A binding identifier.
- The binding's seal time.
- A binding creation-scenario number.
- The PCR hash algorithm.
- A reference to a separate PCR-info record.
- A nested array of the **individual final PCR digest values used for the binding**, ordered by increasing selected PCR index.

The boot manager retrieves these using `FveGetTpmBindingFinalPcrValues`. It compares the saved values against boot-time PCR reads, selects matching bindings, and records mismatch diagnostics. The extension is therefore operational metadata, not just an unused forensic annotation.

**The owner's hypothesis was right about PCR-state content.** The stored array is `PCR7_digest || PCR11_digest` in this sample. It is not `SHA(PCR7 XOR PCR11)`, nor one aggregate TPM policy digest. This conclusion comes from the actual Windows data flow and exact replay, not from assuming Windows must follow a generic policy formula.

The preceding version of this note was incomplete. Relevant binaries were already in `auxiliary material/`; the earlier inventory missed them. Its “unidentified” conclusion and its statement that Windows binaries were unavailable are superseded.

## Scope and evidence identity

Static analysis used Ghidra 12.1.2 through `ghidra-rpc`, existing and newly downloaded Microsoft public symbols, and a Python standard-library reader. The image was opened read-only. No Windows code was executed.

| Binary | Architecture / file version | Ghidra image base |
|---|---|---|
| `auxiliary material/fveapi.dll` | AMD64 / 10.0.26100.9278 | `0x180000000` |
| `auxiliary material/fvevol.sys` | AMD64 / 10.0.26100.9444 | `0x140000000` |
| `auxiliary material/WindowsArtifacts/bootmgfw.efi` | ARM64 / 10.0.28000.367 | `0x10000000` |

SHA-256 identities:

```text
fveapi.dll
3324ed8a6c49aea7dbbe9eebf09e7a5f96d7c6a407d00052accf4024a1c4cca0

fvevol.sys
bfa677bffc77df3ac5ee9233438773abfcaef658e496e0d562a7338129b8b442

bootmgfw.efi
04281e60cf80df2192de3e4c31851b62e5ae9de7c2d1fdc58ce6f62252d868a5
```

These are **different Windows builds**, not a proven matched set from the imaged machine. The common layout and its interpretation are corroborated by the independent image replay. Addresses below apply only to these hashed binaries.

The public PDB GUIDs are `5BC8F602-68F5-1134-3E62-C07C47D07008` for fveapi and `C6B0B2AA-4429-A573-78F7-820C96619A77` for bootmgfw. The boot PDB was retrieved from Microsoft's symbol server using the PE's GUID and lookup age 2. Its stripped PDB summary reports internal age 3; similarly the API's PE lookup age is 1 and its stripped PDB age is 2. GUID, section-relative symbol addresses, function behavior and instruction bytes were corroborated, rather than treating those internal ages as equal. For example, the bytes of the fveapi constructor at RVA `0xfe6a4` match the on-disk PE.

## Version-1 on-disk layout

Offsets are relative to the **beginning of the entire datum**, including its eight-byte common header. Integers are little-endian; GUIDs use Windows mixed-endian GUID encoding. No native-struct alignment padding is inserted.

| Offset | Size | Interpretation | Owner's sample |
|---|---:|---|---|
| `0x00` | 2 | Total datum size | `128` |
| `0x02` | 2 | Datum role | `0` |
| `0x04` | 2 | Datum value type | `0x001e` |
| `0x06` | 2 | Common flags/version word, retained raw | `0x0005` |
| `0x08` | 2 | Extension version | `1` |
| `0x0a` | 16 | Binding identifier | `e0f3b476-a73e-4425-805b-0c939f260e04` |
| `0x1a` | 8 | Seal date/time, Windows FILETIME | `2026-01-27T17:19:40.846000Z` |
| `0x22` | 4 | Binding creation scenario | `1` |
| `0x26` | 2 | TPM hash algorithm identifier | `0x000b`, SHA-256 |
| `0x28` | 16 | Associated PCR-info datum identifier | `0434a9d4-b1f5-4eba-a7c5-6692885c2289` |
| `0x38` | variable | Nested datum(s) | All-purpose array below |

Nested array in this sample:

| Offset | Size | Value |
|---|---:|---|
| `0x38` | 2 | Nested total size `72` |
| `0x3a` | 2 | Role `0x001f`: final-PCR-values array |
| `0x3c` | 2 | Value type `0x001a`: all-purpose array |
| `0x3e` | 2 | Common flags/version `1` |
| `0x40` | 32 | PCR 7 SHA-256 digest |
| `0x60` | 32 | PCR 11 SHA-256 digest |

The selected PCR indices come from the sibling `0x0006` datum's bitmap at offset `+8`: `0x00000880` selects 7 and 11. The digest array contains no per-element PCR number or length; the selection and algorithm supply those.

The binding identifier above is explicitly named **`TPM_ENC_BLOB_PLACEHOLDER_ID`** in the API PDB (VA `0x18011df90`). The examined constructor copies this constant. It must not be described as a unique machine ID, unique protector ID, or TPM identity.

The numeric creation-scenario field is confirmed by the boot getter `FveGetTpmBindingCreationScenario`. `FveBuildVmkInfoEx` supplies `1` when constructing new TPM bindings. This investigation did not recover the complete enum or assign speculative names to its other values.

## How Windows writes it

The traced API path is:

```text
FveBuildVmkInfoEx
  -> FveMakeNewTpmBindings
     -> FveSealTpmBinding
        -> FveDatumTpmEncBlobCreate
           -> FveCreateSealedTpmData
              -> FveTpmOperationCallback
                 -> CFveTpm::SealEx
                    -> CFveTpm::SetTpmDigestSourceData
                    -> CFveTpm::BuildPcrs
                       -> CFveTpm::GetPcrValue, for each selected PCR
                    -> TPM sealing provider
                    -> return the PCR hash-value array and algorithm
        -> FveDatumAllPurposeArrayCreateFromTpmHashValues
        -> FveDatumTpmEncBlobExCreate / FveDatumTpmEncBlobExV1Create
        -> FveDatumPcrInfoCreate
        -> link the two records by their identifiers
  -> place 0x0006 and 0x001e inside VMK-info
  -> append the associated PCR-info record to the dataset
```

`BuildPcrs` iterates PCR indices **0 through 23**, taking the set bits in the bitmap. Its entries have a PCR index plus a `TPM_API_HASH_DATA20` structure. `SealEx` returns the hash-data portion of each entry.

`FveDatumAllPurposeArrayCreateFromTpmHashValues` computes the selected-PCR count, determines digest width from the hash algorithm, and copies each digest into consecutive array positions. **This serializer uses memcpy; it does not hash or XOR the selected PCRs together.** SHA-1 uses 20 bytes per PCR and SHA-256 uses 32. Its sizing switch also recognizes additional TPM algorithms; the observed `GetPcrValue` path specifically supports SHA-1/SHA-256.

The extension constructor writes version 1, the placeholder binding GUID, the current FILETIME through `FveGetTimeCallback`, the supplied creation scenario and algorithm, and initially a zero PCR-info GUID. `FveSealTpmBinding` later copies the PCR-info GUID into the extension and the binding GUID into PCR-info.

`FveAddTpmBindingDatumsToNestedDatumArray` inserts the TPM blob and extension in the VMK protector. `FveAddTpmBindingDigestDatumsToDataset` appends the PCR-info datum separately with **role `0x001e`, value type `0x001d`**. Do not confuse that role with the extension's **value type `0x001e`**.

### Where the PCR values come from

They are **values prepared for sealing the binding**, not necessarily a snapshot obtained by reading every current PCR at the time the metadata is inspected.

The examined `GetPcrValue` implementation has different paths:

- **UEFI PCR 7:** `CheckSecureBootForBitLockerEx` calls `GetSecureBootPCRValue`. Windows obtains/validates Secure Boot variable and measured-boot data, checks the event sequence and boot-lock boundary, and builds the expected PCR using a software PCR accumulator. It processes SecureBoot, PK, KEK, db, dbx, optional authority/separator events, OS-loader authority and, where applicable, custom-policy events. It includes conditions for checking the calculated value against actual PCR state.
- **PCR 11:** the examined PCAT and UEFI branches explicitly return a digest initialized to zero and create a PCR-data record with zero events. This explains this sample's 32 zero bytes; they are not an absent-value marker or padding.
- **Other selected PCRs:** paths include direct `TpmApiReadPCR20` reads, predicted values from supplied state, and special boot-manager calculations for UEFI PCR 4 / PCAT PCR 10.
- **Supplied TPM-state path:** a separate PCR 7 path consumes TPM state information. A live TPM read is therefore not the only supported origin.

`CFveTpmSoftwarePCR::Extend` appends an event digest to the current digest and calls `ShaHash`; the latter uses BCrypt SHA-1 or SHA-256. The actual software operation is:

```text
pcr = all_zero_bytes(digest_length)
for measurement in the binding's ordered event digests:
    pcr = HASH(pcr || measurement)
```

Windows does perform its own selection, validation and prediction of the inputs. In this traced implementation, the accumulator still uses concatenation and hashing. There is no XOR-of-selected-PCRs operation in the extension's construction.

## How Windows reads and uses it

The driver `FveDatumIsValidTypeSpecificChecks` dispatches value type `0x001e` to `FveDatumTpmEncBlobExIsValidCallback`. The callback validates the extension and nested array. That is a structural read; the boot manager supplies the stronger evidence about purpose.

In bootmgfw:

1. `FvebpReadAndStoreFinalPcrValues` calls `TpmApiReadPCR20` for PCR indices 0..23 and retains the bank and values.
2. `FvebpGetKeyFromAuthData` asks `FveDatumVmkInfoGetAllMatchingTpmBindings` for matching version-2 bindings.
3. `FveGetTpmBindingFinalPcrValues` explicitly handles type `0x001e` and extracts its nested `0x001a` array.
4. `FveTpmLibDoFinalPcrValuesMatch` checks array length against `popcount(bitmap) * digest_size`, checks the hash algorithm and uses **memcmp per selected PCR digest**. It returns match status and the first mismatched PCR index.
5. Matching bindings proceed into key-unwrapping attempts. Nonmatching bindings are tracked separately. `FvebpLogTpmMismatchedBinding` records the binding identifier, seal time, creation scenario, algorithm, saved PCR values and mismatch information; it also uses `FveTpmLibGetMismatchedPcrEventInfoFromLogAndBinding`.

This establishes both binding selection and mismatch diagnostics. The stored comparison data does not replace the TPM's cryptographic unsealing check. Editing the extension alone does not provide the VMK.

## Independent verification against the owner's image

Image: `HoS-Windows-BitLockered.dmg`.

Volume offset: `227540992`. Metadata copies: `306593792`, `1350565888`, `2448551936`. Within each copy:

| Record | Relative offset | Total size |
|---|---:|---:|
| Linked PCR-info, type `0x001d` / role `0x001e` | `258` / `0x102` | 638 |
| TPM blob, type `0x0006` | `932` / `0x3a4` | 270 |
| TPM extension, type `0x001e` | `1202` / `0x4b2` | 128 |

The extension's SHA-256 is `ac806e247eff471fb9d231801765ae7e649259bb1a5e829b5a2c12585a0adc53`.

Decoded binding values:

```text
Hash bank: SHA-256 (0x000b)
Selected PCRs: [7, 11]
Seal time: 2026-01-27 17:19:40.846000 UTC
Creation scenario: 1

PCR 7:
04aad1ee590e02be98901c927d29fd314618381c44bfb1b822ec742476999eff

PCR 11:
0000000000000000000000000000000000000000000000000000000000000000
```

The linked PCR-info contains a `0x001c` PCR-data record for each PCR. PCR 7 has seven `0x001b` event records, each containing a measurement digest in a `0x001a` array with role `0x001c`:

This is the **stored PCR extension chain** in the BitLocker header. Its location
is easy to miss because the event sequence is not nested under the `0x001e`
extension. The extension references the separate `0x001d` PCR-info record by
GUID. Following that link gives the per-PCR events in order, including each
event index, event type, digest and optional label. The extension's sibling
`0x0006` datum supplies the PCR selection, and the extension's own `0x001a`
array supplies the final PCR values to check by replay. The owner's three
metadata copies contain this same linked chain.

The chain is complete for the selected PCRs represented in this binding. It is
not a complete raw TCG measured-boot event log: unselected PCR measurements
and the original event payloads (for example, UEFI variable contents) are not
recoverable from these stored digests and labels alone.

| Order | Label stored in metadata | Measurement digest, SHA-256 |
|---:|---|---|
| 0 | SecureBoot | `ccfc4bb32888a345bc8aeadaba552b627d99348c767681ab3141f5b01e40a40e` |
| 1 | PK | `0ab460943bced59bed4627bd6421d4a231146e8057c1917bd4be7d1cd6ffebd4` |
| 2 | KEK | `d5a2442236d819d5edd69170b480b9894c49133451c96c427705c447a2cf369e` |
| 3 | db | `823b3cc5fb2b97fd2e7788e07e1d99792a1806bdc132ee7d785e6f83d8e2ca44` |
| 4 | dbx | `8bc595afe91665472bf77eb8874bea431442530e0b1c993d48c0a3ffd307befb` |
| 5 | Separator | `df3f619804a92fdb4057192dc43dd748ea778adc52bc498ce80524c014b81119` |
| 6 | OSLoaderAuthoritySignature | `30bf464ee37f1bc0c7b1a5bf25eced275347c3ab1492d5623ae9f7663be07dd5` |

Starting with 32 zero bytes and applying SHA-256 extension over those seven measurements produces **exactly** the saved PCR 7 value. PCR 11 has zero events, so its accumulator remains zero and also matches exactly. Both checks passed for **all three metadata copies**.

This verifies internal consistency between the saved event-digest sequence and final-PCR array. It does not reconstruct the original UEFI variable contents from their hashes, prove which Windows build created the image, or authenticate metadata against a physical TPM.

## Reproduce

Run the purpose-built read-only utility:

```sh
python3 scripts/research/verify-tpm-001e.py \
  HoS-Windows-BitLockered.dmg \
  --metadata-offset 306593792 \
  --metadata-offset 1350565888 \
  --metadata-offset 2448551936 \
  --tpm-relative-offset 932 \
  --extension-relative-offset 1202 \
  --pcr-info-relative-offset 258
```

It prints JSON with the decoded extension, each event digest, stored/replayed PCR values and `all_match`. Exit status: 0 for all matching, 1 for a digest mismatch, 2 for invalid or unsupported input. It supports the observed v1 layout, SHA-1/SHA-256 and zero-initialized PCRs 0..15. It does not scan the image or query the forensic host's TPM.

Validation performed: all three copies passed; flipping one saved digest byte was detected; a broken GUID link and truncated datum were rejected. Full output is locally retained at `tmp/research/tpm-001e/sample-replay.json`.

Representative binary-analysis commands:

```sh
ghidra-rpc decompile fveapi.dll-01286a FveDatumTpmEncBlobExV1Create --project "$BDEYE_GHIDRA_PROJECT"
ghidra-rpc decompile fveapi.dll-01286a 0x1800fbcbc --project "$BDEYE_GHIDRA_PROJECT"
ghidra-rpc decompile bootmgfw.efi-a98f00 0x1021ae48 --project "$BDEYE_GHIDRA_PROJECT"
ghidra-rpc decompile bootmgfw.efi-a98f00 0x10225c78 --project "$BDEYE_GHIDRA_PROJECT"
```

Set `BDEYE_GHIDRA_PROJECT` to the project path recorded above and `GHIDRA_INSTALL_DIR` to `/Applications/ghidra_12.1.2_PUBLIC`. Full local decompilations and symbol maps are under ignored `tmp/research/tpm-001e/`; Windows binaries/PDBs are not added to this research change.

## Address index

Public-symbol names below were mapped using PE section RVAs. Several functions originally appeared as `FUN_<address>` in the saved Ghidra project.

| Binary | VA | Function / evidence |
|---|---|---|
| fveapi | `0x1800f1838` | FveBuildVmkInfoEx |
| fveapi | `0x1800fb97c` | FveMakeNewTpmBindings |
| fveapi | `0x1800fbcbc` | FveSealTpmBinding |
| fveapi | `0x18004cf3c` | FveDatumTpmEncBlobCreate |
| fveapi | `0x1800fa334` | FveCreateSealedTpmData |
| fveapi | `0x180074b80` | FveTpmOperationCallback |
| fveapi | `0x18008143c` | CFveTpm::SealEx |
| fveapi | `0x180082f2c` | CFveTpm::SetTpmDigestSourceData |
| fveapi | `0x180076e40` | CFveTpm::BuildPcrs |
| fveapi | `0x18007c7c4` | CFveTpm::GetPcrValue |
| fveapi | `0x1800778f8` | CFveTpm::CheckSecureBootForBitLockerEx |
| fveapi | `0x18007dd34` | CFveTpm::GetSecureBootPCRValue |
| fveapi | `0x180030e18` | CFveTpmSoftwarePCR::Extend |
| fveapi | `0x180030ecc` | CFveTpmSoftwarePCR::ShaHash |
| fveapi | `0x1800fcd84` | FveDatumAllPurposeArrayCreateFromTpmHashValues |
| fveapi | `0x1800fe6a4` | FveDatumTpmEncBlobExV1Create |
| fveapi | `0x180074ac0` | FveGetTimeCallback: GetSystemTime → SystemTimeToFileTime |
| fveapi | `0x1800fdb98` | FveDatumPcrInfoV1Create |
| fveapi | `0x1800fa08c` | FveDatumPcrDataV1Create |
| fveapi | `0x1800fc9b8` | FveDatumPcrEventDataCreate |
| fveapi | `0x1800fa8d0` | FveAddTpmBindingDatumsToNestedDatumArray |
| fveapi | `0x1800faa58` | FveAddTpmBindingDigestDatumsToDataset |
| fveapi | `0x1800f0888` | FveDatasetGetDigestDatumOfBinding: reciprocal GUID/flag validation |
| fvevol | `0x1400183f8` | FveDatumTpmEncBlobExIsValidCallback |
| bootmgfw | `0x10064a50` | FvebpReadAndStoreFinalPcrValues |
| bootmgfw | `0x102887d8` | TpmApiReadPCR20 |
| bootmgfw | `0x10065f20` | FvebpGetKeyFromAuthData |
| bootmgfw | `0x1021ca98` | FveDatumVmkInfoGetAllMatchingTpmBindings |
| bootmgfw | `0x1021ae48` | FveGetTpmBindingFinalPcrValues |
| bootmgfw | `0x10225c78` | FveTpmLibDoFinalPcrValuesMatch |
| bootmgfw | `0x102c8000` | memcmp used for individual digest comparisons |
| bootmgfw | `0x1021acb0` | FveGetTpmBindingCreationScenario |
| bootmgfw | `0x10064c18` | FvebpLogTpmMismatchedBinding |
| bootmgfw | `0x10226038` | FveTpmLibGetMismatchedPcrEventInfoFromLogAndBinding |

## Forensic interpretation and remaining scope

Normal `inspect` text shows the PCR indices selected for TPM platform validation. `inspect --expert` displays **“TPM binding: expected PCR values at seal time”**, with the bank, saved digest, seal time, numeric creation scenario and binding identifier. The known Windows placeholder identifier is labeled. The linked event records explain the stored inputs and provide an offline replay check. Expert output and JSON expose the ordered measurement labels, each digest, event index/type and source offset.

Implementation: `crates/bdeye-bitlocker/src/datum.rs` decodes value types `0x001a` through `0x001e`; `crates/bdeye-bitlocker/src/tpm.rs` resolves the reciprocal same-dataset links and replays the measurement digests. The additive `dataset.tpm_bindings` JSON field contains the semantic results; typed datums and original raw bytes remain available. Existing identical-copy suppression applies to these fields as well.

Expected final values are available independently of the event records. Replay requires a unique linked PCR-info record, consistent reciprocal GUID/flag values, selected PCR order, event counts/indices and digest widths. It supports the observed v1 structures and SHA-1/SHA-256 replay from zero for PCRs 0..15. SHA-384/SHA-512 arrays can be split into individual saved values, but replay is explicitly unavailable. Unknown versions/algorithms are retained raw. Ambiguous TPM blobs/extensions or malformed digest arrays are diagnosed without guessing the PCR mapping. A mismatch retains the saved value and reports the computed value separately.

The committed synthetic SHA-1/SHA-256 fixtures have independent Python-generated expected values and inert sealed blobs. Tests cover parsing, replay, missing/broken links, malformed lengths/counts, unsupported versions, divergent copies and text/JSON/expert/search output. The owner's image also reproduces the independently verified PCR 7/11 values through the production parser.

A change here establishes a change in TPM binding metadata; it does **not** by itself establish that the volume was reencrypted or that its FVEK changed. A different seal time or PCR value can result from protector creation/resealing. FVEK comparison remains the direct check for unchanged encryption key material.

The exact original firmware variable/certificate bytes, source-machine live PCRs, and complete creation-scenario enum are not recovered here. A controlled reseal capture would test change behavior: changing one recorded event digest should change the corresponding final-PCR value under replay; comparing FVEKs separately would determine whether volume key material changed. The identification of `0x001e` and the successful sample replay do not depend on that additional experiment.

## Multiple bindings and type `0x0022`

The `fveapi.dll` writer can create multiple bindings inside one TPM VMK protector.
`FveMakeNewTpmBindings` gives the first binding format 1 or 2 and all later
bindings format 3. Format 1 writes a type `0x0006` TPM blob; format 2 writes
`0x0006` plus a type `0x001e` extension and linked type `0x001d` PCR-info;
format 3 writes one type `0x0022` record and linked PCR-info. Formats 2 and 3
both call `FveCreateSealedTpmData` with its enhanced path. The same key input
is passed to each sealing call, but each binding has its own PCR configuration.
`FveTpmDatumUnbox` accepts both `0x0006` and `0x0022`.

The type `0x0022` fixed fields are version +8, binding GUID +10, seal FILETIME
+26, creation scenario +34, TPM hash algorithm +38, **PCR-info GUID +40**, and
PCR bitmap +56. The GUID at +40 was previously labeled reserved; the writer
initializes it to zero and later fills it with the linked PCR-info identifier.
The type-specific JSON retains `reserved_hex` as a schema-3 compatibility field
for these same 16 bytes and adds the decoded `pcr_info_id`.
Its two nested type `0x001a` arrays carry expected final PCR values (role
`0x001f`) and TPM sealed bytes (role `0x0029`). The PCR-info record has the
reciprocal binding GUID and the same datum flag bit `0x0004`. `V1` names this
record layout, not the TPM generation.

BDEye now links each `0x0022` record independently, validates its reciprocal
PCR-info link and nested roles, splits expected digests by the selected PCRs,
and replays its stored event sequence under the same constraints as `0x001e`.
Normal inspect text lists every binding's PCR selection. Expert text identifies
the record format; JSON includes the format and a separate `tpm_bindings` entry
for each binding. The synthetic `tpm-multiple-bindings.raw` fixture exercises
both layouts in one protector. The owner's inspected VMware Windows 11 ARM
volume had only the primary `0x0006` + `0x001e` form, so the `0x0022` path is
validated against the binary writer/reader and synthetic bytes, not an acquired
volume containing that record.
