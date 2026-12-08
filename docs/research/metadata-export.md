# Metadata export and compatibility

`dump-metadata` requires exactly one selected volume and a new output directory.
For each distinct readable copy it writes an exact `.bin` of captured source bytes
and a derived `.raw` carrier. Three byte-identical captures produce one pair of
files, while their three source locations remain in the manifest. Unreadable locations are
recorded with errors; malformed partial captures are labeled as such.

Synthetic layout:

- 0..512: copied source volume header.
- Modern/To Go: three boot-header metadata pointers changed to 0x10000.
- Vista: boot +0x38 metadata LCN changed to the derived location, aligned upward
  from 0x10000 to a whole source cluster. This locator path is synthetically tested;
  complete real Vista version-1 metadata compatibility remains unvalidated.
- Zero padding up to 0x10000.
- Selected metadata and validation bytes at 0x10000.
- For source copies that passed structure and CRC checks, three information-header
  offsets at copy+0x20/+0x28/+0x30 are relocated to 0x10000 and body CRC32 is
  recalculated in the derived validation trailer at body_size+4.
- Dataset, protectors, timestamps, volume dimensions, virtualization pointers and
  encrypted integrity material remain unchanged. Cryptographic integrity is not
  regenerated or claimed. The source `.bin` is always retained unchanged.

All pointers alias ONE selected copy; the file does not contain three independent
copies. It has no encrypted filesystem data and is not a mountable disk image.
The source is never repaired. Invalid source copies retain original metadata/CRC
without relocation/recalculation, with compatibility explicitly not promised.

JSON manifest includes the logical inspection report (source geometry/identifiers,
partitions, volume IDs, distinct copy hashes/sizes and all physical offsets, warnings, timestamps,
build provenance and command line), per-artifact hashes and transformation lists.
Text manifest is a readable digest of that information; JSON is the detailed
reproducibility record. Existing paths are never overwritten. An interrupted
export can leave partial new artifacts; only a complete manifest indicates a
completed export.

## Actual differential experiments

**CROSS-VALIDATED on synthetic metadata**, macOS ARM64, 2026-10-04:

- Dissect FVE 4.6 opened the source fixture and all three carriers produced by
  the earlier exporter. The current exporter emits one carrier for identical copies. It located
  three aliased pointers, accepted CRCs and read the same volume GUID and three
  protector entries. This is outer-layout validation, not independent validation
  of the new backup semantics.
- libbde 20260916 through pybde opened the source fixture. An initial carrier with
  only boot-header relocation failed: “value mismatch for first metadata offset.”
  Relocating the internal pointer table and recalculating derived CRC made it open,
  reporting method 32773 (0x8005).
- The final exporter is tested against both tools. Comparison libraries exist only
  in an ignored development venv; BDEye never calls them.

The current exporter also produced a `.bin` and `.raw` pair from the HoS Windows
image; its manifest retained all three physical locations. That check did not
test whether the derived carrier opens in Dislocker or other third-party tools.
Additional real volumes are still needed, especially those with other
cryptographic integrity records, older versions and incomplete copies. No format
parser was weakened to accommodate export artifacts.


Reproduction: `python scripts/validate-export.py target/debug/bdeye
 testdata/synthetic/partition.raw NEW_DIRECTORY` (one command line; development
venv with Dissect FVE and pybde). The script creates outputs only through BDEye,
checks every carrier with both external parsers, and confirms the source hash is
unchanged. Vista tests exercise the alternate locator without claiming that a
modern dataset in a Vista-shaped carrier is a real Vista volume.
