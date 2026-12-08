# Architecture

| Crate | Responsibility |
|---|---|
| bdeye-types | Checked byte views, errors, Windows GUID decoding, raw/decoded FILETIME, hashing |
| bdeye-io | Read-only Source, FileSource, bounded SliceSource, MemorySource, optional EWF |
| bdeye-partition | GPT/MBR/EBR discovery, primary GPT header/entry CRC checks |
| bdeye-bitlocker | Volume locator, independent physical copies, datasets, typed datum trees, backup relationships, EOW maps, structural comparison |
| bdeye-pe | FAT16/FAT32/VFAT boot-file access, PE/CMS/X.509 inventory and offline digest/signature/link verification |
| bdeye-platform | Current-host TPM observations and evidence-qualified classification |
| bdeye-core | Inspection/report orchestration, search, derived exports, build provenance |
| bdeye-cli | clap arguments, terminal rendering, JSON/report selection and exit codes |

No parser takes a path or invokes an external program. Libraries consume `&dyn
Source` and return serializable structures. The CLI uses the same `inspect`,
`boot_candidates`, datum-tree, `search` and `inspect_tpm` interfaces.

The source abstraction uses positional reads, not writable streams. Native file
handles are private; synchronized seeks enable portable operation. Device reads
are rounded to reported sector boundaries, then sliced. Linux/macOS use query-only
IOCTLs; Windows uses read-only file opens plus geometry/storage-property queries.
A partition view bounds every read to its containing partition. Device sector
sizes override assumptions; contradictory explicit overrides fail.

A physical `MetadataCopy` retains location, captured bytes, errors, header, dataset
and hash. `Volume.logical_copy_numbers` references physical copies. A fully parsed,
byte-identical triplet produces one decoded text/JSON result plus all three source
locations; divergent copies stay separate. Differences never pick a winner. Alias
pointers are warned about. CRC validity is distinct from structural parsing and
does not authenticate key material.

Every datum stores raw type/role/common flags, absolute source offset, block-relative
offset, partition-relative offset, complete bytes, typed value, children, errors and warnings. Future types
remain `Unknown` with raw context. Invalid type-specific payloads do not prevent
parsing siblings whose length delimiters are still valid. Invalid delimiters retain
the entire remaining parent range instead of guessing where the next datum begins.

Recovery backup references are collected only from direct children of role-2,
type-8 numerical-recovery protectors. Both backup and account records keep their
category. Normal rendering associates account hints by parent and category; no
proximity or cross-copy correlation is used.

Bounds: individual source allocations 64 MiB, FVE body 1 MiB, validation trailer
64 KiB, datum nesting 16 levels, datum count 32,768 per dataset, GPT entries 16,384,
entry stride at most 4096, PE certificate table 16 MiB, 64 embedded signatures,
FAT directory 8 MiB and boot binary 64 MiB. Future legitimate larger evidence needs
an explicit reviewed limit change. Binary arithmetic and slices are checked before
allocation/access. Unknown and malformed content is retained within these limits.

Unsafe Rust is confined to native IOCTL/Windows API modules. Comments document
buffer and handle lifetimes. No evidence-derived code or shell string is executed.
Build-time Git queries are separate from runtime evidence processing.


PE verification has independent statuses for image digest, signed content, RSA
signature, certificate links, current validity and unevaluated platform trust.
Known signing generations require verified connectivity to a known CA fingerprint.
Signature parsing and verification are library functions, available without CLI
or host trust APIs. EOW maps use bounded reads through the same Source abstraction;
read failures in a descriptor/map/record do not discard its independent siblings.
