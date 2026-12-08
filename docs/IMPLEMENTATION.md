# Implementation scope

BDEye reads disk images, physical devices and optional EWF images through bounded,
read-only source interfaces. Partition and BitLocker parsers retain physical
offsets and raw bytes. The CLI presents concise text by default; `--expert` shows
the datum hierarchy and `--json` emits structured evidence.

The BitLocker parser reads all located metadata copies. Byte-identical copies
produce one decoded result with a list of physical locations. Divergent or damaged
copies remain separate. CRC32 is checked for structural consistency; it is not an
authenticity check. No copy is silently selected as authoritative.

Given a numerical recovery password or captured VMK, BDEye authenticates the
stored key datums and displays any derived recovery password, VMK and FVEK. Clear
key protectors trigger the same derivation automatically. If the clear-key flags
encode a reboot counter, BDEye displays that captured count. These operations do
not decrypt sectors or mount filesystems.

TPM binding records expose selected PCR indices, saved final PCR values and linked
measurement sequences. Offline replay checks whether supported saved event digests
reproduce those values. It does not read the source machine's live TPM. Current
host TPM observations are a separate command or an explicit `inspect --host-tpm`
option. See [the TPM record analysis](research/tpm-datum-001e.md) for the Windows
writer and boot-reader evidence.

The boot path reads EFI files from supported FAT volumes and verifies PE image,
CMS content, RSA signature and certificate-link mathematics. It does not decide
firmware Secure Boot policy, revocation or platform trust. The export path writes
exact captured metadata and a separately labeled synthetic analysis carrier;
every transformation is recorded in its manifest.

See [architecture](ARCHITECTURE.md) for crate boundaries, [validation](VALIDATION.md)
for tested behavior, and [known unknowns](research/unknown-fields.md) for fields
that retain raw bytes without an assigned meaning.
