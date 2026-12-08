# EFI / PE / Authenticode observations

Basis: **MICROSOFT_PUBLIC_DOCUMENTATION** [PE format](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format),
[Secure Boot key guidance](https://learn.microsoft.com/en-us/windows-hardware/manufacture/desktop/windows-secure-boot-key-creation-and-management-guidance),
and **OBSERVED_SUPPLIED_BINARY** parsing of supplied Microsoft PE files.

GPT ESP and MBR type EF are candidates. FAT16/FAT32/VFAT parsing follows the fixed
EFI/Microsoft/Boot/bootmgfw.efi path. “Microsoft” is nine characters and therefore
normally uses a validated VFAT long name plus an 8.3 alias. LFN order, checksum,
UTF-16 and cluster-chain bounds are checked. No mount or recursive disk crawl.
FAT12/exFAT/NTFS EFI fallback paths are not implemented.

PE32/PE32+ optional-header security directory points to a FILE offset, not an RVA.
WIN_CERTIFICATE entries are length delimited and aligned to eight bytes. Supplied
fvevol.sys revealed zero alignment bytes included in dwLength; the DER outer
SEQUENCE length is now decoded before strict CMS parsing. Only zero trailing
padding is accepted; raw WIN_CERTIFICATE bytes are preserved.

CMS signer identifiers, algorithms, signature bytes and all embedded X.509
certificates are represented. Subject, issuer, serial, validity, algorithms, DER
and SHA-256 are retained. Embedded certificates are not automatically a verified
signer chain. Nested Authenticode signatures are parsed and independently verified (depth limit 4;
64 CMS objects/file). Timestamp attributes remain raw; timestamp validation is not implemented.

Data-driven known fingerprints in bdeye-pe/data/signing-certificates.json:

| Identity | SHA-256 of downloaded DER |
|---|---|
| Microsoft Windows Production PCA 2011 | e8e95f0733a55e8bad7be0a1413ee23c51fcea64b3c8fa6a786935fddcc71961 |
| Windows UEFI CA 2023 | 076f1fea90ac29155ebf77c17682f75f1fdd1be196da302dc8461e350a9ae330 |

Sources: [Microsoft PCA2011 certificate](https://www.microsoft.com/pkiops/certs/MicWinProPCA2011_2011-10-19.crt)
and [Microsoft Windows UEFI CA 2023](https://go.microsoft.com/fwlink/?linkid=2239776),
fetched 2026-10-04. Only fingerprints/identity metadata are bundled; no runtime
network lookup. Classification is by complete certificate fingerprint, not name,
PE timestamp, OS version or filename.

## Offline verification

**IMPLEMENTED / SYNTHETICALLY TESTED / TESTED AGAINST EXTERNAL PARSER.**
PE image hashes exclude CheckSum, security directory and certificate table per
Microsoft Authenticode. The maintained MIT/Apache-2.0 `authenticode` crate implements
the hash walk; BDEye validates all ranges first. Nonempty sections must be contiguous,
non-overlapping and contained before an EOF certificate table. Unusual layouts
remain inventoried but receive an unsupported verification result.

CMS content type must identify SpcIndirectDataContent and PE image data. Signer
and image digest algorithms must agree. Exactly one contentType and messageDigest
signed attribute bind the content; Authenticode hashes SEQUENCE value octets,
excluding the outer tag/length. The RSA signature verifies the DER SET encoding of
signed attributes. Signer identifiers match issuer/serial or SKI unambiguously.
SHA-1/256/384/512 and RSA PKCS#1 v1.5 are implemented using RustCrypto. RSA-PSS,
ECDSA and other algorithms report unsupported. RSA work is capped at 8192 bits.
SHA-1 support is compatibility, not a claim of modern cryptographic strength.

Certificate links require matching issuer/subject plus mathematical certificate
signature verification. Chains are bounded to 16 links, cycle checked and may end
at a missing issuer. No trust anchor is implicitly accepted, including self-signed
certificates. EKU and current leaf validity are separately reported. **Not evaluated:**
path policy/basic-constraints validation, signing-time timestamps, current host trust,
revocation and Secure Boot db/dbx. Offline chain-link validation is not platform trust.

Known CA fingerprints are separately inventoried. Signing-generation classification
requires a mathematically verified PE signature and verified certificate links to
the matching CA. A disconnected embedded CA or matching certificate name is not
enough. Test fixtures deliberately use the name Windows UEFI CA 2023 with a different
key and must remain Unknown. Nested signatures retain the enclosing WIN_CERTIFICATE
file offset, explicitly labeled as container provenance rather than an exact nested
ASN.1 byte location.

`scripts/validate-pe.py` independently compares Signify's PE hash and cryptography's
content/signature/certificate-link results. Both the synthetic signed fixture and
supplied fvevol.sys pass. The committed oracle is
[testdata/expected/authenticode-cross-validation.json](../../testdata/expected/authenticode-cross-validation.json).
Rust tests additionally cover image/signature/attribute tampering, excluded checksum,
missing certificates, nested signatures and every truncated fixture length. They
need no Python. The synthetic fixture contains only disposable public certificates
and inert test bytes; private keys are not retained.

Supplied manage-bde.exe has no embedded certificate table; catalog signing was
not evaluated. Supplied fvevol.sys has a parsed SignedData object and two embedded
certificates including the exact known 2011 CA. Its PE/content digests, RSA signature and leaf-to-2011-CA link verify; the root
is not embedded and trust remains unevaluated. These are real PE tests, not tests
on bootmgfw.efi from an actual ESP. A Windows boot manager fixture is still needed.
