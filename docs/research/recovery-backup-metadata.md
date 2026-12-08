# Recovery backup metadata

Basis: **SUPPLIED_REVERSE_ENGINEERING_REPORT**, read in full (all nine pages),
`auxiliary material/bitlocker-backup-metadata-report.pdf`, SHA-256
`3d6ebc1c7c893ecebbd1aa39a9fffbe02a389b6363393fe9e801fb7c32bc7bbc`.
The report is titled “Where BitLocker records recovery-password backups,” dated
2026-10-04. Pages 3–5 were additionally rendered to check table/byte-example layout.

The report's claims derive from static Microsoft writer/reader/driver analysis.
User-space builds were 10.0.26100.9278; driver 10.0.26100.9444. Addresses below are
preferred-image VAs, not file offsets or stable Windows APIs. The original detailed
JSON/PDB inventory referenced by the report was not supplied here. Current supplied
files are separately hashed in supplied-inventory.json; no hash is fabricated for
an unavailable original report dependency.

## Hierarchy and shared header (report p. 2)

Dataset -> role 2 / type 8 VMK_INFO -> child datums after VMK +0x24.
VMK GUID is +0x08. `(u16(V+0x22) & 0xff00) == 0x0800` identifies the numerical
recovery family. Children are traversed by total u16 size, not fixed positions.

Common header: u16 size +0; u16 role +2; u16 type +4; u16 flags +6, all LE.
The libbde document calls these entry type / value type / version. BDEye follows
the report's role/type/flags names and preserves all raw values. This terminology
difference must not cause 0x15/0x18 to be matched at the wrong header offset.

## BACKUP_INFO, type 0x0015 (pp. 3–4)

| Offset from datum | Width | Meaning |
|---|---|---|
| 0x00 | 2 | Total size, observed constructor 0x1c |
| 0x02 | 2 | Common role, observed constructor 0 |
| 0x04 | 2 | Type 0x0015 |
| 0x06 | 2 | Common flags, not backup status |
| 0x08 | 8 | Category-record creation FILETIME |
| 0x10 | 8 | Recorded-success FILETIME |
| 0x18 | 2 | One nonzero category bit |
| 0x1a | 2 | Backup status flags |

Categories confirmed from Microsoft writer arguments:
1 Active Directory; 2 Personal Microsoft account; 4 Microsoft Entra ID;
8 Saved to file; 16 Printed. A raw record is **one category**, not a mask of
multiple destinations. The API may OR categories from several records into an
aggregate, e.g. 0x1a. BDEye keeps records separate. Unknown single-bit values are
preserved; zero or multi-bit raw categories receive a semantic warning.

Status bit 1 is an observed attempt/request marker; bit 2 is recorded success.
Decode them separately, including value 3. Unknown bits remain visible. A pending
marker is not proof an upload is currently running. The cloud paths request set 1
before upload, then set 2/clear 1 on success. File/print request set 2/clear 0.
A category getter does not filter out unsuccessful records.

Both times are unsigned LE Windows FILETIME, 100 ns since 1601 UTC. Zero is unset.
Creation may precede successful upload. The one-day update guard means recorded
success is not an exhaustive precise last-upload audit time. Success with zero
success timestamp contradicts the observed driver constraint and is warned about.
Future trailing bytes are retained; short structures fail locally.

Exact report p. 3 synthetic vector:

```
1c00000015000000 00e0b8e1f753dd01 00e0b8e1f753dd01 02000200
```

Both timestamps decode to 2026-10-04T12:00:00Z. This vector is a parser regression,
not evidence of any actual backup.

## BACKUP_ACCOUNT_INFO, type 0x0018 (p. 5)

Common 8-byte header, category u16 LE +0x08, text at +0x0a. Text is NUL-terminated
UTF-16LE. The observed driver requires a nonzero one-bit category excluding file
and print. BDEye warns on category violations, strictly validates Unicode and
termination, and retains raw bytes on failure.

The report's 46-byte example begins `2e000000180000000200` and stores
`a****e@e****e.com` plus a UTF-16 terminator. The MSA writer uses category 2.
No email/tenant ID is inferred for Entra. Strings are matched by parent protector
and category. An observed setter replaces an existing same-category hint; it is
not a complete account history. Duplicate records in evidence remain separate.

Windows masks the identity before writing it. Four asterisks do not encode the
removed character count. Short/unsuitable inputs may yield no hint. BDEye parses
the stored value without reconstructing or re-masking it. Embedded NUL followed
by nonzero content, odd lengths and invalid surrogates are local parse failures;
full raw bytes remain available. Zero padding after the terminator is preserved
in raw bytes but is not part of the logical string.

## Interpretation and evidence (pp. 6–9)

A recorded success can outlive an external copy; a cloud upload can succeed before
a local metadata update fails. No record does not prove no backup ever occurred.
Printed can include a virtual/PDF printer. File backup has no filename field.
The parent common flag bit 2 is distinct and is not substituted for child status.

Key evidence references: E2 fveapi setter 0x1800F6330; E4 fvevol validator
0x140012A34; E5 time callback 0x180074AC0; E6 fveskybackup MSA flow 0x18000B1F0;
E7 Entra 0x180011370; E8 AD/AAD calls 0x18009B120/0x18009B1D3; E9 fvewiz file
0x180047D28 and print 0x1800444CC; E10 account constructor 0x1800F8EF0;
E11 masking 0x18000C430. No redundant full binary reversing was performed.
The supplied MOF independently contains GetNumericalPasswordBackupType and
GetNumericalPasswordBackupAccounts method definitions.

Validation: exact synthetic report vectors; five categories; unknown values/bits;
zero timestamps; missing/malformed hints; Unicode; larger/truncated records;
multiple protectors; unknown intervening children; independent copies.

**OBSERVED_REAL_VOLUME (2026-10-04):** the owner's subsequently supplied private
partial partition contains two identical copies with one numerical protector,
one 28-byte 0x0015 Printed record (category 0x0010, status 0x0002), both nonzero
FILETIMEs, and no account hint. This validates the layout and parent association
against real bytes, and the owner subsequently confirmed the PDF-print workflow.
A second private volume supplied on 2026-10-05 contains three identical valid copies
with successful file/MSA backup records and a 44-byte category-2 0x0018 hint. The
hint was checked directly against source UTF-16LE bytes and protector containment.
No private hint/identifier is committed. AD/Entra and additional hint forms still
await real-data validation. Static research confidence and real-volume validation remain
separate; future fixtures should include known Windows operations and event times.

The report p. 3 time callback explicitly uses GetSystemTime then
SystemTimeToFileTime. These timestamps represent the source machine's UTC system
clock; they are not independent cloud-server attestations. The real second sample
illustrates why clock skew must be recorded separately from decoded UTC values.
