// Copyright (C) 2026 Pascal Gujer, Hands-On Security.
// SPDX-License-Identifier: GPL-3.0-only
// Additional author-attribution term: see LICENSE-NOTICE.md.
use crate::{backup::*, constants::*, extended::*};
use bdeye_types::{checked_add, malformed, utf16z, Bytes, Filetime, Result};
use serde::Serialize;
use uuid::Uuid;

#[derive(Debug, Clone, Serialize)]
pub struct Datum {
    pub source_offset: u64,
    pub metadata_offset: u64,
    pub partition_offset: Option<u64>,
    pub role: String,
    pub value_type_raw: u16,
    pub size: usize,
    pub role_raw: u16,
    pub type_raw: u16,
    pub type_hex: String,
    pub name: String,
    pub flags_raw: u16,
    pub raw_hex: String,
    pub value: Value,
    pub children: Vec<Datum>,
    pub warnings: Vec<String>,
    pub parse_error: Option<String>,
}
#[derive(Debug, Clone, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Value {
    Unknown,
    Erased {
        payload_hex: String,
    },
    Opaque {
        payload_hex: String,
    },
    Guid {
        id: Uuid,
        trailing_hex: String,
    },
    GenericDataRecord {
        version_raw: u16,
        declared_data_length: u16,
        first_id: Uuid,
        second_id: Uuid,
        label: String,
        label_raw_hex: String,
        timestamp: Filetime,
        data_hex: String,
    },
    ProvisioningInfo {
        version_raw: u16,
        reserved_at_10_raw: u16,
        scenario_raw: u32,
        created_at: Filetime,
        default_pcr_profile_id: Uuid,
        trailing_hex: String,
    },
    TpmEncodedBlobInfo {
        version_raw: u16,
        record_id: Uuid,
        record_time_raw: u64,
        seal_time: Filetime,
        scenario_raw: u32,
        hash_algorithm_raw: u16,
        hash_algorithm: String,
        // Schema-3 raw-field name retained for existing JSON readers. These
        // bytes are the PCR-info GUID, also decoded below.
        reserved_hex: String,
        pcr_info_id: Uuid,
        pcr_bitmap_raw: u32,
        pcr_indices: Vec<u8>,
    },
    PcrUnsealInfo {
        version_raw: u16,
        date_time: Filetime,
        is_secure_boot_on_raw: u8,
        tcg_log_hash_algorithm_raw: u16,
        tcg_log_hash_algorithm: String,
        all_final_pcr_values_bitmap_raw: u32,
        all_final_pcr_values_indices: Vec<u8>,
        all_pcr_data_bitmap_raw: u32,
        all_pcr_data_indices: Vec<u8>,
    },
    MismatchedBindingInfo {
        version_raw: u16,
        context_flags_raw: u32,
        vmk_info_id: Uuid,
        binding_id: Uuid,
        binding_creation_scenario_raw: u32,
        seal_date_time: Filetime,
        mismatch_date_time: Filetime,
        pcr_bitmap_raw: u32,
        pcr_indices: Vec<u8>,
        tcg_log_valid_status_raw: u32,
        binding_datum_valid_status_raw: u32,
        mismatched_pcr_info_flags_raw: u32,
        mismatched_pcr_raw: u32,
        expected_algorithm_raw: u16,
        expected_algorithm: String,
        observed_algorithm_raw: u16,
        observed_algorithm: String,
        expected_events_count: u16,
        observed_events_count: u16,
        mismatched_event_index: u16,
        expected_event_type_raw: u32,
        observed_event_type_raw: u32,
    },
    HardwareFvek {
        version_raw: u16,
        record_mode_raw: u32,
    },
    WindowsRecord {
        minimum_size: usize,
        version_raw: Option<u16>,
        fixed_fields_hex: String,
        trailing_hex: String,
    },
    TpmEncoded {
        pcr_bitmap_raw: u32,
        pcr_indices: Vec<u8>,
        sealed_blob_hex: String,
    },
    AllPurposeArray {
        payload_hex: String,
    },
    PcrEvent {
        event_index: u16,
        event_type_raw: u32,
    },
    PcrData {
        version_raw: u16,
        pcr_index: u16,
        event_count: u16,
    },
    PcrInfo {
        version_raw: u16,
        created: Filetime,
        id: Uuid,
        binding_id: Uuid,
        pcr_count: u16,
    },
    TpmBindingExtension(crate::tpm::Extension),
    UnsupportedVersion {
        version_raw: u16,
        payload_hex: String,
    },
    Validation {
        entries: Vec<ValidationEntry>,
    },
    Update {
        flags_raw: u32,
        read_modify_write_signature_hex: String,
    },
    ErrorLog {
        error_code_raw: u32,
        status_raw: u32,
        volume_id: Uuid,
        optional_id: Uuid,
        flags_raw: u32,
        trailing_hex: String,
    },
    Simple {
        value_raw: u64,
        width_bits: u8,
        trailing_hex: String,
    },
    ConcatenatedHash {
        hash_buffer_hex: String,
        trailing_hex: String,
    },
    Malformed,
    Key {
        algorithm_raw: u32,
        algorithm: KeyAlgorithm,
        key_hex: String,
    },
    Unicode {
        text: String,
    },
    Stretch {
        algorithm_raw: u32,
        algorithm: KeyAlgorithm,
        salt_hex: String,
    },
    UseKey {
        algorithm_raw: u32,
        algorithm: KeyAlgorithm,
    },
    Encrypted {
        nonce_hex: String,
        nonce_time: Filetime,
        nonce_counter: u32,
        tag_hex: String,
        ciphertext_hex: String,
    },
    Protector {
        id: Uuid,
        modified: Filetime,
        unknown_u16: u16,
        protection_type_raw: u16,
        protection_type: String,
    },
    ExternalKey {
        id: Uuid,
        modified: Filetime,
    },
    AreaDescriptors {
        volume_header_offset: u64,
        volume_header_size: u64,
        trailing_hex: String,
        extension: Option<AreaExtension>,
    },
    RecoveryBackup(RecoveryBackup),
    AccountHint(AccountHint),
}
/// Contains only records proven by direct containment in a recovery-family VMK.
#[derive(Debug, Clone, Serialize)]
pub struct Protector {
    pub id: Uuid,
    pub source_offset: u64,
    pub protection_type_raw: u16,
    pub protection_type: String,
    pub modified: Filetime,
    pub backup_record_offsets: Vec<u64>,
    pub account_hint_offsets: Vec<u64>,
}
impl Datum {
    pub fn protector(&self) -> Option<Protector> {
        if self.role_raw != VMK_ROLE {
            return None;
        }
        if let Value::Protector {
            id,
            modified,
            protection_type_raw,
            protection_type,
            ..
        } = &self.value
        {
            let recovery = protection_type_raw & 0xff00 == 0x0800;
            Some(Protector {
                id: *id,
                source_offset: self.source_offset,
                protection_type_raw: *protection_type_raw,
                protection_type: protection_type.clone(),
                modified: modified.clone(),
                backup_record_offsets: self
                    .children
                    .iter()
                    .filter(|d| recovery && matches!(d.value, Value::RecoveryBackup(_)))
                    .map(|d| d.source_offset)
                    .collect(),
                account_hint_offsets: self
                    .children
                    .iter()
                    .filter(|d| recovery && matches!(d.value, Value::AccountHint(_)))
                    .map(|d| d.source_offset)
                    .collect(),
            })
        } else {
            None
        }
    }
    pub fn has_error(&self) -> bool {
        self.parse_error.is_some() || self.children.iter().any(Self::has_error)
    }
}
pub fn parse_datums(data: &[u8], source_offset: u64, metadata_offset: u64) -> Vec<Datum> {
    // Validate provenance once so recursive additions cannot overflow.
    if checked_add(source_offset, data.len() as u64).is_err()
        || checked_add(metadata_offset, data.len() as u64).is_err()
    {
        return vec![broken(
            data,
            source_offset,
            metadata_offset,
            "provenance offset overflow".into(),
        )];
    }
    parse_level(data, source_offset, metadata_offset, 0, &mut 32768)
}
fn broken(data: &[u8], source_offset: u64, metadata_offset: u64, error: String) -> Datum {
    let b = Bytes::new(data, source_offset);
    let ty = b.u16(4).unwrap_or(0xffff);
    Datum {
        source_offset,
        metadata_offset,
        partition_offset: None,
        role: role_name(b.u16(2).unwrap_or(0xffff)).into(),
        value_type_raw: ty,
        size: data.len(),
        role_raw: b.u16(2).unwrap_or(0xffff),
        type_raw: ty,
        type_hex: format!("0x{ty:04x}"),
        name: "Malformed datum / unparsed remainder".into(),
        flags_raw: b.u16(6).unwrap_or(0),
        raw_hex: hex::encode(data),
        value: Value::Malformed,
        children: vec![],
        warnings: vec![],
        parse_error: Some(error),
    }
}
fn parse_level(
    data: &[u8],
    source: u64,
    relative: u64,
    depth: usize,
    budget: &mut usize,
) -> Vec<Datum> {
    let mut out = vec![];
    let mut cursor = 0;
    while cursor < data.len() {
        let tail = &data[cursor..];
        let off = source + cursor as u64;
        let rel = relative + cursor as u64;
        if depth >= 16 || *budget == 0 {
            out.push(broken(
                tail,
                off,
                rel,
                "datum nesting/node limit exceeded".into(),
            ));
            break;
        }
        *budget -= 1;
        let b = Bytes::new(tail, off);
        let size = b.u16(0).unwrap_or(0) as usize;
        if size < 8 || size > tail.len() {
            out.push(broken(
                tail,
                off,
                rel,
                format!("invalid datum length {size}, remaining {}", tail.len()),
            ));
            break;
        }
        let raw = &tail[..size];
        let b = Bytes::new(raw, off);
        let ty = b.u16(4).unwrap();
        let mut d = Datum {
            source_offset: off,
            metadata_offset: rel,
            partition_offset: None,
            role: role_name(b.u16(2).unwrap()).into(),
            value_type_raw: ty,
            size,
            role_raw: b.u16(2).unwrap(),
            type_raw: ty,
            type_hex: format!("0x{ty:04x}"),
            name: datum_name(ty).into(),
            flags_raw: b.u16(6).unwrap(),
            raw_hex: hex::encode(raw),
            value: Value::Unknown,
            children: vec![],
            warnings: vec![],
            parse_error: None,
        };
        match parse_value(&b, ty) {
            Ok((v, children)) => {
                d.value = v;
                if let Some(start) = children {
                    d.children = parse_level(
                        &raw[start..],
                        off + start as u64,
                        rel + start as u64,
                        depth + 1,
                        budget,
                    );
                }
            }
            Err(e) => d.parse_error = Some(e.to_string()),
        }
        if let Value::RecoveryBackup(v) = &d.value {
            if !v.category.one_bit {
                d.warnings.push(
                    "category must be one nonzero bit per record; not an aggregate mask".into(),
                );
            }
            if v.status.recorded_success && v.recorded_success_time.raw == 0 {
                d.warnings.push("recorded-success bit with unset success time violates observed driver constraint".into());
            }
            if v.status.unknown_bits != 0 {
                d.warnings.push(format!(
                    "unknown status bits 0x{:04x}",
                    v.status.unknown_bits
                ));
            }
        }
        if let Value::AccountHint(v) = &d.value {
            if !v.category.one_bit || [8, 16].contains(&v.category.raw) {
                d.warnings
                    .push("account category violates observed driver constraints".into());
            }
        }
        if let Value::UnsupportedVersion { version_raw, .. } = &d.value {
            d.warnings.push(format!(
                "unsupported {} version {version_raw}; raw bytes preserved",
                d.name
            ));
        }
        if let Value::GenericDataRecord {
            declared_data_length,
            data_hex,
            ..
        } = &d.value
        {
            if usize::from(*declared_data_length) != data_hex.len() / 2 {
                d.warnings.push(format!(
                    "generic data record length says {} bytes, stores {}",
                    declared_data_length,
                    data_hex.len() / 2
                ));
            }
        }
        if !matches!(&d.value,Value::Protector{protection_type_raw,..} if protection_type_raw&0xff00==0x0800&&d.role_raw==VMK_ROLE)
        {
            for c in &mut d.children {
                if [BACKUP_INFO, BACKUP_ACCOUNT_INFO].contains(&c.type_raw) {
                    c.warnings.push(
                        "unassociated backup record: parent is not a recovery-password protector"
                            .into(),
                    );
                }
            }
        }
        out.push(d);
        cursor += size;
    }
    out
}
fn parse_value(b: &Bytes<'_>, ty: u16) -> Result<(Value, Option<usize>)> {
    // Fixed header sizes and nested-record flags from the descriptor table used by
    // FveDatumIsValidBounded in the supplied Windows fveapi.dll. The table covers
    // 0x00..0x25 except 0x24; it does not establish semantics of unknown bytes.
    let descriptor = match ty {
        0x16 => Some((88, false)),
        0x17 => Some((24, false)),
        0x19 => Some((84, false)),
        0x1f => Some((104, true)),
        0x20 => Some((29, true)),
        0x21 => Some((14, true)),
        0x22 => Some((60, true)),
        0x23 => Some((40, false)),
        0x25 => Some((12, false)),
        _ => None,
    };
    if let Some((minimum, _)) = descriptor {
        b.at(0, minimum)?;
    }
    let out = match ty {
        0 => (
            Value::Erased {
                payload_hex: hex::encode(&b.data[8..]),
            },
            None,
        ),
        1 => {
            b.at(0, 12)?;
            (
                Value::Key {
                    algorithm_raw: b.u32(8)?,
                    algorithm: KeyAlgorithm::parse(b)?,
                    key_hex: hex::encode(&b.data[12..]),
                },
                None,
            )
        }
        2 => (
            Value::Unicode {
                text: utf16z(&b.data[8..], b.base + 8)?,
            },
            None,
        ),
        3 => {
            b.at(0, 28)?;
            (
                Value::Stretch {
                    algorithm_raw: b.u32(8)?,
                    algorithm: KeyAlgorithm::parse(b)?,
                    salt_hex: hex::encode(b.at(12, 16)?),
                },
                Some(28),
            )
        }
        4 => {
            b.at(0, 12)?;
            (
                Value::UseKey {
                    algorithm_raw: b.u32(8)?,
                    algorithm: KeyAlgorithm::parse(b)?,
                },
                Some(12),
            )
        }
        5 => {
            b.at(0, 36)?;
            (
                Value::Encrypted {
                    nonce_hex: hex::encode(b.at(8, 12)?),
                    nonce_time: Filetime::new(b.u64(8)?, "nonce_time"),
                    nonce_counter: b.u32(16)?,
                    tag_hex: hex::encode(b.at(20, 16)?),
                    ciphertext_hex: hex::encode(&b.data[36..]),
                },
                None,
            )
        }
        6 => {
            let bitmap = b.u32(8)?;
            (
                Value::TpmEncoded {
                    pcr_bitmap_raw: bitmap,
                    pcr_indices: (0..32).filter(|i| bitmap & (1u32 << i) != 0).collect(),
                    sealed_blob_hex: hex::encode(&b.data[12..]),
                },
                None,
            )
        }
        7 => {
            if !(b.data.len() - 8).is_multiple_of(40) {
                return Err(malformed(
                    b.base + 8,
                    "validation allow-list must contain 40-byte entries",
                ));
            }
            let mut entries = vec![];
            for at in (8..b.data.len()).step_by(40) {
                entries.push(ValidationEntry {
                    datum_relative_offset: at,
                    entry_type_raw: b.u16(at)?,
                    policy_raw: b.u16(at + 2)?,
                    bcd_type_raw: b.u32(at + 4)?,
                    hash_hex: hex::encode(b.at(at + 8, 32)?),
                });
            }
            (Value::Validation { entries }, None)
        }
        10 => {
            b.at(0, 44)?;
            (
                Value::Update {
                    flags_raw: b.u32(8)?,
                    read_modify_write_signature_hex: hex::encode(b.at(12, 32)?),
                },
                Some(44),
            )
        }
        11 => {
            b.at(0, 52)?;
            (
                Value::ErrorLog {
                    error_code_raw: b.u32(8)?,
                    status_raw: b.u32(12)?,
                    volume_id: b.guid(16)?,
                    optional_id: b.guid(32)?,
                    flags_raw: b.u32(48)?,
                    trailing_hex: hex::encode(&b.data[52..]),
                },
                None,
            )
        }
        12..=14 => (
            Value::Opaque {
                payload_hex: hex::encode(&b.data[8..]),
            },
            None,
        ),
        0x17 => (
            Value::Guid {
                id: b.guid(8)?,
                trailing_hex: hex::encode(&b.data[24..]),
            },
            None,
        ),
        0x19 | 0x23 if b.u16(8)? != 1 => (
            Value::UnsupportedVersion {
                version_raw: b.u16(8)?,
                payload_hex: hex::encode(&b.data[8..]),
            },
            None,
        ),
        0x19 => {
            let label_units = b.data[44..76]
                .chunks_exact(2)
                .map(|c| u16::from_le_bytes([c[0], c[1]]))
                .take_while(|unit| *unit != 0)
                .collect::<Vec<_>>();
            (
                Value::GenericDataRecord {
                    version_raw: b.u16(8)?,
                    declared_data_length: b.u16(10)?,
                    first_id: b.guid(12)?,
                    second_id: b.guid(28)?,
                    label: String::from_utf16_lossy(&label_units),
                    label_raw_hex: hex::encode(b.at(44, 32)?),
                    timestamp: Filetime::new(b.u64(76)?, "generic_data_record_timestamp"),
                    data_hex: hex::encode(&b.data[84..]),
                },
                None,
            )
        }
        0x23 => (
            Value::ProvisioningInfo {
                version_raw: b.u16(8)?,
                reserved_at_10_raw: b.u16(10)?,
                scenario_raw: b.u32(12)?,
                created_at: Filetime::new(b.u64(16)?, "default_pcr_profile_created"),
                default_pcr_profile_id: b.guid(24)?,
                trailing_hex: hex::encode(&b.data[40..]),
            },
            None,
        ),
        0x1f..=0x22 if b.u16(8)? != 1 => (
            Value::UnsupportedVersion {
                version_raw: b.u16(8)?,
                payload_hex: hex::encode(&b.data[8..]),
            },
            None,
        ),
        0x22 => {
            let bitmap = b.u32(56)?;
            (
                Value::TpmEncodedBlobInfo {
                    version_raw: b.u16(8)?,
                    record_id: b.guid(10)?,
                    record_time_raw: b.u64(26)?,
                    seal_time: Filetime::new(b.u64(26)?, "tpm_binding_sealed"),
                    scenario_raw: b.u32(34)?,
                    hash_algorithm_raw: b.u16(38)?,
                    hash_algorithm: crate::tpm::algorithm(b.u16(38)?).0.into(),
                    reserved_hex: hex::encode(b.at(40, 16)?),
                    pcr_info_id: b.guid(40)?,
                    pcr_bitmap_raw: bitmap,
                    pcr_indices: (0..32).filter(|i| bitmap & (1 << i) != 0).collect(),
                },
                Some(60),
            )
        }
        0x20 => {
            let first = b.u32(21)?;
            let second = b.u32(25)?;
            (
                Value::PcrUnsealInfo {
                    version_raw: b.u16(8)?,
                    date_time: Filetime::new(b.u64(10)?, "pcr_unseal_date_time"),
                    is_secure_boot_on_raw: b.data[18],
                    tcg_log_hash_algorithm_raw: b.u16(19)?,
                    tcg_log_hash_algorithm: crate::tpm::algorithm(b.u16(19)?).0.into(),
                    all_final_pcr_values_bitmap_raw: first,
                    all_final_pcr_values_indices: (0..32)
                        .filter(|i| first & (1 << i) != 0)
                        .collect(),
                    all_pcr_data_bitmap_raw: second,
                    all_pcr_data_indices: (0..32).filter(|i| second & (1 << i) != 0).collect(),
                },
                Some(29),
            )
        }
        0x1f => {
            let bitmap = b.u32(66)?;
            (
                Value::MismatchedBindingInfo {
                    version_raw: b.u16(8)?,
                    context_flags_raw: b.u32(10)?,
                    vmk_info_id: b.guid(14)?,
                    binding_id: b.guid(30)?,
                    binding_creation_scenario_raw: b.u32(46)?,
                    seal_date_time: Filetime::new(b.u64(50)?, "binding_seal_date_time"),
                    mismatch_date_time: Filetime::new(b.u64(58)?, "binding_mismatch_date_time"),
                    pcr_bitmap_raw: bitmap,
                    pcr_indices: (0..32).filter(|i| bitmap & (1 << i) != 0).collect(),
                    tcg_log_valid_status_raw: b.u32(70)?,
                    binding_datum_valid_status_raw: b.u32(74)?,
                    mismatched_pcr_info_flags_raw: b.u32(78)?,
                    mismatched_pcr_raw: b.u32(82)?,
                    expected_algorithm_raw: b.u16(86)?,
                    expected_algorithm: crate::tpm::algorithm(b.u16(86)?).0.into(),
                    observed_algorithm_raw: b.u16(88)?,
                    observed_algorithm: crate::tpm::algorithm(b.u16(88)?).0.into(),
                    expected_events_count: b.u16(90)?,
                    observed_events_count: b.u16(92)?,
                    mismatched_event_index: b.u16(94)?,
                    expected_event_type_raw: b.u32(96)?,
                    observed_event_type_raw: b.u32(100)?,
                },
                Some(104),
            )
        }
        0x21 => (
            Value::HardwareFvek {
                version_raw: b.u16(8)?,
                record_mode_raw: b.u32(10)?,
            },
            Some(14),
        ),
        0x16 => {
            let (minimum, nested) = descriptor.unwrap();
            (
                Value::WindowsRecord {
                    minimum_size: minimum,
                    version_raw: nested.then(|| b.u16(8)).transpose()?,
                    fixed_fields_hex: hex::encode(&b.data[8..minimum]),
                    trailing_hex: if nested {
                        String::new()
                    } else {
                        hex::encode(&b.data[minimum..])
                    },
                },
                nested.then_some(minimum),
            )
        }
        0x25 => (
            Value::Simple {
                value_raw: u64::from(b.u32(8)?),
                width_bits: 32,
                trailing_hex: hex::encode(&b.data[12..]),
            },
            None,
        ),
        16 | 17 | 19 => (
            Value::Simple {
                value_raw: u64::from(b.u32(8)?),
                width_bits: 32,
                trailing_hex: hex::encode(&b.data[12..]),
            },
            None,
        ),
        20 => (
            Value::Simple {
                value_raw: b.u64(8)?,
                width_bits: 64,
                trailing_hex: hex::encode(&b.data[16..]),
            },
            None,
        ),
        18 => (
            Value::ConcatenatedHash {
                hash_buffer_hex: hex::encode(b.at(8, 20)?),
                trailing_hex: hex::encode(&b.data[28..]),
            },
            None,
        ),
        VMK_INFO => {
            b.at(0, 36)?;
            let p = b.u16(34)?;
            (
                Value::Protector {
                    id: b.guid(8)?,
                    modified: Filetime::new(b.u64(24)?, "protector_modified"),
                    unknown_u16: b.u16(32)?,
                    protection_type_raw: p,
                    protection_type: protector_name(p).into(),
                },
                Some(36),
            )
        }
        9 => {
            b.at(0, 32)?;
            (
                Value::ExternalKey {
                    id: b.guid(8)?,
                    modified: Filetime::new(b.u64(24)?, "external_key_modified"),
                },
                Some(32),
            )
        }
        15 => {
            b.at(0, 24)?;
            (
                Value::AreaDescriptors {
                    volume_header_offset: b.u64(8)?,
                    volume_header_size: b.u64(16)?,
                    trailing_hex: hex::encode(&b.data[24..]),
                    extension: if b.data.len() > 24 {
                        Some(AreaExtension::parse(b)?)
                    } else {
                        None
                    },
                },
                None,
            )
        }
        BACKUP_INFO => (Value::RecoveryBackup(parse_backup(b)?), None),
        BACKUP_ACCOUNT_INFO => (Value::AccountHint(parse_hint(b)?), None),
        0x1a => (
            Value::AllPurposeArray {
                payload_hex: hex::encode(&b.data[8..]),
            },
            None,
        ),
        0x1b => {
            b.at(0, 14)?;
            (
                Value::PcrEvent {
                    event_index: b.u16(8)?,
                    event_type_raw: b.u32(10)?,
                },
                Some(14),
            )
        }
        0x1c..=0x1e if b.u16(8)? != 1 => (
            Value::UnsupportedVersion {
                version_raw: b.u16(8)?,
                payload_hex: hex::encode(&b.data[8..]),
            },
            None,
        ),
        0x1c => {
            b.at(0, 14)?;
            (
                Value::PcrData {
                    version_raw: b.u16(8)?,
                    pcr_index: b.u16(10)?,
                    event_count: b.u16(12)?,
                },
                Some(14),
            )
        }
        0x1d => {
            b.at(0, 52)?;
            (
                Value::PcrInfo {
                    version_raw: b.u16(8)?,
                    created: Filetime::new(b.u64(10)?, "tpm_pcr_info_created"),
                    id: b.guid(18)?,
                    binding_id: b.guid(34)?,
                    pcr_count: b.u16(50)?,
                },
                Some(52),
            )
        }
        0x1e => {
            b.at(0, 56)?;
            (
                Value::TpmBindingExtension(crate::tpm::Extension {
                    version_raw: b.u16(8)?,
                    binding_id: b.guid(10)?,
                    binding_id_is_placeholder: b.guid(10)? == crate::tpm::PLACEHOLDER_ID,
                    seal_time: Filetime::new(b.u64(26)?, "tpm_binding_sealed"),
                    creation_scenario_raw: b.u32(34)?,
                    hash_algorithm_raw: b.u16(38)?,
                    hash_algorithm: crate::tpm::algorithm(b.u16(38)?).0.into(),
                    pcr_info_id: b.guid(40)?,
                }),
                Some(56),
            )
        }
        _ => (Value::Unknown, None),
    };
    Ok(out)
}
/// Parse one length-delimited datum, useful for fuzzing and fixture tests.
pub fn parse_one(data: &[u8]) -> Result<Datum> {
    let b = Bytes::new(data, 0);
    let len = b.u16(0)? as usize;
    if len != data.len() || len < 8 {
        return Err(malformed(0, "datum size mismatch"));
    }
    let mut ds = parse_datums(data, 0, 0);
    Ok(ds.remove(0))
}

/// Attach volume provenance after a parser has been given a bounded partition.
pub fn set_partition_offsets(datums: &mut [Datum], volume_base: u64) {
    for d in datums {
        d.partition_offset = d.source_offset.checked_sub(volume_base);
        set_partition_offsets(&mut d.children, volume_base);
    }
}
