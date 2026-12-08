// Copyright (C) 2026 Pascal Gujer, Hands-On Security.
// SPDX-License-Identifier: GPL-3.0-only
// Additional author-attribution term: see LICENSE-NOTICE.md.
//! Offline TPM binding metadata. Layout and writer/reader evidence:
//! docs/research/tpm-datum-001e.md. Never queries the examination host's TPM.
use crate::datum::{Datum, Value};
use bdeye_types::Filetime;
use serde::Serialize;
use sha2::{Digest, Sha256};
use uuid::Uuid;

pub const PLACEHOLDER_ID: Uuid = Uuid::from_u128(0xe0f3b476_a73e_4425_805b_0c939f260e04);

pub fn algorithm(id: u16) -> (&'static str, Option<usize>) {
    match id {
        4 => ("SHA-1", Some(20)),
        0xb => ("SHA-256", Some(32)),
        0xc => ("SHA-384", Some(48)),
        0xd => ("SHA-512", Some(64)),
        _ => ("Unknown TPM hash algorithm", None),
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct Extension {
    pub version_raw: u16,
    pub binding_id: Uuid,
    pub binding_id_is_placeholder: bool,
    pub seal_time: Filetime,
    pub creation_scenario_raw: u32,
    pub hash_algorithm_raw: u16,
    pub hash_algorithm: String,
    pub pcr_info_id: Uuid,
}

#[derive(Debug, Clone, Serialize)]
pub struct Binding {
    pub source_offset: u64,
    pub format: String,
    pub protector_id: Uuid,
    pub protector_source_offset: u64,
    pub sealed_blob_source_offset: Option<u64>,
    #[serde(flatten)]
    pub extension: Extension,
    pub pcr_selection_status: String,
    pub pcr_indices: Vec<u8>,
    pub pcr_info_source_offset: Option<u64>,
    pub pcr_info_status: String,
    pub expected_pcr_values: Vec<PcrValue>,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct PcrValue {
    pub pcr_index: u8,
    pub expected_digest_hex: String,
    pub events: Vec<Measurement>,
    pub replay: Replay,
}

#[derive(Debug, Clone, Serialize)]
pub struct Measurement {
    pub source_offset: u64,
    pub event_index: u16,
    pub event_type_raw: u32,
    pub label: Option<String>,
    pub digest_hex: String,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ReplayStatus {
    Match,
    Mismatch,
    Unavailable,
}

#[derive(Debug, Clone, Serialize)]
pub struct Replay {
    pub status: ReplayStatus,
    pub basis: String,
    pub initial_digest_hex: Option<String>,
    pub computed_digest_hex: Option<String>,
    pub reason: Option<String>,
}
impl Replay {
    fn unavailable(reason: impl Into<String>) -> Self {
        Self {
            status: ReplayStatus::Unavailable,
            basis: "zero_initialized_event_digest_replay".into(),
            initial_digest_hex: None,
            computed_digest_hex: None,
            reason: Some(reason.into()),
        }
    }
}

/// Resolve only direct VMK children and same-dataset PCR-info records. A type
/// 0x22 record contains its own sealed payload, so it does not need to be paired
/// with the primary type 0x6 blob by position.
pub fn bindings(datums: &[Datum]) -> Vec<Binding> {
    let mut result = vec![];
    for protector in datums.iter().filter(|d| d.protector().is_some()) {
        let Value::Protector {
            id,
            protection_type_raw,
            ..
        } = &protector.value
        else {
            continue;
        };
        if protection_type_raw & 0x0100 == 0 {
            continue;
        }
        let blobs: Vec<_> = protector
            .children
            .iter()
            .filter(|d| d.type_raw == 6)
            .collect();
        let extension_count = protector
            .children
            .iter()
            .filter(|d| d.type_raw == 0x1e)
            .count();
        for datum in &protector.children {
            let (format, extension) = match &datum.value {
                Value::TpmBindingExtension(extension) => {
                    ("encoded_key_with_extension", extension.clone())
                }
                Value::TpmEncodedBlobInfo {
                    version_raw,
                    record_id,
                    seal_time,
                    scenario_raw,
                    hash_algorithm_raw,
                    hash_algorithm,
                    pcr_info_id,
                    ..
                } => (
                    "encoded_blob_info_v1",
                    Extension {
                        version_raw: *version_raw,
                        binding_id: *record_id,
                        binding_id_is_placeholder: *record_id == PLACEHOLDER_ID,
                        seal_time: seal_time.clone(),
                        creation_scenario_raw: *scenario_raw,
                        hash_algorithm_raw: *hash_algorithm_raw,
                        hash_algorithm: hash_algorithm.clone(),
                        pcr_info_id: *pcr_info_id,
                    },
                ),
                _ => continue,
            };
            let mut binding = Binding {
                source_offset: datum.source_offset,
                format: format.into(),
                protector_id: *id,
                protector_source_offset: protector.source_offset,
                sealed_blob_source_offset: None,
                extension: extension.clone(),
                pcr_selection_status: "unavailable".into(),
                pcr_indices: vec![],
                pcr_info_source_offset: None,
                pcr_info_status: "missing".into(),
                expected_pcr_values: vec![],
                warnings: vec![],
            };
            resolve(&mut binding, datum, &blobs, extension_count, datums);
            result.push(binding);
        }
    }
    result
}

fn resolve(
    binding: &mut Binding,
    record: &Datum,
    blobs: &[&Datum],
    extension_count: usize,
    datums: &[Datum],
) {
    let linked: Vec<_> = datums.iter().filter(|d| {
        d.role_raw == 0x1e && matches!(&d.value, Value::PcrInfo { id, .. } if *id == binding.extension.pcr_info_id)
    }).collect();
    let info = match linked.as_slice() {
        [] => {
            binding
                .warnings
                .push("linked PCR-info record is missing or unsupported".into());
            None
        }
        [d] => {
            if matches!(&d.value, Value::PcrInfo { binding_id, .. } if *binding_id == binding.extension.binding_id)
                && d.flags_raw & 4 == record.flags_raw & 4
                && !d.has_error()
            {
                binding.pcr_info_source_offset = Some(d.source_offset);
                binding.pcr_info_status = "linked".into();
                Some(*d)
            } else {
                binding.pcr_info_status = "invalid_link".into();
                binding.warnings.push(
                    "PCR-info binding identifier, flag 0x0004, or record structure is inconsistent"
                        .into(),
                );
                None
            }
        }
        _ => {
            binding.pcr_info_status = "ambiguous".into();
            binding
                .warnings
                .push("multiple PCR-info records have the referenced identifier".into());
            None
        }
    };
    let (pcr_indices, pcr_bitmap_raw) = match &record.value {
        Value::TpmBindingExtension(_) => {
            if blobs.len() != 1 || extension_count != 1 {
                binding.pcr_selection_status = "ambiguous_or_missing".into();
                binding.warnings.push("expected one TPM blob and one binding extension in this protector; PCR values cannot be assigned safely".into());
                return;
            }
            let blob = blobs[0];
            let Value::TpmEncoded {
                pcr_indices,
                pcr_bitmap_raw,
                ..
            } = &blob.value
            else {
                binding
                    .warnings
                    .push("TPM blob could not be decoded; PCR selection unavailable".into());
                return;
            };
            binding.sealed_blob_source_offset = Some(blob.source_offset);
            (pcr_indices, pcr_bitmap_raw)
        }
        Value::TpmEncodedBlobInfo {
            pcr_indices,
            pcr_bitmap_raw,
            ..
        } => {
            if record.has_error() || record.children.len() != 2 {
                binding.warnings.push(
                    "TPM encoded blob info must contain one sealed payload and one final-PCR array"
                        .into(),
                );
                return;
            }
            let sealed: Vec<_> = record
                .children
                .iter()
                .filter(|d| d.role_raw == 0x29 && d.type_raw == 0x1a)
                .collect();
            let [sealed] = sealed.as_slice() else {
                binding.warnings.push(
                    "TPM encoded blob info has no unique sealed payload (role 0x0029)".into(),
                );
                return;
            };
            if sealed.has_error()
                || !matches!(&sealed.value, Value::AllPurposeArray { payload_hex } if !payload_hex.is_empty())
            {
                binding
                    .warnings
                    .push("TPM sealed payload is malformed or empty".into());
                return;
            }
            binding.sealed_blob_source_offset = Some(sealed.source_offset);
            (pcr_indices, pcr_bitmap_raw)
        }
        _ => return,
    };
    if pcr_bitmap_raw >> 24 != 0 {
        binding.pcr_selection_status = "invalid".into();
        binding
            .warnings
            .push("TPM PCR bitmap contains indices outside 0..23".into());
        return;
    }
    binding.pcr_selection_status = "decoded".into();
    binding.pcr_indices = pcr_indices.clone();
    let Some(width) = algorithm(binding.extension.hash_algorithm_raw).1 else {
        binding.warnings.push(format!(
            "unsupported TPM hash algorithm 0x{:04x}; final-PCR array retained raw",
            binding.extension.hash_algorithm_raw
        ));
        return;
    };
    if record.has_error() {
        binding
            .warnings
            .push("malformed binding record children; final-PCR array cannot be decoded".into());
        return;
    }
    let arrays: Vec<_> = record
        .children
        .iter()
        .filter(|d| d.type_raw == 0x1a && d.role_raw == 0x1f)
        .collect();
    let [array] = arrays.as_slice() else {
        binding
            .warnings
            .push("expected exactly one final-PCR array in the binding record".into());
        return;
    };
    let Value::AllPurposeArray { payload_hex } = &array.value else {
        return;
    };
    let Ok(payload) = hex::decode(payload_hex) else {
        return;
    };
    if payload.len() != pcr_indices.len() * width {
        binding.warnings.push(format!(
            "final-PCR array has {} bytes; selection and hash algorithm require {}",
            payload.len(),
            pcr_indices.len() * width
        ));
        return;
    }
    let info = info.filter(|d| {
        let Value::PcrInfo { pcr_count, .. } = d.value else {
            return false;
        };
        let indices: Option<Vec<_>> = d
            .children
            .iter()
            .map(|c| match c.value {
                Value::PcrData { pcr_index, .. } => Some(pcr_index),
                _ => None,
            })
            .collect();
        let expected: Vec<_> = pcr_indices.iter().map(|v| u16::from(*v)).collect();
        let valid =
            usize::from(pcr_count) == d.children.len() && indices.as_ref() == Some(&expected);
        if !valid {
            binding.pcr_info_status = "inconsistent_pcr_sequence".into();
            binding.warnings.push(
                "PCR-info count or PCR order differs from the selected PCRs; replay unavailable"
                    .into(),
            );
        }
        valid
    });
    for (position, (&pcr_index, digest)) in pcr_indices
        .iter()
        .zip(payload.chunks_exact(width))
        .enumerate()
    {
        let mut value = PcrValue {
            pcr_index,
            expected_digest_hex: hex::encode(digest),
            events: vec![],
            replay: Replay::unavailable(format!("PCR-info record: {}", binding.pcr_info_status)),
        };
        if let Some(info) = info {
            replay(
                &mut value,
                &info.children[position],
                binding.extension.hash_algorithm_raw,
                width,
            );
            match value.replay.status {
                ReplayStatus::Mismatch => binding.warnings.push(format!(
                    "PCR {pcr_index} measurement replay from zero does not match the saved value"
                )),
                ReplayStatus::Unavailable => binding.warnings.push(format!(
                    "PCR {pcr_index} replay unavailable: {}",
                    value.replay.reason.as_deref().unwrap_or("unknown reason")
                )),
                ReplayStatus::Match => {}
            }
        }
        binding.expected_pcr_values.push(value);
    }
}

fn replay(value: &mut PcrValue, data: &Datum, algorithm: u16, width: usize) {
    let outcome = measurements(data, width, &mut value.events);
    if let Err(reason) = outcome {
        value.replay = Replay::unavailable(reason);
        return;
    }
    if ![4, 0xb].contains(&algorithm) || value.pcr_index > 15 {
        value.replay =
            Replay::unavailable("replay supports SHA-1/SHA-256 and zero-initialized PCRs 0..15");
        return;
    }
    let mut digest = vec![0; width];
    for event in &value.events {
        let Ok(measurement) = hex::decode(&event.digest_hex) else {
            return;
        };
        digest.extend_from_slice(&measurement);
        digest = if algorithm == 4 {
            sha1::Sha1::digest(&digest).to_vec()
        } else {
            Sha256::digest(&digest).to_vec()
        };
    }
    let computed = hex::encode(digest);
    value.replay = Replay {
        status: if computed == value.expected_digest_hex {
            ReplayStatus::Match
        } else {
            ReplayStatus::Mismatch
        },
        basis: "zero_initialized_event_digest_replay".into(),
        initial_digest_hex: Some(hex::encode(vec![0; width])),
        computed_digest_hex: Some(computed),
        reason: None,
    };
}

fn measurements(
    data: &Datum,
    width: usize,
    out: &mut Vec<Measurement>,
) -> std::result::Result<(), String> {
    let Value::PcrData { event_count, .. } = data.value else {
        return Err("unsupported PCR-data record".into());
    };
    if data.has_error() || usize::from(event_count) != data.children.len() {
        return Err("PCR-event count or structure is invalid".into());
    }
    for (position, event) in data.children.iter().enumerate() {
        let Value::PcrEvent {
            event_index,
            event_type_raw,
        } = event.value
        else {
            return Err("unsupported PCR-event record".into());
        };
        if usize::from(event_index) != position {
            return Err("PCR-event indices are not sequential".into());
        }
        let arrays: Vec<_> = event
            .children
            .iter()
            .filter(|d| d.role_raw == 0x1c)
            .collect();
        let [array] = arrays.as_slice() else {
            return Err("missing or ambiguous measurement digest".into());
        };
        let Value::AllPurposeArray { payload_hex } = &array.value else {
            return Err("unsupported measurement digest format".into());
        };
        if payload_hex.len() != width * 2 {
            return Err("measurement digest length differs from the hash algorithm".into());
        }
        let labels: Vec<_> = event
            .children
            .iter()
            .filter(|d| d.role_raw == 0x1d)
            .collect();
        let label = match labels.as_slice() {
            [] => None,
            [d] => match &d.value {
                Value::Unicode { text } => Some(text.clone()),
                _ => return Err("unsupported measurement label".into()),
            },
            _ => return Err("multiple measurement labels".into()),
        };
        if event.children.len() != arrays.len() + labels.len() {
            return Err("unrecognized PCR-event fields; replay unavailable".into());
        }
        out.push(Measurement {
            source_offset: event.source_offset,
            event_index,
            event_type_raw,
            label,
            digest_hex: payload_hex.clone(),
        });
    }
    Ok(())
}
