// Copyright (C) 2026 Pascal Gujer, Hands-On Security.
// SPDX-License-Identifier: GPL-3.0-only
// Additional author-attribution term: see LICENSE-NOTICE.md.
//! Authenticated, read-only derivation from one parsed metadata copy.
use crate::{
    datum::{parse_one, Datum, Value},
    Dataset,
};
use aes::{Aes128, Aes256};
use bdeye_types::{Error, Result};
use ccm::{
    aead::{generic_array::GenericArray, AeadInPlace, KeyInit},
    consts::{U12, U16},
    Ccm,
};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use uuid::Uuid;
use zeroize::Zeroizing;

type Aes256Ccm = Ccm<Aes256, U16, U12>;
type Aes128Ccm = Ccm<Aes128, U16, U12>;

#[derive(Debug, Clone, Serialize)]
pub struct DerivedFvek {
    pub source_offset: u64,
    pub algorithm_raw: u32,
    pub key_hex: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct KeyMaterial {
    pub protector_id: Option<Uuid>,
    pub protector_source_offset: Option<u64>,
    pub recovery_datum_source_offset: Option<u64>,
    pub vmk_datum_source_offset: Option<u64>,
    pub recovery_password: Option<String>,
    pub vmk_hex: String,
    pub fveks: Vec<DerivedFvek>,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct RecoveredPassword {
    pub protector_id: Option<Uuid>,
    pub protector_source_offset: Option<u64>,
    pub encrypted_datum_source_offset: Option<u64>,
    pub password: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct ClearKeyFinding {
    pub copy_number: usize,
    pub copy_source_offset: u64,
    pub protector_id: Uuid,
    pub protector_source_offset: u64,
    pub clear_key_source_offset: Option<u64>,
    pub encrypted_vmk_source_offset: Option<u64>,
    pub status: String,
    pub clear_key_hex: Option<String>,
    pub vmk_hex: Option<String>,
    pub fveks: Vec<DerivedFvek>,
    pub recovery_passwords: Vec<RecoveredPassword>,
    pub remaining_reboots: Option<u8>,
    pub remaining_reboots_note: String,
    pub warnings: Vec<String>,
}

fn clear_finding(
    copy_number: usize,
    copy_source_offset: u64,
    protector: &Datum,
) -> ClearKeyFinding {
    ClearKeyFinding {
        copy_number,
        copy_source_offset,
        protector_id: protector_id(protector),
        protector_source_offset: protector.source_offset,
        clear_key_source_offset: None,
        encrypted_vmk_source_offset: None,
        status: "protector_observed_unverified".into(),
        clear_key_hex: None,
        vmk_hex: None,
        fveks: Vec::new(),
        recovery_passwords: Vec::new(),
        remaining_reboots: (protector.flags_raw & 0x0004 != 0)
            .then_some((protector.flags_raw >> 8) as u8),
        remaining_reboots_note: if protector.flags_raw & 0x0004 != 0 {
            "Counter encoded in this clear-key protector (datum flags high byte); captured value is a snapshot, not a live reboot count".into()
        } else {
            "No reboot counter encoded in this clear-key protector; current live count is unknown"
                .into()
        },
        warnings: Vec::new(),
    }
}

#[derive(Default)]
pub struct RecoveryVerificationCache {
    stretched: HashMap<[u8; 32], Zeroizing<[u8; 32]>>,
}

impl RecoveryVerificationCache {
    fn key(&mut self, raw: &[u8; 16], salt: &[u8; 16]) -> &[u8; 32] {
        let mut input = Zeroizing::new([0u8; 32]);
        input[..16].copy_from_slice(raw);
        input[16..].copy_from_slice(salt);
        let digest: [u8; 32] = Sha256::digest(*input).into();
        self.stretched
            .entry(digest)
            .or_insert_with(|| stretch_password(raw, salt))
    }
}

fn recovery_opens_parent(
    protector: &Datum,
    raw: &[u8; 16],
    expected_vmk: &[u8],
    cache: &mut RecoveryVerificationCache,
) -> bool {
    for child in &protector.children {
        let Value::Stretch { salt_hex, .. } = &child.value else {
            continue;
        };
        let Ok(salt) = hex::decode(salt_hex) else {
            continue;
        };
        let Ok(salt): std::result::Result<[u8; 16], _> = salt.try_into() else {
            continue;
        };
        let derived = cache.key(raw, &salt);
        for candidate in &protector.children {
            if !matches!(candidate.value, Value::Encrypted { .. }) {
                continue;
            }
            if encrypted(candidate, derived).is_ok_and(|(vmk, _)| vmk.as_slice() == expected_vmk) {
                return true;
            }
        }
    }
    false
}

/// Inspect clear-key protectors in one physical metadata copy. The unprotected
/// child key must authenticate the encrypted VMK before an access path is claimed.
pub fn inspect_clear_keys(
    dataset: &Dataset,
    copy_number: usize,
    copy_source_offset: u64,
    copy_valid: bool,
    verification_cache: &mut RecoveryVerificationCache,
) -> Vec<ClearKeyFinding> {
    let mut findings = Vec::new();
    for protector in dataset.datums.iter().filter(|d| {
        d.role_raw == 2 && matches!(&d.value, Value::Protector { protection_type_raw, .. } if protection_type_raw & 0xff00 == 0)
    }) {
        let clear_keys: Vec<&Datum> = protector.children.iter()
            .filter(|child| matches!(child.value, Value::Key { .. }))
            .collect();
        if clear_keys.is_empty() {
            let mut finding = clear_finding(copy_number, copy_source_offset, protector);
            finding.warnings.push("Clear-key protector has no parsed unencrypted key datum".into());
            findings.push(finding);
            continue;
        }
        for clear_datum in clear_keys {
            let mut finding = clear_finding(copy_number, copy_source_offset, protector);
            finding.clear_key_source_offset = Some(clear_datum.source_offset);
            let Value::Key { key_hex, .. } = &clear_datum.value else { unreachable!() };
            finding.clear_key_hex = Some(key_hex.clone());
            if !copy_valid {
                finding.status = "metadata_copy_invalid_unverified".into();
                finding.warnings.push("Metadata copy is not structurally valid and CRC-valid; clear-key use was not attempted".into());
                findings.push(finding);
                continue;
            }
            let Ok(clear_key) = hex::decode(key_hex) else {
                finding.warnings.push("Clear-key bytes could not be decoded".into());
                findings.push(finding);
                continue;
            };
            let clear_key = Zeroizing::new(clear_key);
            if !matches!(clear_key.len(), 16 | 32) {
                finding.warnings.push("Clear-key datum is not 16 or 32 bytes".into());
                findings.push(finding);
                continue;
            }
            for encrypted_vmk in protector.children.iter().filter(|child| matches!(child.value, Value::Encrypted { .. })) {
                let Ok((vmk, _)) = encrypted(encrypted_vmk, &clear_key) else { continue };
                if vmk.len() != 32 { continue; }
                finding.encrypted_vmk_source_offset = Some(encrypted_vmk.source_offset);
                let vmk_hex = hex::encode(&*vmk);
                finding.vmk_hex = Some(vmk_hex.clone());
                finding.status = "vmk_authenticated".into();
                match fveks(dataset, &vmk) {
                    Ok(keys) => {
                        finding.fveks = keys;
                        finding.status = "offline_access_confirmed".into();
                    }
                    Err(error) => finding.warnings.push(error.to_string()),
                }
                match from_vmk_cached(dataset, &vmk_hex, verification_cache) {
                    Ok(chains) => {
                        for chain in chains {
                            if let Some(password) = chain.recovery_password {
                                if !finding.recovery_passwords.iter().any(|r| r.protector_source_offset == chain.protector_source_offset && r.password == password) {
                                    finding.recovery_passwords.push(RecoveredPassword {
                                        protector_id: chain.protector_id,
                                        protector_source_offset: chain.protector_source_offset,
                                        encrypted_datum_source_offset: chain.recovery_datum_source_offset,
                                        password,
                                    });
                                }
                            }
                        }
                    }
                    Err(error) => finding.warnings.push(error.to_string()),
                }
                if finding.recovery_passwords.is_empty() {
                    finding.warnings.push("No numerical recovery password could be authenticated and verified for this VMK".into());
                }
                break;
            }
            if finding.vmk_hex.is_none() {
                finding.warnings.push("Clear key did not authenticate an encrypted VMK in this metadata copy".into());
            }
            findings.push(finding);
        }
    }
    findings
}

/// Parse the eight six-digit groups, including their BitLocker modulus and check digit.
pub fn parse_recovery_password(input: &str) -> Result<[u8; 16]> {
    let groups: Vec<&str> = input.split('-').collect();
    if groups.len() != 8 {
        return Err(Error::Input(
            "recovery password needs eight six-digit groups".into(),
        ));
    }
    let mut out = [0u8; 16];
    for (i, group) in groups.iter().enumerate() {
        if group.len() != 6 || !group.bytes().all(|b| b.is_ascii_digit()) {
            return Err(Error::Input(format!(
                "recovery password group {} must have six digits",
                i + 1
            )));
        }
        let digits: Vec<i32> = group.bytes().map(|b| i32::from(b - b'0')).collect();
        let n: u32 = group
            .parse()
            .map_err(|_| Error::Input("invalid recovery password".into()))?;
        if n >= 720_896
            || !n.is_multiple_of(11)
            || (digits[0] - digits[1] + digits[2] - digits[3] + digits[4]).rem_euclid(11)
                != digits[5]
        {
            return Err(Error::Input(format!(
                "recovery password group {} has an invalid checksum or value",
                i + 1
            )));
        }
        out[2 * i..2 * i + 2].copy_from_slice(&((n / 11) as u16).to_le_bytes());
    }
    Ok(out)
}

pub fn format_recovery_password(raw: &[u8]) -> Result<String> {
    if raw.len() != 16 {
        return Err(Error::Input(
            "decrypted recovery password must be 16 bytes".into(),
        ));
    }
    Ok(raw
        .chunks_exact(2)
        .map(|pair| {
            format!(
                "{:06}",
                u32::from(u16::from_le_bytes([pair[0], pair[1]])) * 11
            )
        })
        .collect::<Vec<_>>()
        .join("-"))
}

fn stretch_password(raw: &[u8; 16], salt: &[u8]) -> Zeroizing<[u8; 32]> {
    let password_hash = Sha256::digest(raw);
    let mut state = Zeroizing::new([0u8; 88]);
    state[32..64].copy_from_slice(&password_hash);
    state[64..80].copy_from_slice(salt);
    for counter in 0..0x100000u64 {
        state[80..88].copy_from_slice(&counter.to_le_bytes());
        let digest = Sha256::digest(*state);
        state[..32].copy_from_slice(&digest);
    }
    let mut result = Zeroizing::new([0u8; 32]);
    result.copy_from_slice(&state[..32]);
    result
}

fn encrypted(d: &Datum, key: &[u8]) -> Result<(Zeroizing<Vec<u8>>, u32)> {
    let Value::Encrypted {
        nonce_hex,
        tag_hex,
        ciphertext_hex,
        ..
    } = &d.value
    else {
        return Err(Error::Input("expected an AES-CCM datum".into()));
    };
    if !matches!(key.len(), 16 | 32) {
        return Err(Error::Input("AES-CCM key must be 16 or 32 bytes".into()));
    }
    let nonce =
        hex::decode(nonce_hex).map_err(|_| Error::Input("invalid metadata nonce".into()))?;
    let tag = hex::decode(tag_hex)
        .map_err(|_| Error::Input("invalid metadata authentication tag".into()))?;
    let mut plaintext = Zeroizing::new(
        hex::decode(ciphertext_hex)
            .map_err(|_| Error::Input("invalid metadata ciphertext".into()))?,
    );
    if nonce.len() != 12 || tag.len() != 16 || plaintext.len() < 12 {
        return Err(Error::Input("invalid encrypted key datum lengths".into()));
    }
    let authenticated = if key.len() == 16 {
        Aes128Ccm::new_from_slice(key)
            .map_err(|_| Error::Input("invalid AES-CCM key".into()))?
            .decrypt_in_place_detached(
                GenericArray::from_slice(&nonce),
                b"",
                &mut plaintext,
                GenericArray::from_slice(&tag),
            )
    } else {
        Aes256Ccm::new_from_slice(key)
            .map_err(|_| Error::Input("invalid AES-CCM key".into()))?
            .decrypt_in_place_detached(
                GenericArray::from_slice(&nonce),
                b"",
                &mut plaintext,
                GenericArray::from_slice(&tag),
            )
    };
    authenticated.map_err(|_| {
        Error::Input(format!(
            "AES-CCM authentication failed at source 0x{:x}",
            d.source_offset
        ))
    })?;
    let parsed = parse_one(&plaintext)?;
    let Value::Key {
        algorithm_raw,
        key_hex,
        ..
    } = parsed.value
    else {
        return Err(Error::Input(
            "authenticated plaintext is not a key datum".into(),
        ));
    };
    let bytes = Zeroizing::new(
        hex::decode(key_hex).map_err(|_| Error::Input("invalid decrypted key".into()))?,
    );
    Ok((bytes, algorithm_raw))
}

fn fveks(dataset: &Dataset, vmk: &[u8]) -> Result<Vec<DerivedFvek>> {
    let mut found = Vec::new();
    for datum in &dataset.datums {
        if !matches!(datum.role_raw, 3 | 12) || !matches!(datum.value, Value::Encrypted { .. }) {
            continue;
        }
        if let Ok((key, algorithm_raw)) = encrypted(datum, vmk) {
            if algorithm_raw as u16 != dataset.encryption_raw || !matches!(key.len(), 16 | 32 | 64)
            {
                continue;
            }
            found.push(DerivedFvek {
                source_offset: datum.source_offset,
                algorithm_raw,
                key_hex: hex::encode(&*key),
            });
        }
    }
    if found.is_empty() {
        return Err(Error::Input(
            "no FVEK authenticated with this VMK in the selected metadata copy".into(),
        ));
    }
    Ok(found)
}

fn recovery_protectors(dataset: &Dataset) -> impl Iterator<Item = &Datum> {
    dataset.datums.iter().filter(|d| d.role_raw == 2 && matches!(&d.value, Value::Protector { protection_type_raw, .. } if protection_type_raw & 0xff00 == 0x0800))
}

fn protector_id(d: &Datum) -> Uuid {
    match &d.value {
        Value::Protector { id, .. } => *id,
        _ => unreachable!(),
    }
}

/// One invocation's password and stretched keys; both are wiped when dropped.
pub struct RecoveryPassword {
    raw: Zeroizing<[u8; 16]>,
    text: String,
    stretched: HashMap<[u8; 16], Zeroizing<[u8; 32]>>,
}
impl RecoveryPassword {
    pub fn new(password: &str) -> Result<Self> {
        Ok(Self {
            raw: Zeroizing::new(parse_recovery_password(password)?),
            text: password.to_owned(),
            stretched: HashMap::new(),
        })
    }
    /// Try every numerical protector in this copy. A valid-looking password
    /// is never evidence of a match without authenticating the encrypted VMK.
    pub fn derive(&mut self, dataset: &Dataset) -> Result<Vec<KeyMaterial>> {
        let mut results = Vec::new();
        for protector in recovery_protectors(dataset) {
            for stretch in &protector.children {
                let Value::Stretch { salt_hex, .. } = &stretch.value else {
                    continue;
                };
                let salt = hex::decode(salt_hex)
                    .map_err(|_| Error::Input("invalid protector salt".into()))?;
                let Ok(salt): std::result::Result<[u8; 16], _> = salt.try_into() else {
                    continue;
                };
                let derived = self
                    .stretched
                    .entry(salt)
                    .or_insert_with(|| stretch_password(&self.raw, &salt));
                for datum in &protector.children {
                    if !matches!(datum.value, Value::Encrypted { .. }) {
                        continue;
                    }
                    let Ok((vmk, _)) = encrypted(datum, &derived[..]) else {
                        continue;
                    };
                    if vmk.len() != 32 {
                        continue;
                    }
                    let (keys, warnings) = match fveks(dataset, &vmk) {
                        Ok(keys) => (keys, Vec::new()),
                        Err(error) => (Vec::new(), vec![error.to_string()]),
                    };
                    results.push(KeyMaterial {
                        protector_id: Some(protector_id(protector)),
                        protector_source_offset: Some(protector.source_offset),
                        recovery_datum_source_offset: None,
                        vmk_datum_source_offset: Some(datum.source_offset),
                        recovery_password: Some(self.text.clone()),
                        vmk_hex: hex::encode(&*vmk),
                        fveks: keys,
                        warnings,
                    });
                }
            }
        }
        if results.is_empty() {
            return Err(Error::Input(
                "recovery password did not authenticate a VMK in this metadata copy".into(),
            ));
        }
        Ok(results)
    }
}

pub fn from_recovery_password(dataset: &Dataset, password: &str) -> Result<Vec<KeyMaterial>> {
    RecoveryPassword::new(password)?.derive(dataset)
}

/// A captured VMK can open a recovery-password datum stored below its protector's
/// stretch container. The authenticated plaintext is a key datum with 16 password bytes.
pub fn from_vmk(dataset: &Dataset, vmk_hex: &str) -> Result<Vec<KeyMaterial>> {
    from_vmk_cached(dataset, vmk_hex, &mut RecoveryVerificationCache::default())
}

fn from_vmk_cached(
    dataset: &Dataset,
    vmk_hex: &str,
    verification_cache: &mut RecoveryVerificationCache,
) -> Result<Vec<KeyMaterial>> {
    let vmk = Zeroizing::new(
        hex::decode(vmk_hex).map_err(|_| Error::Input("VMK must be hexadecimal".into()))?,
    );
    if vmk.len() != 32 {
        return Err(Error::Input("VMK must be exactly 32 bytes".into()));
    }
    let (keys, fvek_warning) = match fveks(dataset, &vmk) {
        Ok(keys) => (keys, None),
        Err(error) => (Vec::new(), Some(error.to_string())),
    };
    let mut results = Vec::new();
    for protector in recovery_protectors(dataset) {
        for container in &protector.children {
            if !matches!(container.value, Value::Stretch { .. }) {
                continue;
            }
            for datum in &container.children {
                if datum.role_raw != 18 || !matches!(datum.value, Value::Encrypted { .. }) {
                    continue;
                }
                let Ok((password_bytes, _)) = encrypted(datum, &vmk) else {
                    continue;
                };
                if password_bytes.len() != 16 {
                    continue;
                }
                let password = format_recovery_password(&password_bytes)?;
                // The record may be stale. Confirm this password opens the same
                // protector VMK before representing it as a usable recovery path.
                let Ok(raw): std::result::Result<[u8; 16], _> =
                    password_bytes.as_slice().try_into()
                else {
                    continue;
                };
                let matches_parent =
                    recovery_opens_parent(protector, &raw, &vmk, verification_cache);
                if !matches_parent {
                    continue;
                }
                results.push(KeyMaterial {
                    protector_id: Some(protector_id(protector)),
                    protector_source_offset: Some(protector.source_offset),
                    recovery_datum_source_offset: Some(datum.source_offset),
                    vmk_datum_source_offset: None,
                    recovery_password: Some(password),
                    vmk_hex: hex::encode(&*vmk),
                    fveks: keys.clone(),
                    warnings: fvek_warning.iter().cloned().collect(),
                });
            }
        }
    }
    if results.is_empty() {
        if keys.is_empty() {
            return Err(Error::Input("VMK authenticated neither an FVEK nor a numerical recovery password in this metadata copy".into()));
        }
        results.push(KeyMaterial {
            protector_id: None, protector_source_offset: None, recovery_password: None,
            recovery_datum_source_offset: None, vmk_datum_source_offset: None,
            vmk_hex: hex::encode(&*vmk), fveks: keys,
            warnings: std::iter::once("No numerical recovery password was both authenticated and verified to unlock its protector VMK in this metadata copy".into())
                .chain(fvek_warning).collect(),
        });
    }
    Ok(results)
}
