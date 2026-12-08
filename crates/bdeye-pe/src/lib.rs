// Copyright (C) 2026 Pascal Gujer, Hands-On Security.
// SPDX-License-Identifier: GPL-3.0-only
// Additional author-attribution term: see LICENSE-NOTICE.md.
//! Bounded PE certificate inventory. Parsed certificate presence is not trust.
pub mod fat;
pub mod verify;
use bdeye_types::{malformed, sha256, Bytes, Error, Result};
use cms::{cert::CertificateChoices, content_info::ContentInfo, signed_data::SignedData};
use der::{Decode, Encode};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KnownCertificate {
    pub sha256: String,
    pub name: String,
    pub generation: String,
    pub source: String,
}
#[derive(Debug, Clone, Serialize)]
pub struct Signer {
    pub issuer: Option<String>,
    pub serial_hex: Option<String>,
    pub subject_key_identifier_hex: Option<String>,
    pub digest_algorithm: String,
    pub signature_algorithm: String,
    pub signature_hex: String,
    pub verification: verify::Verification,
}
#[derive(Debug, Clone, Serialize)]
pub struct Certificate {
    pub subject: String,
    pub issuer: String,
    pub serial_hex: String,
    pub sha256: String,
    pub not_before: String,
    pub not_after: String,
    pub signature_algorithm: String,
    pub der_hex: String,
}
#[derive(Debug, Clone, Serialize)]
pub struct EmbeddedSignature {
    /// WIN_CERTIFICATE origin; nested CMS uses the containing record offset.
    pub file_offset: u64,
    pub location_kind: String,
    pub size: u32,
    pub revision: u16,
    pub certificate_type: u16,
    pub content_type: Option<String>,
    pub digest_algorithms: Vec<String>,
    pub certificates: Vec<Certificate>,
    pub signers: Vec<Signer>,
    pub warnings: Vec<String>,
    pub raw_hex: String,
    pub nested_signatures: Vec<EmbeddedSignature>,
}
#[derive(Debug, Clone, Serialize)]
pub struct PeReport {
    pub file_size: usize,
    pub sha256: String,
    pub machine_raw: u16,
    pub timestamp_raw: u32,
    pub certificate_table_offset: u32,
    pub certificate_table_size: u32,
    pub signatures: Vec<EmbeddedSignature>,
    pub embedded_signature_present: bool,
    pub cryptographic_validation: String,
    pub chain_trust: String,
    pub signing_generation: String,
    pub classification_basis: String,
    pub warnings: Vec<String>,
    pub known_certificate_matches: Vec<KnownCertificate>,
}
pub fn inspect(data: &[u8]) -> Result<PeReport> {
    let b = Bytes::new(data, 0);
    if b.at(0, 2)? != b"MZ" {
        return Err(malformed(0, "DOS MZ signature missing"));
    }
    let pe = b.u32(0x3c)? as usize;
    if b.at(pe, 4)? != b"PE\0\0" {
        return Err(malformed(pe as u64, "PE signature missing"));
    }
    let optional = pe
        .checked_add(24)
        .ok_or_else(|| malformed(pe as u64, "PE offset overflow"))?;
    let size = b.u16(pe + 20)? as usize;
    let opt = Bytes::new(b.at(optional, size)?, optional as u64);
    let (num, dir) = match opt.u16(0)? {
        0x10b => (92, 96),
        0x20b => (108, 112),
        v => return Err(Error::Unsupported(format!("PE optional header 0x{v:04x}"))),
    };
    let (offset, length) = if opt.u32(num)? > 4 {
        (opt.u32(dir + 32)?, opt.u32(dir + 36)?)
    } else {
        (0, 0)
    };
    let mut r = PeReport {
        file_size: data.len(),
        sha256: sha256(data),
        machine_raw: b.u16(pe + 4)?,
        timestamp_raw: b.u32(pe + 8)?,
        certificate_table_offset: offset,
        certificate_table_size: length,
        signatures: vec![],
        embedded_signature_present: false,
        cryptographic_validation: "not_present".into(),
        chain_trust: "not_evaluated_offline".into(),
        signing_generation: "Unknown".into(),
        classification_basis: "No known certificate fingerprint found".into(),
        known_certificate_matches: vec![],
        warnings: vec![],
    };
    if offset == 0 && length == 0 {
        return Ok(r);
    }
    if length > 16 * 1024 * 1024 {
        return Err(malformed(
            u64::from(offset),
            "certificate table exceeds 16 MiB limit",
        ));
    }
    let table = b.at(offset as usize, length as usize)?;
    let mut pos = 0;
    let mut signature_budget = 64;
    if offset % 8 != 0 {
        r.warnings
            .push("certificate table not 8-byte aligned".into());
    }
    while pos < table.len() {
        if r.signatures.len() >= 64 {
            return Err(malformed(
                u64::from(offset) + pos as u64,
                "too many WIN_CERTIFICATE records",
            ));
        }
        let entry = Bytes::new(&table[pos..], u64::from(offset) + pos as u64);
        let n = entry.u32(0)? as usize;
        if n < 8 {
            return Err(malformed(entry.base, "WIN_CERTIFICATE length below 8"));
        }
        let raw = entry.at(0, n)?;
        let mut s = EmbeddedSignature {
            file_offset: entry.base,
            location_kind: "win_certificate".into(),
            size: n as u32,
            revision: entry.u16(4)?,
            certificate_type: entry.u16(6)?,
            content_type: None,
            digest_algorithms: vec![],
            certificates: vec![],
            signers: vec![],
            warnings: vec![],
            raw_hex: hex::encode(raw),
            nested_signatures: vec![],
        };
        if s.certificate_type == 2 {
            r.embedded_signature_present = true;
            if let Err(e) = parse_cms(&raw[8..], &mut s, data, 0, &mut signature_budget) {
                s.warnings.push(format!("Authenticode CMS parsing: {e}"));
            }
        } else {
            s.warnings.push("unsupported WIN_CERTIFICATE type".into());
        }
        r.signatures.push(s);
        let aligned = (n + 7) & !7;
        if aligned > table.len() - pos {
            if n == table.len() - pos {
                break;
            }
            return Err(malformed(
                entry.base,
                "truncated certificate alignment padding",
            ));
        }
        pos += aligned;
    }
    let mappings: Vec<KnownCertificate> =
        serde_json::from_str(include_str!("../data/signing-certificates.json"))?;
    fn signatures<'a>(list: &'a [EmbeddedSignature], out: &mut Vec<&'a EmbeddedSignature>) {
        for s in list {
            out.push(s);
            signatures(&s.nested_signatures, out);
        }
    }
    let mut all = vec![];
    signatures(&r.signatures, &mut all);
    let mut verified_generations = std::collections::BTreeSet::new();
    for s in &all {
        for c in &s.certificates {
            for m in &mappings {
                if c.sha256 == m.sha256
                    && !r
                        .known_certificate_matches
                        .iter()
                        .any(|k| k.sha256 == m.sha256)
                {
                    r.known_certificate_matches.push(m.clone());
                }
            }
        }
        for signer in &s.signers {
            if signer.verification.valid() {
                for link in &signer.verification.chain {
                    if let Some(m) = mappings
                        .iter()
                        .find(|m| m.sha256 == link.certificate_sha256)
                    {
                        verified_generations.insert(m.generation.clone());
                    }
                    if !link.signature.valid() {
                        break;
                    }
                }
            }
        }
    }
    if r.embedded_signature_present {
        r.cryptographic_validation = if all
            .iter()
            .flat_map(|s| &s.signers)
            .any(|s| s.verification.valid())
        {
            "verified"
        } else if all.iter().flat_map(|s| &s.signers).any(|s| {
            s.verification.pe_digest.status == "invalid"
                || s.verification.content_digest.status == "invalid"
                || s.verification.signature.status == "invalid"
        }) {
            "failed"
        } else {
            "unsupported_or_unparsed"
        }
        .into();
    }
    if !verified_generations.is_empty() {
        r.signing_generation = verified_generations
            .into_iter()
            .collect::<Vec<_>>()
            .join("; ");
        r.classification_basis="Verified image/content/signature with a cryptographically linked exact Microsoft CA certificate fingerprint; host trust and Secure Boot policy are not evaluated".into();
    } else if !r.known_certificate_matches.is_empty() {
        r.classification_basis="Known CA certificates are embedded, but no successfully verified signer chain reaches them".into();
    }
    Ok(r)
}
/// WIN_CERTIFICATE can include zero alignment bytes in dwLength. Derive the
/// encoded outer SEQUENCE length; do not trim arbitrary zeroes from DER itself.
fn der_payload(bytes: &[u8], offset: u64) -> Result<&[u8]> {
    if bytes.len() < 2 || bytes[0] != 0x30 {
        return Err(malformed(offset, "CMS outer SEQUENCE missing"));
    }
    let first = bytes[1];
    let (header, length): (usize, usize) = if first & 0x80 == 0 {
        (2, usize::from(first))
    } else {
        let count = usize::from(first & 0x7f);
        if count == 0 || count > 4 || bytes.len() < 2 + count {
            return Err(malformed(offset, "invalid DER length"));
        }
        let mut n = 0usize;
        for v in &bytes[2..2 + count] {
            n = (n << 8) | usize::from(*v);
        }
        (2 + count, n)
    };
    let total = header
        .checked_add(length)
        .ok_or_else(|| malformed(offset, "DER length overflow"))?;
    if total > bytes.len() || bytes[total..].iter().any(|b| *b != 0) {
        return Err(malformed(
            offset,
            "truncated DER or nonzero trailing certificate data",
        ));
    }
    Ok(&bytes[..total])
}
fn parse_cms(
    bytes: &[u8],
    out: &mut EmbeddedSignature,
    image: &[u8],
    depth: usize,
    budget: &mut usize,
) -> Result<()> {
    if depth > 4 || *budget == 0 {
        return Err(malformed(
            out.file_offset,
            "CMS nesting/count limit exceeded",
        ));
    }
    *budget -= 1;
    let bytes = der_payload(bytes, out.file_offset)?;
    let info =
        ContentInfo::from_der(bytes).map_err(|e| malformed(out.file_offset, e.to_string()))?;
    out.content_type = Some(info.content_type.to_string());
    if info.content_type.to_string() != "1.2.840.113549.1.7.2" {
        return Err(Error::Unsupported(
            "certificate content is not CMS SignedData".into(),
        ));
    }
    let encoded = info
        .content
        .to_der()
        .map_err(|e| malformed(out.file_offset, e.to_string()))?;
    let signed =
        SignedData::from_der(&encoded).map_err(|e| malformed(out.file_offset, e.to_string()))?;
    out.digest_algorithms = signed
        .digest_algorithms
        .iter()
        .map(|a| a.oid.to_string())
        .collect();
    if signed.signer_infos.0.len() > 16
        || signed
            .certificates
            .as_ref()
            .is_some_and(|s| s.0.len() > 128)
    {
        return Err(malformed(
            out.file_offset,
            "CMS signer/certificate count limit exceeded",
        ));
    }
    for signer in signed.signer_infos.0.iter() {
        let (issuer, serial_hex, subject_key_identifier_hex) = match &signer.sid {
            cms::signed_data::SignerIdentifier::IssuerAndSerialNumber(v) => (
                Some(v.issuer.to_string()),
                Some(hex::encode(v.serial_number.as_bytes())),
                None,
            ),
            cms::signed_data::SignerIdentifier::SubjectKeyIdentifier(v) => {
                (None, None, Some(hex::encode(v.0.as_bytes())))
            }
        };
        out.signers.push(Signer {
            issuer,
            serial_hex,
            subject_key_identifier_hex,
            digest_algorithm: signer.digest_alg.oid.to_string(),
            signature_algorithm: signer.signature_algorithm.oid.to_string(),
            signature_hex: hex::encode(signer.signature.as_bytes()),
            verification: verify::verify(image, &signed, signer),
        });
    }
    for signer in signed.signer_infos.0.iter() {
        if let Some(attrs) = &signer.unsigned_attrs {
            for attr in attrs
                .iter()
                .filter(|a| a.oid.to_string() == "1.3.6.1.4.1.311.2.4.1")
            {
                for value in attr.values.iter() {
                    if *budget == 0 {
                        out.warnings
                            .push("nested signature count limit exceeded".into());
                        break;
                    }
                    let encoded = value
                        .to_der()
                        .map_err(|e| malformed(out.file_offset, e.to_string()))?;
                    let mut nested = EmbeddedSignature {
                        file_offset: out.file_offset,
                        location_kind: "nested_cms_in_containing_win_certificate".into(),
                        size: encoded.len() as u32,
                        revision: out.revision,
                        certificate_type: 2,
                        content_type: None,
                        digest_algorithms: vec![],
                        certificates: vec![],
                        signers: vec![],
                        warnings: vec![],
                        raw_hex: hex::encode(&encoded),
                        nested_signatures: vec![],
                    };
                    if let Err(e) = parse_cms(&encoded, &mut nested, image, depth + 1, budget) {
                        nested.warnings.push(e.to_string());
                    }
                    out.nested_signatures.push(nested);
                }
            }
        }
    }
    if let Some(certs) = signed.certificates {
        for c in certs.0.iter() {
            if let CertificateChoices::Certificate(c) = c {
                let encoded = c
                    .to_der()
                    .map_err(|e| malformed(out.file_offset, e.to_string()))?;
                let t = &c.tbs_certificate;
                out.certificates.push(Certificate {
                    subject: t.subject.to_string(),
                    issuer: t.issuer.to_string(),
                    serial_hex: hex::encode(t.serial_number.as_bytes()),
                    sha256: sha256(&encoded),
                    not_before: t.validity.not_before.to_string(),
                    not_after: t.validity.not_after.to_string(),
                    signature_algorithm: c.signature_algorithm.oid.to_string(),
                    der_hex: hex::encode(encoded),
                });
            }
        }
    }
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn truncated_pe() {
        for n in 0..512 {
            let _ = inspect(&vec![0xff; n]);
        }
    }
    #[test]
    fn minimal_unsigned() {
        let mut d = vec![0; 512];
        d[..2].copy_from_slice(b"MZ");
        d[60..64].copy_from_slice(&64u32.to_le_bytes());
        d[64..68].copy_from_slice(b"PE\0\0");
        d[84..86].copy_from_slice(&240u16.to_le_bytes());
        d[88..90].copy_from_slice(&0x20bu16.to_le_bytes());
        let r = inspect(&d).unwrap();
        assert!(!r.embedded_signature_present);
        assert_eq!(r.cryptographic_validation, "not_present");
    }
}
