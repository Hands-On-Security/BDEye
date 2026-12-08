// Copyright (C) 2026 Pascal Gujer, Hands-On Security.
// SPDX-License-Identifier: GPL-3.0-only
// Additional author-attribution term: see LICENSE-NOTICE.md.
//! Offline mathematical verification. This does not apply a platform trust policy.
use authenticode::{PeOffsetError, PeOffsets, PeTrait};
use bdeye_types::{malformed, Bytes, Result};
use cms::{
    cert::CertificateChoices,
    signed_data::{SignedData, SignerIdentifier, SignerInfo},
};
use der::{
    asn1::{ObjectIdentifier, OctetString},
    Encode, Tag, Tagged,
};
use rsa::{pkcs8::DecodePublicKey, Pkcs1v15Sign, RsaPublicKey};
use serde::Serialize;
use sha2::Digest;
use std::ops::Range;
use x509_cert::Certificate;

// The public ASN.1 definition permits an absent optional image-data value.
// Keep it optional here; some library versions require the value unconditionally.
#[derive(der::Sequence)]
struct SpcIndirectDataContent {
    data: SpcData,
    message_digest: authenticode::DigestInfo,
}
#[derive(der::Sequence)]
struct SpcData {
    value_type: ObjectIdentifier,
    value: Option<der::asn1::Any>,
}
fn standard_params(p: Option<&der::asn1::Any>) -> bool {
    p.is_none_or(|p| p.tag() == Tag::Null && p.value().is_empty())
}
const SPC: &str = "1.3.6.1.4.1.311.2.1.4";
#[derive(Debug, Clone, Serialize)]
pub struct Check {
    pub status: String,
    pub detail: String,
}
impl Check {
    pub fn new(status: &str, detail: impl Into<String>) -> Self {
        Self {
            status: status.into(),
            detail: detail.into(),
        }
    }
    fn boolean(ok: bool, detail: &str) -> Self {
        Self::new(if ok { "valid" } else { "invalid" }, detail)
    }
    pub fn valid(&self) -> bool {
        self.status == "valid"
    }
}
#[derive(Debug, Clone, Serialize)]
pub struct ChainLink {
    pub subject: String,
    pub certificate_sha256: String,
    pub issuer: String,
    pub issuer_certificate_sha256: Option<String>,
    pub signature: Check,
}
#[derive(Debug, Clone, Serialize)]
pub struct Verification {
    pub pe_digest: Check,
    pub pe_digest_algorithm: Option<String>,
    pub expected_pe_digest_hex: Option<String>,
    pub computed_pe_digest_hex: Option<String>,
    pub content_digest: Check,
    pub signature: Check,
    pub signer_subject: Option<String>,
    pub signer_certificate_sha256: Option<String>,
    pub signer_currently_time_valid: Option<bool>,
    pub signer_code_signing_eku: Option<bool>,
    pub chain: Vec<ChainLink>,
    pub chain_status: String,
    pub trust: String,
    pub timestamp_validation: String,
}
impl Default for Verification {
    fn default() -> Self {
        Self {
            pe_digest: Check::new("not_evaluated", ""),
            pe_digest_algorithm: None,
            expected_pe_digest_hex: None,
            computed_pe_digest_hex: None,
            content_digest: Check::new("not_evaluated", ""),
            signature: Check::new("not_evaluated", ""),
            signer_subject: None,
            signer_certificate_sha256: None,
            signer_currently_time_valid: None,
            signer_code_signing_eku: None,
            chain: vec![],
            chain_status: "not_built".into(),
            trust:
                "not_evaluated: no trust store, Secure Boot db/dbx, revocation or policy evaluation"
                    .into(),
            timestamp_validation: "not_performed: timestamp attributes retained in raw CMS".into(),
        }
    }
}
impl Verification {
    pub fn valid(&self) -> bool {
        self.pe_digest.valid() && self.content_digest.valid() && self.signature.valid()
    }
}

/// Validate layout before using the specification's SUM_OF_BYTES_HASHED algorithm.
/// Unusual gaps/overlays are retained by the inventory but not accepted as verified.
struct Layout<'a> {
    data: &'a [u8],
    offsets: PeOffsets,
    sections: Vec<Range<usize>>,
    cert: Range<usize>,
}
impl<'a> Layout<'a> {
    fn parse(data: &'a [u8]) -> Result<Self> {
        let b = Bytes::new(data, 0);
        let pe = b.u32(60)? as usize;
        let opt = pe + 24;
        let n = b.u16(pe + 6)? as usize;
        if n > 96 {
            return Err(malformed(pe as u64, "section count exceeds PE limit"));
        }
        let opt_len = b.u16(pe + 20)? as usize;
        let o = Bytes::new(b.at(opt, opt_len)?, opt as u64);
        let (num, dir) = match o.u16(0)? {
            0x10b => (92, 96),
            0x20b => (108, 112),
            _ => return Err(malformed(opt as u64, "unknown PE optional header")),
        };
        if o.u32(num)? < 5 {
            return Err(malformed(opt as u64, "no security directory"));
        }
        let cert_start = o.u32(dir + 32)? as usize;
        let cert_size = o.u32(dir + 36)? as usize;
        b.at(cert_start, cert_size)?;
        let header = o.u32(60)? as usize;
        if cert_size == 0
            || cert_start + cert_size != data.len()
            || header < opt + opt_len + n * 40
            || header > cert_start
        {
            return Err(malformed(
                opt as u64,
                "unsupported Authenticode header/certificate layout",
            ));
        }
        let mut sections = vec![];
        for i in 0..n {
            let at = opt + opt_len + i * 40;
            let size = b.u32(at + 16)? as usize;
            let start = b.u32(at + 20)? as usize;
            if size > 0 {
                b.at(start, size)?;
                sections.push(start..start + size);
            }
        }
        sections.sort_by_key(|s| s.start);
        let mut end = header;
        for s in &sections {
            if s.start != end || s.end > cert_start {
                return Err(malformed(
                    s.start as u64,
                    "unsupported overlapping/gapped section layout",
                ));
            }
            end = s.end;
        }
        Ok(Self {
            data,
            offsets: PeOffsets {
                check_sum: opt + 64,
                after_check_sum: opt + 68,
                security_data_dir: opt + dir + 32,
                after_security_data_dir: opt + dir + 40,
                after_header: header,
            },
            sections,
            cert: cert_start..cert_start + cert_size,
        })
    }
}
impl PeTrait for Layout<'_> {
    fn data(&self) -> &[u8] {
        self.data
    }
    fn num_sections(&self) -> usize {
        self.sections.len()
    }
    fn section_data_range(&self, index: usize) -> std::result::Result<Range<usize>, PeOffsetError> {
        self.sections
            .get(index.wrapping_sub(1))
            .cloned()
            .ok_or(PeOffsetError)
    }
    fn certificate_table_range(&self) -> std::result::Result<Option<Range<usize>>, PeOffsetError> {
        Ok(Some(self.cert.clone()))
    }
    fn offsets(&self) -> std::result::Result<PeOffsets, PeOffsetError> {
        Ok(self.offsets.clone())
    }
}
fn digest(oid: &str, data: &[u8]) -> std::result::Result<Vec<u8>, String> {
    Ok(match oid {
        "1.3.14.3.2.26" => sha1::Sha1::digest(data).to_vec(),
        "2.16.840.1.101.3.4.2.1" => sha2::Sha256::digest(data).to_vec(),
        "2.16.840.1.101.3.4.2.2" => sha2::Sha384::digest(data).to_vec(),
        "2.16.840.1.101.3.4.2.3" => sha2::Sha512::digest(data).to_vec(),
        _ => return Err(format!("unsupported digest {oid}")),
    })
}
fn pe_digest(oid: &str, data: &[u8]) -> std::result::Result<Vec<u8>, String> {
    let pe = Layout::parse(data).map_err(|e| e.to_string())?;
    macro_rules! hash {
        ($t:ty) => {{
            let mut d = <$t>::new();
            authenticode::authenticode_digest(&pe, &mut d).map_err(|e| e.to_string())?;
            d.finalize().to_vec()
        }};
    }
    Ok(match oid {
        "1.3.14.3.2.26" => hash!(sha1::Sha1),
        "2.16.840.1.101.3.4.2.1" => hash!(sha2::Sha256),
        "2.16.840.1.101.3.4.2.2" => hash!(sha2::Sha384),
        "2.16.840.1.101.3.4.2.3" => hash!(sha2::Sha512),
        _ => return Err(format!("unsupported digest {oid}")),
    })
}
fn signature(
    cert: &Certificate,
    hash_oid: &str,
    sig_oid: &str,
    message: &[u8],
    sig: &[u8],
) -> Check {
    if !standard_params(
        cert.tbs_certificate
            .subject_public_key_info
            .algorithm
            .parameters
            .as_ref(),
    ) {
        return Check::new("unsupported", "public-key algorithm parameters");
    }
    let expected = match sig_oid {
        "1.2.840.113549.1.1.1" => hash_oid,
        "1.2.840.113549.1.1.5" => "1.3.14.3.2.26",
        "1.2.840.113549.1.1.11" => "2.16.840.1.101.3.4.2.1",
        "1.2.840.113549.1.1.12" => "2.16.840.1.101.3.4.2.2",
        "1.2.840.113549.1.1.13" => "2.16.840.1.101.3.4.2.3",
        _ => return Check::new("unsupported", format!("signature algorithm {sig_oid}")),
    };
    if expected != hash_oid {
        return Check::new("invalid", "signature/digest algorithm mismatch");
    }
    let spki = match cert.tbs_certificate.subject_public_key_info.to_der() {
        Ok(v) => v,
        Err(e) => return Check::new("invalid", e.to_string()),
    };
    let key = match RsaPublicKey::from_public_key_der(&spki) {
        Ok(v) => v,
        Err(e) => return Check::new("unsupported", format!("RSA public key: {e}")),
    };
    use rsa::traits::PublicKeyParts;
    if key.n().bits() > 8192 {
        return Check::new("unsupported", "RSA key exceeds 8192-bit work limit");
    }
    let d = match digest(hash_oid, message) {
        Ok(v) => v,
        Err(e) => return Check::new("unsupported", e),
    };
    let pad = match hash_oid {
        "1.3.14.3.2.26" => Pkcs1v15Sign::new::<sha1::Sha1>(),
        "2.16.840.1.101.3.4.2.1" => Pkcs1v15Sign::new::<sha2::Sha256>(),
        "2.16.840.1.101.3.4.2.2" => Pkcs1v15Sign::new::<sha2::Sha384>(),
        "2.16.840.1.101.3.4.2.3" => Pkcs1v15Sign::new::<sha2::Sha512>(),
        _ => return Check::new("unsupported", "digest algorithm"),
    };
    Check::boolean(
        key.verify(pad, &d, sig).is_ok(),
        "RSA PKCS#1 v1.5 mathematical signature verification",
    )
}
fn cert_id(c: &Certificate) -> String {
    bdeye_types::sha256(&c.to_der().unwrap_or_default())
}
fn cert_signature(c: &Certificate, issuer: &Certificate) -> Check {
    if c.signature_algorithm != c.tbs_certificate.signature
        || !standard_params(c.signature_algorithm.parameters.as_ref())
    {
        return Check::new("invalid", "certificate inner/outer algorithm mismatch");
    }
    let oid = c.signature_algorithm.oid.to_string();
    let hash = match oid.as_str() {
        "1.2.840.113549.1.1.5" => "1.3.14.3.2.26",
        "1.2.840.113549.1.1.11" => "2.16.840.1.101.3.4.2.1",
        "1.2.840.113549.1.1.12" => "2.16.840.1.101.3.4.2.2",
        "1.2.840.113549.1.1.13" => "2.16.840.1.101.3.4.2.3",
        _ => return Check::new("unsupported", oid),
    };
    match (c.tbs_certificate.to_der(), c.signature.as_bytes()) {
        (Ok(tbs), Some(sig)) => signature(issuer, hash, &oid, &tbs, sig),
        _ => Check::new("invalid", "malformed certificate signature"),
    }
}
fn chain(leaf: &Certificate, certs: &[&Certificate]) -> (Vec<ChainLink>, String) {
    let mut links = vec![];
    let mut current = leaf;
    let mut seen = std::collections::BTreeSet::new();
    for _ in 0..16 {
        let id = cert_id(current);
        if !seen.insert(id.clone()) {
            return (links, "cycle_detected".into());
        }
        let possible: Vec<_> = certs
            .iter()
            .copied()
            .filter(|c| c.tbs_certificate.subject == current.tbs_certificate.issuer)
            .collect();
        let verified: Vec<_> = possible
            .iter()
            .copied()
            .filter(|c| cert_signature(current, c).valid())
            .collect();
        let issuer = if verified.len() == 1 {
            Some(verified[0])
        } else {
            None
        };
        let check = match issuer {
            Some(c) => cert_signature(current, c),
            None => Check::new(
                if possible.is_empty() {
                    "missing_issuer"
                } else {
                    "unresolved"
                },
                "issuer not supplied, unsupported signature, invalid link or ambiguous issuer",
            ),
        };
        links.push(ChainLink {
            subject: current.tbs_certificate.subject.to_string(),
            certificate_sha256: id,
            issuer: current.tbs_certificate.issuer.to_string(),
            issuer_certificate_sha256: issuer.map(cert_id),
            signature: check,
        });
        match issuer {
            Some(c) if cert_id(c) == cert_id(current) => {
                return (
                    links,
                    "self_signed_root_reached; trust_not_evaluated".into(),
                )
            }
            Some(c) => current = c,
            None => return (links, "partial_chain; trust_not_evaluated".into()),
        }
    }
    (links, "chain_depth_limit".into())
}
fn find_signer<'a>(signer: &SignerInfo, certs: &[&'a Certificate]) -> Vec<&'a Certificate> {
    certs
        .iter()
        .copied()
        .filter(|c| match &signer.sid {
            SignerIdentifier::IssuerAndSerialNumber(s) => {
                c.tbs_certificate.issuer == s.issuer
                    && c.tbs_certificate.serial_number == s.serial_number
            }
            SignerIdentifier::SubjectKeyIdentifier(s) => c
                .tbs_certificate
                .get::<x509_cert::ext::pkix::SubjectKeyIdentifier>()
                .ok()
                .flatten()
                .is_some_and(|(_, id)| id == *s),
        })
        .collect()
}
/// Every independent validation result survives failures in another layer.
pub fn verify(data: &[u8], signed: &SignedData, signer: &SignerInfo) -> Verification {
    let mut r = Verification::default();
    let certs: Vec<_> = signed
        .certificates
        .as_ref()
        .map(|s| {
            s.0.iter()
                .filter_map(|c| {
                    if let CertificateChoices::Certificate(c) = c {
                        Some(c)
                    } else {
                        None
                    }
                })
                .collect()
        })
        .unwrap_or_default();
    let candidates = find_signer(signer, &certs);
    let content = match signed.encap_content_info.econtent.as_ref() {
        Some(v) if signed.encap_content_info.econtent_type.to_string() == SPC => v,
        _ => {
            r.pe_digest = Check::new("invalid", "missing SpcIndirectDataContent");
            return r;
        }
    };
    let indirect = match content.decode_as::<SpcIndirectDataContent>() {
        Ok(v) => v,
        Err(e) => {
            r.pe_digest = Check::new("invalid", e.to_string());
            return r;
        }
    };
    if indirect.data.value_type.to_string() != "1.3.6.1.4.1.311.2.1.15" {
        r.pe_digest = Check::new("unsupported", "SPC content does not identify PE image data");
        return r;
    }
    let oid = indirect.message_digest.digest_algorithm.oid.to_string();
    r.pe_digest_algorithm = Some(oid.clone());
    r.expected_pe_digest_hex = Some(hex::encode(indirect.message_digest.digest.as_bytes()));
    match pe_digest(&oid, data) {
        Ok(d) => {
            r.pe_digest=Check::boolean(d==indirect.message_digest.digest.as_bytes(),"Authenticode image digest (checksum/security directory/certificate table excluded)");
            r.computed_pe_digest_hex = Some(hex::encode(d));
        }
        Err(e) => r.pe_digest = Check::new("unsupported", e),
    }
    let attrs = match &signer.signed_attrs {
        Some(a) => a,
        None => {
            r.content_digest = Check::new("invalid", "Authenticode signed attributes missing");
            return r;
        }
    };
    let ct: Vec<_> = attrs
        .iter()
        .filter(|a| a.oid.to_string() == "1.2.840.113549.1.9.3")
        .collect();
    let md: Vec<_> = attrs
        .iter()
        .filter(|a| a.oid.to_string() == "1.2.840.113549.1.9.4")
        .collect();
    let valid_ct = ct.len() == 1
        && ct[0].values.len() == 1
        && ct[0]
            .values
            .iter()
            .next()
            .and_then(|v| v.decode_as::<ObjectIdentifier>().ok())
            .is_some_and(|o| o.to_string() == SPC);
    let expected = if md.len() == 1 && md[0].values.len() == 1 {
        md[0]
            .values
            .iter()
            .next()
            .and_then(|v| v.decode_as::<OctetString>().ok())
    } else {
        None
    };
    let hash_oid = signer.digest_alg.oid.to_string();
    if !valid_ct
        || oid != hash_oid
        || !standard_params(signer.digest_alg.parameters.as_ref())
        || !standard_params(indirect.message_digest.digest_algorithm.parameters.as_ref())
        || expected.is_none()
        || !signed
            .digest_algorithms
            .iter()
            .any(|a| a.oid == signer.digest_alg.oid)
        || content.tag() != Tag::Sequence
    {
        r.content_digest = Check::new(
            "invalid",
            "missing/duplicate/mismatched signed attributes, digest algorithm or content encoding",
        );
    } else if let Some(expected) = expected {
        match digest(&hash_oid, content.value()) {
            Ok(d) => {
                r.content_digest = Check::boolean(
                    d == expected.as_bytes(),
                    "messageDigest binds SpcIndirectDataContent value octets",
                )
            }
            Err(e) => r.content_digest = Check::new("unsupported", e),
        }
    }
    if candidates.len() != 1 {
        r.signature = Check::new("invalid", "signer certificate missing or ambiguous");
        return r;
    }
    let c = candidates[0];
    r.signer_subject = Some(c.tbs_certificate.subject.to_string());
    r.signer_certificate_sha256 = Some(cert_id(c));
    let now = chrono::Utc::now().timestamp();
    r.signer_currently_time_valid = Some(
        now >= c
            .tbs_certificate
            .validity
            .not_before
            .to_unix_duration()
            .as_secs() as i64
            && now
                <= c.tbs_certificate
                    .validity
                    .not_after
                    .to_unix_duration()
                    .as_secs() as i64,
    );
    r.signer_code_signing_eku = c
        .tbs_certificate
        .get::<x509_cert::ext::pkix::ExtendedKeyUsage>()
        .ok()
        .flatten()
        .map(|(_, eku)| eku.0.iter().any(|o| o.to_string() == "1.3.6.1.5.5.7.3.3"));
    r.signature = match attrs.to_der() {
        Ok(der) => signature(
            c,
            &hash_oid,
            &signer.signature_algorithm.oid.to_string(),
            &der,
            signer.signature.as_bytes(),
        ),
        Err(e) => Check::new("invalid", e.to_string()),
    };
    if !standard_params(signer.signature_algorithm.parameters.as_ref()) {
        r.signature = Check::new("unsupported", "signature algorithm parameters");
    }
    (r.chain, r.chain_status) = chain(c, &certs);
    r
}
