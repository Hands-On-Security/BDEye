// Copyright (C) 2026 Pascal Gujer, Hands-On Security.
// SPDX-License-Identifier: GPL-3.0-only
// Additional author-attribution term: see LICENSE-NOTICE.md.
use bdeye_pe::inspect;
use cms::{content_info::ContentInfo, signed_data::SignedData};
use der::{Decode, Encode};
const PE: &[u8] = include_bytes!("../../../testdata/synthetic/signed-pe.bin");
fn edit_cms(edit: impl FnOnce(&mut SignedData)) -> Vec<u8> {
    let length = u32::from_le_bytes(PE[1024..1028].try_into().unwrap()) as usize;
    let mut info = ContentInfo::from_der(&PE[1032..1024 + length]).unwrap();
    let mut signed = SignedData::from_der(&info.content.to_der().unwrap()).unwrap();
    edit(&mut signed);
    info.content = der::asn1::Any::from_der(&signed.to_der().unwrap()).unwrap();
    let der = info.to_der().unwrap();
    let n = der.len() + 8;
    let padded = (n + 7) & !7;
    let mut image = PE[..1024].to_vec();
    image[300..304].copy_from_slice(&(padded as u32).to_le_bytes());
    image.extend((n as u32).to_le_bytes());
    image.extend([0, 2, 2, 0]);
    image.extend(der);
    image.resize(1024 + padded, 0);
    image
}
#[test]
fn verifies_digest_signature_and_chain_without_trusting_names() {
    let r = inspect(PE).unwrap();
    let v = &r.signatures[0].signers[0].verification;
    assert_eq!(r.cryptographic_validation, "verified");
    assert_eq!(r.signing_generation, "Unknown");
    assert!(r.known_certificate_matches.is_empty());
    assert_eq!(
        v.computed_pe_digest_hex.as_deref(),
        Some("d1dd75f2a27df22165d8e92e1943dc0a3d2a071b04a3812dc9d55537929daa77")
    );
    assert!(v.valid());
    assert_eq!(v.chain.len(), 2);
    assert!(v.chain.iter().all(|c| c.signature.valid()));
    assert_eq!(r.chain_trust, "not_evaluated_offline");
    assert_eq!(v.signer_code_signing_eku, Some(true));
}
#[test]
fn tampered_image_and_excluded_checksum_are_distinct() {
    let mut data = PE.to_vec();
    data[700] ^= 1;
    let r = inspect(&data).unwrap();
    let v = &r.signatures[0].signers[0].verification;
    assert_eq!(v.pe_digest.status, "invalid");
    assert!(v.signature.valid());
    assert_eq!(r.cryptographic_validation, "failed");
    data[700] ^= 1;
    data[216] ^= 1;
    assert_eq!(inspect(&data).unwrap().cryptographic_validation, "verified");
}
#[test]
fn tampered_signature_and_missing_certificate_fail() {
    let data = edit_cms(|s| {
        let mut signer = s.signer_infos.0.iter().next().unwrap().clone();
        let mut signature = signer.signature.as_bytes().to_vec();
        signature[0] ^= 1;
        signer.signature = der::asn1::OctetString::new(signature).unwrap();
        s.signer_infos.0 = vec![signer].try_into().unwrap();
    });
    let r = inspect(&data).unwrap();
    let v = &r.signatures[0].signers[0].verification;
    assert!(v.pe_digest.valid());
    assert!(v.content_digest.valid());
    assert_eq!(v.signature.status, "invalid");
    let data = edit_cms(|s| s.certificates = None);
    assert_eq!(inspect(&data).unwrap().cryptographic_validation, "failed");
}
#[test]
fn truncated_signed_images_do_not_panic() {
    for n in 0..PE.len() {
        assert!(inspect(&PE[..n]).is_err());
    }
}

#[test]
fn nested_signature_and_tampered_signed_content() {
    let length = u32::from_le_bytes(PE[1024..1028].try_into().unwrap()) as usize;
    let child = der::asn1::Any::from_der(&PE[1032..1024 + length]).unwrap();
    let nested = edit_cms(|s| {
        let mut signer = s.signer_infos.0.iter().next().unwrap().clone();
        signer.unsigned_attrs = Some(
            vec![x509_cert::attr::Attribute {
                oid: "1.3.6.1.4.1.311.2.4.1".parse().unwrap(),
                values: vec![child].try_into().unwrap(),
            }]
            .try_into()
            .unwrap(),
        );
        s.signer_infos.0 = vec![signer].try_into().unwrap();
    });
    let report = inspect(&nested).unwrap();
    assert_eq!(report.cryptographic_validation, "verified");
    let child = &report.signatures[0].nested_signatures[0];
    assert!(child.signers[0].verification.valid());
    assert!(child.location_kind.starts_with("nested"));
    let bad = edit_cms(|s| {
        let mut signer = s.signer_infos.0.iter().next().unwrap().clone();
        let mut attrs: Vec<_> = signer
            .signed_attrs
            .as_ref()
            .unwrap()
            .iter()
            .cloned()
            .collect();
        let attr = attrs
            .iter_mut()
            .find(|a| a.oid.to_string() == "1.2.840.113549.1.9.4")
            .unwrap();
        let value = der::asn1::OctetString::new(vec![0; 32])
            .unwrap()
            .to_der()
            .unwrap();
        attr.values = vec![der::asn1::Any::from_der(&value).unwrap()]
            .try_into()
            .unwrap();
        signer.signed_attrs = Some(attrs.try_into().unwrap());
        s.signer_infos.0 = vec![signer].try_into().unwrap();
    });
    let r = inspect(&bad).unwrap();
    let v = &r.signatures[0].signers[0].verification;
    assert!(v.pe_digest.valid());
    assert_eq!(v.content_digest.status, "invalid");
    assert_eq!(v.signature.status, "invalid");
}
