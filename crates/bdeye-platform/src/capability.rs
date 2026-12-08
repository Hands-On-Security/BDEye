// Copyright (C) 2026 Pascal Gujer, Hands-On Security.
// SPDX-License-Identifier: GPL-3.0-only
// Additional author-attribution term: see LICENSE-NOTICE.md.
//! Strict decoding of public, read-only TPM2_GetCapability properties.
use super::{Observation, TpmReport};
use bdeye_types::{malformed, Result};
use serde::Deserialize;
#[derive(Deserialize)]
struct Mapping {
    id: String,
    name: String,
    hypothesis: String,
    confidence: String,
    basis: String,
}
fn be32(b: &[u8], o: usize) -> Result<u32> {
    Ok(u32::from_be_bytes(
        b.get(o..o + 4)
            .ok_or_else(|| malformed(o as u64, "truncated TPM response"))?
            .try_into()
            .unwrap(),
    ))
}
pub fn parse_properties(data: &[u8]) -> Result<Vec<(u32, u32)>> {
    if data.get(..2) != Some(&[0x80, 0x01]) {
        return Err(malformed(0, "unexpected TPM response tag"));
    }
    if be32(data, 2)? as usize != data.len() {
        return Err(malformed(2, "TPM response size mismatch"));
    }
    let rc = be32(data, 6)?;
    if rc != 0 {
        return Err(malformed(6, format!("TPM return code 0x{rc:08x}")));
    }
    if data.get(10).is_none_or(|v| *v > 1) || be32(data, 11)? != 6 {
        return Err(malformed(10, "unexpected TPM capability discriminator"));
    }
    let count = be32(data, 15)? as usize;
    if count > 64 || 19 + count * 8 != data.len() {
        return Err(malformed(15, "invalid TPM property count"));
    }
    let mut result = vec![];
    for n in 0..count {
        result.push((be32(data, 19 + n * 8)?, be32(data, 23 + n * 8)?));
    }
    Ok(result)
}
pub fn apply_properties(r: &mut TpmReport, data: &[u8]) -> Result<()> {
    r.observations.push(Observation {
        source: "TPM2_GetCapability".into(),
        field: "response_hex".into(),
        raw: hex::encode(data),
    });
    let fields = parse_properties(data)?;
    let maps: Vec<Mapping> = serde_json::from_str(include_str!("../data/manufacturers.json"))?;
    for (p, v) in fields {
        let field = match p {
            0x105 => "manufacturer",
            0x106 => "vendor_string_1",
            0x107 => "vendor_string_2",
            0x108 => "vendor_string_3",
            0x109 => "vendor_string_4",
            0x10a => "vendor_tpm_type",
            0x10b => "firmware_version_1",
            0x10c => "firmware_version_2",
            _ => "property",
        };
        r.observations.push(Observation {
            source: "TPM2_GetCapability".into(),
            field: format!("{field} (0x{p:08x})"),
            raw: format!("0x{v:08x}"),
        });
        if p == 0x105 {
            r.manufacturer = Some(
                String::from_utf8_lossy(&v.to_be_bytes())
                    .trim_end_matches('\0')
                    .to_string(),
            );
            if let Some(m) = maps.iter().find(|m| m.id == format!("{v:08x}")) {
                r.manufacturer = Some(m.name.clone());
                r.classification = m.hypothesis.clone();
                r.confidence = m.confidence.clone();
                r.classification_evidence.push(m.basis.clone());
            }
        }
        if [0x10b, 0x10c].contains(&p) {
            r.firmware_raw.push(v);
        }
    }
    Ok(())
}
/// TPM 1.2 GetCapability response, limited to public manufacturer/version queries.
pub fn apply_tpm12(r: &mut TpmReport, data: &[u8], version: bool) -> Result<()> {
    r.observations.push(Observation {
        source: "TPM1.2_GetCapability".into(),
        field: if version {
            "version_response_hex"
        } else {
            "manufacturer_response_hex"
        }
        .into(),
        raw: hex::encode(data),
    });
    if data.get(..2) != Some(&[0, 0xc4])
        || be32(data, 2)? as usize != data.len()
        || be32(data, 6)? != 0
    {
        return Err(malformed(0, "invalid TPM 1.2 response header/status"));
    }
    let n = be32(data, 10)? as usize;
    if data.len() != 14 + n {
        return Err(malformed(10, "TPM 1.2 capability length mismatch"));
    }
    let body = &data[14..];
    if version {
        if body.len() < 15 || body[..2] != [0, 0x30] {
            return Err(malformed(14, "truncated TPM_CAP_VERSION_INFO"));
        }
        let vendor_size = u16::from_be_bytes([body[13], body[14]]) as usize;
        if body.len() != 15 + vendor_size {
            return Err(malformed(27, "TPM 1.2 vendor data size mismatch"));
        }
        r.firmware_raw = body[2..6].iter().map(|v| u32::from(*v)).collect();
        r.observations.push(Observation {
            source: "TPM1.2_GetCapability".into(),
            field: "spec_level_errata_vendor_hex".into(),
            raw: hex::encode(&body[6..]),
        });
    } else {
        if body.len() != 4 {
            return Err(malformed(14, "TPM 1.2 manufacturer width mismatch"));
        }
        let id = hex::encode(body);
        let maps: Vec<Mapping> = serde_json::from_str(include_str!("../data/manufacturers.json"))?;
        r.manufacturer = Some(String::from_utf8_lossy(body).trim_end_matches('\0').into());
        if let Some(m) = maps.iter().find(|m| m.id == id) {
            r.manufacturer = Some(m.name.clone());
            r.classification = m.hypothesis.clone();
            r.confidence = m.confidence.clone();
            r.classification_evidence.push(m.basis.clone());
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    fn response() -> Vec<u8> {
        let mut b = vec![0x80, 1];
        b.extend(35u32.to_be_bytes());
        b.extend(0u32.to_be_bytes());
        b.push(0);
        b.extend(6u32.to_be_bytes());
        b.extend(2u32.to_be_bytes());
        for (p, v) in [(0x105u32, 0x494e5443u32), (0x10b, 0x00010002)] {
            b.extend(p.to_be_bytes());
            b.extend(v.to_be_bytes());
        }
        b
    }
    #[test]
    fn read_only_properties() {
        let p = parse_properties(&response()).unwrap();
        assert_eq!(p[0], (0x105, 0x494e5443));
    }
    #[test]
    fn rejects_truncated_or_error() {
        let b = response();
        for n in 0..b.len() {
            assert!(parse_properties(&b[..n]).is_err());
        }
        let mut b = b;
        b[9] = 1;
        assert!(parse_properties(&b).is_err());
    }
    #[test]
    fn tpm12_public_capabilities() {
        fn envelope(body: &[u8]) -> Vec<u8> {
            let mut r = vec![0, 0xc4];
            r.extend(((14 + body.len()) as u32).to_be_bytes());
            r.extend(0u32.to_be_bytes());
            r.extend((body.len() as u32).to_be_bytes());
            r.extend(body);
            r
        }
        let mut r = super::super::inspect_tpm();
        let vendor = envelope(b"IFX\0");
        apply_tpm12(&mut r, &vendor, false).unwrap();
        assert!(r.manufacturer.as_deref().unwrap().contains("Infineon"));
        let version = envelope(&[0, 0x30, 1, 2, 3, 4, 0, 0, 0, b'I', b'F', b'X', 0, 0, 0]);
        apply_tpm12(&mut r, &version, true).unwrap();
        assert_eq!(r.firmware_raw, vec![1, 2, 3, 4]);
        for n in 0..version.len() {
            assert!(apply_tpm12(&mut r, &version[..n], true).is_err());
        }
        let mut bad = version;
        bad[14] = 1;
        assert!(apply_tpm12(&mut r, &bad, true).is_err());
    }
}
