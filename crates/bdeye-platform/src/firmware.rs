// Copyright (C) 2026 Pascal Gujer, Hands-On Security.
// SPDX-License-Identifier: GPL-3.0-only
// Additional author-attribution term: see LICENSE-NOTICE.md.
//! Bounds-checked SMBIOS identification; raw observations remain available.
use super::Observation;
use bdeye_types::{malformed, Bytes, Result};
pub fn smbios(data: &[u8]) -> Result<Vec<Observation>> {
    let b = Bytes::new(data, 0);
    let len = b.u32(4)? as usize;
    let data = b.at(8, len)?;
    let mut pos = 0;
    let mut out = vec![];
    while pos < data.len() {
        let h = Bytes::new(&data[pos..], pos as u64);
        let typ = h.at(0, 1)?[0];
        let n = h.at(1, 1)?[0] as usize;
        if n < 4 {
            return Err(malformed(pos as u64, "SMBIOS formatted size below 4"));
        }
        h.at(0, n)?;
        let strings = &data[pos + n..];
        let end = strings
            .windows(2)
            .position(|b| b == [0, 0])
            .ok_or_else(|| malformed(pos as u64, "SMBIOS string terminator missing"))?;
        let strings: Vec<_> = strings[..end].split(|b| *b == 0).collect();
        let fields: &[(usize, &str)] = match typ {
            0 => &[(4, "bios_vendor"), (5, "bios_version"), (8, "bios_date")],
            1 => &[
                (4, "system_manufacturer"),
                (5, "system_product"),
                (6, "system_version"),
            ],
            _ => &[],
        };
        for (at, name) in fields {
            if *at < n {
                let index = h.data[*at] as usize;
                if index > 0 {
                    if let Some(v) = strings.get(index - 1) {
                        out.push(Observation {
                            source: "SMBIOS".into(),
                            field: (*name).into(),
                            raw: String::from_utf8_lossy(v).into(),
                        });
                    }
                }
            }
        }
        pos += n + end + 2;
        if typ == 127 {
            break;
        }
    }
    Ok(out)
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn bounded_smbios_strings() {
        let mut d = vec![0; 8];
        let table = [
            1, 8, 0, 0, 1, 2, 0, 0, b'A', 0, b'B', 0, 0, 127, 4, 0, 0, 0, 0,
        ];
        d[4..8].copy_from_slice(&(table.len() as u32).to_le_bytes());
        d.extend(table);
        let r = smbios(&d).unwrap();
        assert_eq!(r[1].raw, "B");
        for n in 0..d.len() {
            assert!(smbios(&d[..n]).is_err());
        }
    }
}
