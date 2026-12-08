// Copyright (C) 2026 Pascal Gujer, Hands-On Security.
// SPDX-License-Identifier: GPL-3.0-only
// Additional author-attribution term: see LICENSE-NOTICE.md.
//! Used-space-only encryption descriptors and bitmaps (libbde public format).
//! Both physical records remain visible; no conversion state is repaired/selected.
use bdeye_io::Source;
use bdeye_types::{checked_add, malformed, sha256, Bytes, Result};
use serde::Serialize;
#[derive(Debug, Clone, Serialize)]
pub struct Region<T> {
    pub source_offset: u64,
    pub partition_offset: u64,
    pub size: usize,
    pub raw_hex: String,
    pub sha256: String,
    pub parsed: Option<T>,
    pub error: Option<String>,
}
#[derive(Debug, Clone, Serialize)]
pub struct Descriptor {
    pub header_size: u16,
    pub data_size: u16,
    pub logical_sector_size_raw: u32,
    pub physical_sector_size: u32,
    pub relocation_block_size: u32,
    pub relocation_log_size: u32,
    pub relocation_log_entry_size: u32,
    pub checksum_raw: u32,
    pub checksum_validation: String,
    pub descriptor_offsets: [u64; 2],
    pub block_map_offsets: Vec<u64>,
    pub trailing_hex: String,
    pub maps: Vec<Region<BlockMap>>,
}
#[derive(Debug, Clone, Serialize)]
pub struct BlockMap {
    pub header_size: u16,
    pub total_size: u32,
    pub index: u32,
    pub volume_region_offset: u64,
    pub volume_region_size: u64,
    pub relocation_log_offset: u64,
    pub record_offsets: [u32; 2],
    pub record_size: u32,
    pub checksum_raw: u32,
    pub crc32_valid: bool,
    pub records: Vec<Region<Bitmap>>,
}
#[derive(Debug, Clone, Serialize)]
pub struct Bitmap {
    pub header_size: u16,
    pub size: u32,
    pub number_of_bits: u32,
    pub sequence_number: u64,
    pub unknown_word_28: u32,
    pub checksum_raw: u32,
    pub crc32_valid: bool,
    pub encrypted_block_count: u64,
    pub bitmap_hex: String,
    pub trailing_hex: String,
}
fn crc(data: &[u8], at: usize) -> u32 {
    let mut h = crc32fast::Hasher::new();
    h.update(&data[..at]);
    h.update(&[0; 4]);
    h.update(&data[at + 4..]);
    h.finalize()
}
pub fn parse_descriptor(data: &[u8], base: u64) -> Result<Descriptor> {
    let b = Bytes::new(data, base);
    if b.at(0, 8)? != b"FVE-EOW\0" {
        return Err(malformed(base, "EOW descriptor signature missing"));
    }
    let header = b.u16(8)?;
    let size = b.u16(10)?;
    let count = b.u32(32)? as usize;
    if header < 56
        || size < header
        || usize::from(size) != data.len()
        || count > 64
        || usize::from(header) + count * 8 > data.len()
    {
        return Err(malformed(
            base,
            "invalid EOW descriptor sizes/count (limit 64 maps)",
        ));
    }
    let offsets = (0..count)
        .map(|i| b.u64(usize::from(header) + i * 8))
        .collect::<Result<Vec<_>>>()?;
    Ok(Descriptor {
        header_size: header,
        data_size: size,
        logical_sector_size_raw: b.u32(12)?,
        physical_sector_size: b.u32(16)?,
        relocation_block_size: b.u32(20)?,
        relocation_log_size: b.u32(24)?,
        relocation_log_entry_size: b.u32(28)?,
        checksum_raw: b.u32(36)?,
        checksum_validation:
            "not_evaluated: descriptor checksum coverage needs real-volume validation".into(),
        descriptor_offsets: [b.u64(40)?, b.u64(48)?],
        block_map_offsets: offsets,
        trailing_hex: hex::encode(&data[usize::from(header) + count * 8..]),
        maps: vec![],
    })
}
pub fn parse_bitmap(data: &[u8], base: u64) -> Result<Bitmap> {
    let b = Bytes::new(data, base);
    if b.at(0, 10)? != b"FVE-EOWBR\0" {
        return Err(malformed(base, "EOW bitmap record signature missing"));
    }
    let header = b.u16(10)? as usize;
    let size = b.u32(12)?;
    let bits = b.u32(16)?;
    let bytes = u64::from(bits).div_ceil(8);
    if header < 36 || size as usize != data.len() || bytes > data.len() as u64 {
        return Err(malformed(base, "invalid EOW bitmap size"));
    }
    let bitmap = b.at(header, bytes as usize)?;
    let encrypted = bitmap
        .iter()
        .enumerate()
        .map(|(i, v)| {
            let n = (u64::from(bits) - i as u64 * 8).min(8);
            u64::from((v & ((1u16 << n) - 1) as u8).count_ones())
        })
        .sum();
    Ok(Bitmap {
        header_size: header as u16,
        size,
        number_of_bits: bits,
        sequence_number: b.u64(20)?,
        unknown_word_28: b.u32(28)?,
        checksum_raw: b.u32(32)?,
        crc32_valid: crc(data, 32) == b.u32(32)?,
        encrypted_block_count: encrypted,
        bitmap_hex: hex::encode(bitmap),
        trailing_hex: hex::encode(&data[header + bytes as usize..]),
    })
}
fn capture<T>(
    source: &dyn Source,
    offset: u64,
    base: u64,
    size: usize,
    parse: impl FnOnce(&[u8], u64) -> Result<T>,
) -> Region<T> {
    let mut r = Region {
        source_offset: base.saturating_add(offset),
        partition_offset: offset,
        size: 0,
        raw_hex: String::new(),
        sha256: sha256(&[]),
        parsed: None,
        error: None,
    };
    let result = (|| {
        let absolute = checked_add(base, offset)?;
        let data = source.read_vec(offset, size)?;
        r.size = data.len();
        r.raw_hex = hex::encode(&data);
        r.sha256 = sha256(&data);
        parse(&data, absolute)
    })();
    match result {
        Ok(v) => r.parsed = Some(v),
        Err(e) => r.error = Some(e.to_string()),
    }
    r
}
pub fn read(source: &dyn Source, offset: u64, base: u64) -> Region<Descriptor> {
    // Descriptor sizes are u16; failed reads retain any captured prefix.
    let size = source
        .read_vec(offset, 56)
        .ok()
        .map(|b| u16::from_le_bytes([b[10], b[11]]) as usize)
        .filter(|n| *n >= 56)
        .unwrap_or(56);
    let mut r = capture(source, offset, base, size, parse_descriptor);
    if let Some(d) = &mut r.parsed {
        let sector = d.physical_sector_size as usize;
        if !(512..=65536).contains(&sector) || !sector.is_power_of_two() {
            r.error = Some("invalid EOW physical sector size; map reads skipped".into());
            return r;
        }
        let mut budget = 16 * 1024 * 1024usize;
        for &offset in &d.block_map_offsets {
            let mut map = capture(source, offset, base, sector, |data, abs| {
                let b = Bytes::new(data, abs);
                if b.at(0, 10)? != b"FVE-EOWBM\0" {
                    return Err(malformed(abs, "EOW block map signature missing"));
                }
                let header = b.u16(10)?;
                if header < 60 || header as usize > data.len() {
                    return Err(malformed(abs, "invalid EOW map header size"));
                }
                Ok(BlockMap {
                    header_size: header,
                    total_size: b.u32(12)?,
                    index: b.u32(16)?,
                    volume_region_offset: b.u64(20)?,
                    volume_region_size: b.u64(28)?,
                    relocation_log_offset: b.u64(36)?,
                    record_offsets: [b.u32(44)?, b.u32(48)?],
                    record_size: b.u32(52)?,
                    checksum_raw: b.u32(56)?,
                    crc32_valid: crc(data, 56) == b.u32(56)?,
                    records: vec![],
                })
            });
            if let Some(m) = &mut map.parsed {
                let size = m.record_size as usize;
                if !(36..=1024 * 1024).contains(&size)
                    || !size.is_multiple_of(sector)
                    || m.total_size < sector as u32
                {
                    map.error = Some("invalid EOW map/record size (1 MiB record limit)".into());
                } else {
                    for relative in m.record_offsets {
                        if relative < sector as u32
                            || u64::from(relative) + size as u64 > u64::from(m.total_size)
                            || size > budget
                        {
                            map.error = Some("EOW record containment/read budget exceeded".into());
                            continue;
                        }
                        match checked_add(offset, u64::from(relative)) {
                            Ok(at) => {
                                budget -= size;
                                m.records
                                    .push(capture(source, at, base, size, parse_bitmap));
                            }
                            Err(e) => map.error = Some(e.to_string()),
                        }
                    }
                }
            }
            d.maps.push(map);
        }
    }
    r
}
/// Independent errors and CRC mismatches remain visible in the volume summary.
pub fn warnings(regions: &[Region<Descriptor>]) -> Vec<String> {
    let mut out = vec![];
    for d in regions {
        if let Some(e) = &d.error {
            out.push(format!("EOW descriptor at 0x{:x}: {e}", d.source_offset));
        }
        if let Some(v) = &d.parsed {
            for map in &v.maps {
                if let Some(e) = &map.error {
                    out.push(format!("EOW map at 0x{:x}: {e}", map.source_offset));
                }
                if let Some(m) = &map.parsed {
                    if !m.crc32_valid {
                        out.push(format!(
                            "EOW map at 0x{:x}: CRC32 mismatch",
                            map.source_offset
                        ));
                    }
                    for rec in &m.records {
                        if let Some(e) = &rec.error {
                            out.push(format!("EOW bitmap at 0x{:x}: {e}", rec.source_offset));
                        }
                        if rec.parsed.as_ref().is_some_and(|b| !b.crc32_valid) {
                            out.push(format!(
                                "EOW bitmap at 0x{:x}: CRC32 mismatch",
                                rec.source_offset
                            ));
                        }
                    }
                }
            }
        }
    }
    out
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn descriptor_and_bitmap_bounds() {
        let mut d = vec![0u8; 64];
        d[..8].copy_from_slice(b"FVE-EOW\0");
        d[8..10].copy_from_slice(&56u16.to_le_bytes());
        d[10..12].copy_from_slice(&64u16.to_le_bytes());
        d[32..36].copy_from_slice(&1u32.to_le_bytes());
        d[56..64].copy_from_slice(&4096u64.to_le_bytes());
        assert_eq!(
            parse_descriptor(&d, 100).unwrap().block_map_offsets,
            vec![4096]
        );
        for n in 0..d.len() {
            assert!(parse_descriptor(&d[..n], 0).is_err());
        }
        d[32..36].copy_from_slice(&1000u32.to_le_bytes());
        assert!(parse_descriptor(&d, 0).is_err());
        let mut b = vec![0; 512];
        b[..10].copy_from_slice(b"FVE-EOWBR\0");
        b[10..12].copy_from_slice(&36u16.to_le_bytes());
        b[12..16].copy_from_slice(&512u32.to_le_bytes());
        b[16..20].copy_from_slice(&9u32.to_le_bytes());
        b[36] = 3;
        b[37] = 255;
        let sum = crc(&b, 32);
        b[32..36].copy_from_slice(&sum.to_le_bytes());
        let v = parse_bitmap(&b, 0).unwrap();
        assert!(v.crc32_valid);
        assert_eq!(v.encrypted_block_count, 3);
        for n in 0..b.len() {
            assert!(parse_bitmap(&b[..n], 0).is_err());
        }
    }
    #[test]
    fn reads_both_bitmap_records_and_reports_local_damage() {
        let mut image = vec![0; 4096];
        let d = &mut image[512..576];
        d[..8].copy_from_slice(b"FVE-EOW\0");
        d[8..10].copy_from_slice(&56u16.to_le_bytes());
        d[10..12].copy_from_slice(&64u16.to_le_bytes());
        d[16..20].copy_from_slice(&512u32.to_le_bytes());
        d[32..36].copy_from_slice(&1u32.to_le_bytes());
        d[56..64].copy_from_slice(&1024u64.to_le_bytes());
        let m = &mut image[1024..1536];
        m[..10].copy_from_slice(b"FVE-EOWBM\0");
        m[10..12].copy_from_slice(&60u16.to_le_bytes());
        m[12..16].copy_from_slice(&1536u32.to_le_bytes());
        m[44..48].copy_from_slice(&512u32.to_le_bytes());
        m[48..52].copy_from_slice(&1024u32.to_le_bytes());
        m[52..56].copy_from_slice(&512u32.to_le_bytes());
        let sum = crc(m, 56);
        m[56..60].copy_from_slice(&sum.to_le_bytes());
        for at in [1536, 2048] {
            let b = &mut image[at..at + 512];
            b[..10].copy_from_slice(b"FVE-EOWBR\0");
            b[10..12].copy_from_slice(&36u16.to_le_bytes());
            b[12..16].copy_from_slice(&512u32.to_le_bytes());
            b[16..20].copy_from_slice(&8u32.to_le_bytes());
            b[36] = 1;
            let sum = crc(b, 32);
            b[32..36].copy_from_slice(&sum.to_le_bytes());
        }
        let source = bdeye_io::MemorySource::new(image.clone());
        let r = read(&source, 512, 8192);
        assert!(warnings(std::slice::from_ref(&r)).is_empty());
        let parsed = r.parsed.unwrap();
        let records = &parsed.maps[0].parsed.as_ref().unwrap().records;
        assert_eq!(records.len(), 2);
        assert_eq!(records[1].source_offset, 10240);
        image[2048] = 0;
        let r = read(&bdeye_io::MemorySource::new(image), 512, 8192);
        assert_eq!(warnings(&[r]).len(), 1);
    }
}
