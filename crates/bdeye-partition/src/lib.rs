// Copyright (C) 2026 Pascal Gujer, Hands-On Security.
// SPDX-License-Identifier: GPL-3.0-only
// Additional author-attribution term: see LICENSE-NOTICE.md.
//! Bounded GPT and MBR/EBR discovery, with GPT CRC validation.
use bdeye_io::Source;
use bdeye_types::{checked_add, checked_mul, malformed, Bytes, Result};
use serde::Serialize;
use uuid::Uuid;

pub const ESP_GUID: &str = "c12a7328-f81f-11d2-ba4b-00a0c93ec93b";
#[derive(Debug, Clone, Serialize)]
pub struct Partition {
    pub number: u32,
    pub start: u64,
    pub size: u64,
    pub type_id: String,
    pub type_name: String,
    pub id: Option<Uuid>,
    pub name: Option<String>,
    pub attributes: Option<u64>,
    pub warnings: Vec<String>,
}
#[derive(Debug, Clone, Serialize)]
pub struct Table {
    pub scheme: String,
    pub sector_size: u32,
    pub sector_size_basis: String,
    pub disk_guid: Option<Uuid>,
    pub partitions: Vec<Partition>,
    pub warnings: Vec<String>,
}
fn type_name(id: &str) -> String {
    match id {
        ESP_GUID => "EFI System Partition",
        "e3c9e316-0b5c-4db8-817d-f92df00215ae" => "Microsoft Reserved",
        "ebd0a0a2-b9e5-4433-87c0-68b6b72699c7" => "Microsoft Basic Data",
        "de94bba4-06d1-4d40-a16a-bfd50179d6ac" => "Windows Recovery",
        "7c3457ef-0000-11aa-aa11-00306543ecac" => "Apple APFS",
        "0fc63daf-8483-4772-8e79-3d69d8477de4" => "Linux filesystem",
        "0657fd6d-a4ab-43c4-84e5-0933c84b4f4f" => "Linux swap",
        "e6d6d379-f507-44c2-a23c-238f2a3df928" => "Linux LVM",
        "bc13c2ff-59e6-4262-a352-b275fd6f7172" => "Linux extended boot",
        "21686148-6449-6e6f-744e-656564454649" => "BIOS boot",
        _ => "Unknown",
    }
    .into()
}
pub fn discover(source: &dyn Source) -> Result<Table> {
    let reported = source.info().logical_sector_size;
    let mut sector = reported.unwrap_or(512);
    let mut basis = if reported.is_some() {
        "source or explicit override"
    } else {
        "512-byte fallback for RAW/MBR"
    };
    if reported.is_none() {
        for s in [512, 4096] {
            if source.info().size >= s + 8 && source.read_vec(s, 8)? == b"EFI PART" {
                sector = s as u32;
                basis = "GPT signature inference";
                break;
            }
        }
    }
    let mut table = Table {
        scheme: "none".into(),
        sector_size: sector,
        sector_size_basis: basis.into(),
        disk_guid: None,
        partitions: vec![],
        warnings: vec![],
    };
    if source.info().size < 512 {
        return Ok(table);
    }
    let mbr = source.read_vec(0, 512)?;
    if source.info().size >= u64::from(sector) * 2
        && source.read_vec(u64::from(sector), 8)? == b"EFI PART"
    {
        return gpt(source, table);
    }
    if mbr[510..512] != [0x55, 0xaa] {
        return Ok(table);
    }
    // A volume boot record can share the MBR trailer. Require plausible partition entries.
    if mbr[446..510]
        .chunks_exact(16)
        .any(|e| e[0] != 0 && e[0] != 0x80)
    {
        return Ok(table);
    }
    table.scheme = "mbr".into();
    for (i, e) in mbr[446..510].chunks_exact(16).enumerate() {
        if e[4] == 0 {
            continue;
        }
        let b = Bytes::new(e, 446 + i as u64 * 16);
        let lba = u64::from(b.u32(8)?);
        let count = u64::from(b.u32(12)?);
        if [5, 15, 0x85].contains(&e[4]) {
            ebr(source, &mut table, lba, count)?;
            continue;
        }
        add_mbr(source, &mut table, i as u32 + 1, lba, count, e[4])?;
    }
    Ok(table)
}
fn add_mbr(source: &dyn Source, t: &mut Table, n: u32, lba: u64, count: u64, ty: u8) -> Result<()> {
    let start = checked_mul(lba, u64::from(t.sector_size))?;
    let size = checked_mul(count, u64::from(t.sector_size))?;
    let mut warnings = vec![];
    if size == 0 || checked_add(start, size)? > source.info().size {
        warnings.push("partition exceeds source or has zero length".into());
    }
    t.partitions.push(Partition {
        number: n,
        start,
        size,
        type_id: format!("0x{ty:02x}"),
        type_name: match ty {
            0xee => "GPT protective",
            0xef => "EFI System",
            7 => "NTFS/exFAT/BitLocker",
            _ => "MBR partition",
        }
        .into(),
        id: None,
        name: None,
        attributes: None,
        warnings,
    });
    Ok(())
}
fn ebr(source: &dyn Source, t: &mut Table, base: u64, count: u64) -> Result<()> {
    let mut next = base;
    let end = checked_add(base, count)?;
    let mut seen = std::collections::BTreeSet::new();
    for n in 5..133 {
        if next < base || next >= end || !seen.insert(next) {
            t.warnings.push("invalid or cyclic EBR chain".into());
            return Ok(());
        }
        let data = source.read_vec(checked_mul(next, u64::from(t.sector_size))?, 512)?;
        if data[510..] != [0x55, 0xaa] {
            t.warnings.push("invalid EBR signature".into());
            return Ok(());
        }
        let b = Bytes::new(&data, 0);
        let start = checked_add(next, u64::from(b.u32(454)?))?;
        let len = u64::from(b.u32(458)?);
        if data[450] != 0 {
            add_mbr(source, t, n, start, len, data[450])?;
        }
        if data[466] == 0 {
            return Ok(());
        }
        next = checked_add(base, u64::from(b.u32(470)?))?;
    }
    t.warnings.push("EBR chain limit reached".into());
    Ok(())
}
fn gpt(source: &dyn Source, mut t: Table) -> Result<Table> {
    t.scheme = "gpt".into();
    let sector = u64::from(t.sector_size);
    let mut data = source.read_vec(sector, t.sector_size as usize)?;
    let b = Bytes::new(&data, sector);
    let len = b.u32(12)? as usize;
    if !(92..=data.len()).contains(&len) {
        return Err(malformed(sector + 12, "invalid GPT header length"));
    }
    let stored = b.u32(16)?;
    t.disk_guid = Some(b.guid(56)?);
    let entries = b.u64(72)?;
    let count = b.u32(80)?;
    let stride = b.u32(84)?;
    let entries_crc = b.u32(88)?;
    let first = b.u64(40)?;
    let last = b.u64(48)?;
    if count > 16384 || !(128..=4096).contains(&stride) || stride % 8 != 0 {
        return Err(malformed(
            sector + 80,
            "GPT entry count/size exceeds limits",
        ));
    }
    data[16..20].fill(0);
    if crc32fast::hash(&data[..len]) != stored {
        t.warnings
            .push("GPT header CRC32 mismatch; partitions are untrusted observations".into());
    }
    let bytes = source.read_vec(
        checked_mul(entries, sector)?,
        checked_mul(u64::from(count), u64::from(stride))? as usize,
    )?;
    if crc32fast::hash(&bytes) != entries_crc {
        t.warnings.push("GPT partition-array CRC32 mismatch".into());
    }
    for (i, e) in bytes.chunks_exact(stride as usize).enumerate() {
        let b = Bytes::new(e, entries * sector + i as u64 * u64::from(stride));
        let ty = b.guid(0)?;
        if ty.is_nil() {
            continue;
        }
        let a = b.u64(32)?;
        let z = b.u64(40)?;
        if z < a {
            t.warnings
                .push(format!("partition {} ends before start", i + 1));
            continue;
        }
        let start = checked_mul(a, sector)?;
        let size = checked_mul(checked_add(z - a, 1)?, sector)?;
        let mut warnings = vec![];
        if a < first || z > last || checked_add(start, size)? > source.info().size {
            warnings.push("partition outside usable/source bounds".into());
        }
        let units: Vec<u16> = e[56..128]
            .chunks_exact(2)
            .map(|s| u16::from_le_bytes([s[0], s[1]]))
            .take_while(|s| *s != 0)
            .collect();
        let name = String::from_utf16(&units).unwrap_or_else(|_| {
            warnings.push("invalid partition-name UTF-16".into());
            String::from_utf16_lossy(&units)
        });
        let id = ty.to_string();
        t.partitions.push(Partition {
            number: i as u32 + 1,
            start,
            size,
            type_name: type_name(&id),
            type_id: id,
            id: Some(b.guid(16)?),
            name: Some(name),
            attributes: Some(b.u64(48)?),
            warnings,
        });
    }
    // Sort references for linear overlap checking after sorting, avoiding O(n²)
    // work on maliciously large partition arrays.
    let mut sorted: Vec<_> = t.partitions.iter().collect();
    sorted.sort_by_key(|p| p.start);
    let mut furthest: Option<&Partition> = None;
    for p in sorted {
        if let Some(q) = furthest {
            if p.start < q.start.saturating_add(q.size) {
                t.warnings
                    .push(format!("partitions {} and {} overlap", q.number, p.number));
            }
        }
        if furthest.is_none_or(|q| p.start.saturating_add(p.size) > q.start.saturating_add(q.size))
        {
            furthest = Some(p);
        }
    }
    Ok(t)
}
#[cfg(test)]
mod tests {
    use super::*;
    use bdeye_io::MemorySource;
    #[test]
    fn mbr() {
        let mut b = vec![0; 4096];
        b[510..512].copy_from_slice(&[0x55, 0xaa]);
        b[450] = 7;
        b[454..458].copy_from_slice(&1u32.to_le_bytes());
        b[458..462].copy_from_slice(&7u32.to_le_bytes());
        let t = discover(&MemorySource::new(b)).unwrap();
        assert_eq!(t.partitions[0].start, 512);
        assert!(t.partitions[0].warnings.is_empty());
    }
    #[test]
    fn hostile_inputs() {
        for n in 0..520 {
            let _ = discover(&MemorySource::new(vec![0xff; n]));
        }
    }
}
