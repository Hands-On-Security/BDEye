// Copyright (C) 2026 Pascal Gujer, Hands-On Security.
// SPDX-License-Identifier: GPL-3.0-only
// Additional author-attribution term: see LICENSE-NOTICE.md.
//! Minimal FAT16/FAT32 short-name/VFAT traversal for EFI/Microsoft/Boot/bootmgfw.efi.
//! Validated long names handle the Microsoft directory. Evidence is never mounted.
use bdeye_io::Source;
use bdeye_types::{checked_add, checked_mul, malformed, Bytes, Error, Result};
use std::collections::BTreeSet;
const PATH: [&str; 4] = ["EFI", "Microsoft", "Boot", "bootmgfw.efi"];
struct Fat<'a> {
    s: &'a dyn Source,
    sector: u64,
    cluster: u64,
    fat: u64,
    fat_bytes: u64,
    data: u64,
    root: u64,
    root_size: usize,
    root_cluster: u32,
    fat32: bool,
    clusters: u64,
}
impl<'a> Fat<'a> {
    fn open(s: &'a dyn Source) -> Result<Self> {
        let d = s.read_vec(0, 512)?;
        let b = Bytes::new(&d, 0);
        let sector = u64::from(b.u16(11)?);
        let spc = u64::from(d[13]);
        if d[510..512] != [0x55, 0xaa]
            || !(512..=4096).contains(&sector)
            || !sector.is_power_of_two()
            || spc == 0
            || !spc.is_power_of_two()
            || spc > 128
        {
            return Err(malformed(0, "invalid FAT BPB"));
        }
        let reserved = u64::from(b.u16(14)?);
        let fats = u64::from(d[16]);
        let roots = u64::from(b.u16(17)?);
        let small = u64::from(b.u16(22)?);
        let fat32 = small == 0;
        let fat_sectors = if fat32 { u64::from(b.u32(36)?) } else { small };
        let total = if b.u16(19)? != 0 {
            u64::from(b.u16(19)?)
        } else {
            u64::from(b.u32(32)?)
        };
        if reserved == 0
            || fats == 0
            || fats > 2
            || fat_sectors == 0
            || checked_mul(total, sector)? > s.info().size
        {
            return Err(malformed(0, "invalid FAT volume dimensions"));
        }
        let root_sectors = (roots * 32).div_ceil(sector);
        let data_sector = reserved + fats * fat_sectors + root_sectors;
        if data_sector >= total {
            return Err(malformed(0, "FAT data region missing"));
        }
        let clusters = (total - data_sector) / spc;
        if clusters < 4085 {
            return Err(Error::Unsupported("FAT12 ESP not implemented".into()));
        }
        if (clusters >= 65525) != fat32 {
            return Err(malformed(0, "FAT type and cluster count disagree"));
        }
        let active = if fat32 && b.u16(40)? & 0x80 != 0 {
            u64::from(b.u16(40)? & 0xf)
        } else {
            0
        };
        if active >= fats {
            return Err(malformed(40, "invalid active FAT"));
        }
        Ok(Self {
            s,
            sector,
            cluster: spc * sector,
            fat: (reserved + active * fat_sectors) * sector,
            fat_bytes: fat_sectors * sector,
            data: data_sector * sector,
            root: (reserved + fats * fat_sectors) * sector,
            root_size: (roots * 32) as usize,
            root_cluster: if fat32 { b.u32(44)? } else { 0 },
            fat32,
            clusters,
        })
    }
    fn chain(&self, first: u32, limit: usize) -> Result<Vec<u8>> {
        let mut result = vec![];
        let mut seen = BTreeSet::new();
        let mut current = first;
        loop {
            if current < 2 || u64::from(current) > self.clusters + 1 || !seen.insert(current) {
                return Err(malformed(0, "invalid or cyclic FAT cluster chain"));
            }
            if result.len().saturating_add(self.cluster as usize) > limit {
                return Err(malformed(
                    0,
                    "FAT file/directory exceeds bounded read limit",
                ));
            }
            result.extend(self.s.read_vec(
                checked_add(
                    self.data,
                    checked_mul(u64::from(current - 2), self.cluster)?,
                )?,
                self.cluster as usize,
            )?);
            let width = if self.fat32 { 4 } else { 2 };
            let rel = u64::from(current) * width;
            if rel + width > self.fat_bytes {
                return Err(malformed(self.fat, "FAT index outside allocation table"));
            }
            let entry = self.s.read_vec(self.fat + rel, width as usize)?;
            let b = Bytes::new(&entry, self.fat + rel);
            let next = if self.fat32 {
                b.u32(0)? & 0x0fffffff
            } else {
                u32::from(b.u16(0)?)
            };
            if next >= if self.fat32 { 0x0ffffff8 } else { 0xfff8 } {
                return Ok(result);
            }
            current = next;
        }
    }
    fn boot(&self) -> Result<Vec<u8>> {
        let mut dir = if self.fat32 {
            self.chain(self.root_cluster, 8 * 1024 * 1024)?
        } else {
            self.s.read_vec(self.root, self.root_size)?
        };
        for (index, name) in PATH.iter().enumerate() {
            let entry = find_entry(&dir, name).ok_or_else(|| {
                Error::Input(format!(
                    "EFI\\Microsoft\\Boot\\bootmgfw.efi not found at path component {}",
                    index + 1
                ))
            })?;
            let e = &entry;
            let b = Bytes::new(e, 0);
            let cluster = u32::from(b.u16(26)?)
                | if self.fat32 {
                    u32::from(b.u16(20)?) << 16
                } else {
                    0
                };
            if index < 3 {
                if e[11] & 0x10 == 0 {
                    return Err(malformed(0, "EFI path component is not a directory"));
                }
                dir = self.chain(cluster, 8 * 1024 * 1024)?;
            } else {
                if e[11] & 0x10 != 0 {
                    return Err(malformed(0, "boot file is a directory"));
                }
                let size = b.u32(28)? as usize;
                if size > 64 * 1024 * 1024 {
                    return Err(malformed(0, "boot file exceeds 64 MiB limit"));
                }
                let mut bytes = self.chain(cluster, size.saturating_add(self.cluster as usize))?;
                if bytes.len() < size {
                    return Err(malformed(0, "boot file cluster chain truncated"));
                }
                bytes.truncate(size);
                return Ok(bytes);
            }
        }
        Err(malformed(self.sector, "boot path incomplete"))
    }
}
/// Validate VFAT sequence/checksum before trusting a long name. Windows' nine-
/// character Microsoft directory normally needs an LFN with an 8.3 alias.
fn find_entry(directory: &[u8], wanted: &str) -> Option<[u8; 32]> {
    let mut parts: Vec<Option<Vec<u16>>> = vec![];
    let mut expected = 0usize;
    let mut sum = 0u8;
    for e in directory.chunks_exact(32) {
        if e[0] == 0 {
            break;
        }
        if e[0] == 0xe5 {
            parts.clear();
            continue;
        }
        if e[11] == 0x0f {
            let ordinal = usize::from(e[0] & 0x1f);
            if e[0] & 0x40 != 0 {
                if ordinal == 0 || ordinal > 20 {
                    parts.clear();
                    continue;
                }
                parts = vec![None; ordinal];
                expected = ordinal;
                sum = e[13];
            }
            if ordinal == 0
                || ordinal != expected
                || ordinal > parts.len()
                || e[13] != sum
                || e[12] != 0
                || e[26..28] != [0, 0]
            {
                parts.clear();
                continue;
            }
            let mut units = vec![];
            for range in [1..11, 14..26, 28..32] {
                for b in e[range].chunks_exact(2) {
                    units.push(u16::from_le_bytes([b[0], b[1]]));
                }
            }
            parts[ordinal - 1] = Some(units);
            expected -= 1;
            continue;
        }
        if e[11] & 8 == 0 {
            let checksum = e[..11]
                .iter()
                .fold(0u8, |s, b| s.rotate_right(1).wrapping_add(*b));
            let lfn = if !parts.is_empty() && expected == 0 && checksum == sum {
                let units: Vec<u16> = parts.iter().flatten().flatten().copied().collect();
                let end = units.iter().position(|u| *u == 0).unwrap_or(units.len());
                if units
                    .get(end + 1..)
                    .is_some_and(|tail| tail.iter().any(|u| *u != 0xffff))
                {
                    None
                } else {
                    String::from_utf16(&units[..end]).ok()
                }
            } else {
                None
            };
            let base = String::from_utf8_lossy(&e[..8]).trim_end().to_string();
            let ext = String::from_utf8_lossy(&e[8..11]).trim_end().to_string();
            let short = if ext.is_empty() {
                base
            } else {
                format!("{base}.{ext}")
            };
            if lfn.as_ref().is_some_and(|n| n.eq_ignore_ascii_case(wanted))
                || short.eq_ignore_ascii_case(wanted)
            {
                return e.try_into().ok();
            }
        }
        parts.clear();
        expected = 0;
    }
    None
}
pub fn read_boot_manager(source: &dyn Source) -> Result<Vec<u8>> {
    Fat::open(source)?.boot()
}
#[cfg(test)]
mod tests {
    use super::*;
    use bdeye_io::MemorySource;
    fn entry(name: &[u8; 11], cluster: u16, dir: bool, size: u32) -> [u8; 32] {
        let mut e = [0; 32];
        e[..11].copy_from_slice(name);
        e[11] = if dir { 0x10 } else { 0x20 };
        e[26..28].copy_from_slice(&cluster.to_le_bytes());
        e[28..].copy_from_slice(&size.to_le_bytes());
        e
    }
    fn lfn(name: &str, short: &[u8; 11]) -> [u8; 32] {
        let mut e = [0xff; 32];
        e[0] = 0x41;
        e[11] = 0xf;
        e[12] = 0;
        e[13] = short
            .iter()
            .fold(0u8, |s, b| s.rotate_right(1).wrapping_add(*b));
        e[26] = 0;
        e[27] = 0;
        let units: Vec<_> = name
            .encode_utf16()
            .chain(Some(0))
            .chain(std::iter::repeat(0xffff))
            .take(13)
            .collect();
        for (o, u) in [1, 3, 5, 7, 9, 14, 16, 18, 20, 22, 24, 28, 30]
            .into_iter()
            .zip(units)
        {
            e[o..o + 2].copy_from_slice(&u.to_le_bytes());
        }
        e
    }
    #[test]
    fn long_name_checksum() {
        let alias = b"MICROS~1   ";
        let mut d = lfn("Microsoft", alias).to_vec();
        d.extend(entry(alias, 3, true, 0));
        assert!(find_entry(&d, "Microsoft").is_some());
        d[13] ^= 1;
        assert!(find_entry(&d, "Microsoft").is_none());
        assert!(find_entry(&d, "MICROS~1").is_some());
    }
    #[test]
    fn fat16_boot_path() {
        let mut d = vec![0u8; 6000 * 512];
        d[510..512].copy_from_slice(&[0x55, 0xaa]);
        d[11..13].copy_from_slice(&512u16.to_le_bytes());
        d[13] = 1;
        d[14] = 1;
        d[16] = 1;
        d[17..19].copy_from_slice(&16u16.to_le_bytes());
        d[19..21].copy_from_slice(&6000u16.to_le_bytes());
        d[22] = 24;
        for c in 2..=5 {
            d[512 + c * 2..512 + c * 2 + 2].copy_from_slice(&0xffffu16.to_le_bytes());
        }
        d[25 * 512..25 * 512 + 32].copy_from_slice(&entry(b"EFI        ", 2, true, 0));
        d[26 * 512..26 * 512 + 32].copy_from_slice(&lfn("Microsoft", b"MICROS~1   "));
        d[26 * 512 + 32..26 * 512 + 64].copy_from_slice(&entry(b"MICROS~1   ", 3, true, 0));
        d[27 * 512..27 * 512 + 32].copy_from_slice(&entry(b"BOOT       ", 4, true, 0));
        d[28 * 512..28 * 512 + 32].copy_from_slice(&entry(b"BOOTMGFWEFI", 5, false, 4));
        d[29 * 512..29 * 512 + 4].copy_from_slice(b"MZ!!");
        assert_eq!(
            read_boot_manager(&MemorySource::new(d.clone())).unwrap(),
            b"MZ!!"
        );
        d[512 + 10..512 + 12].copy_from_slice(&5u16.to_le_bytes());
        assert!(read_boot_manager(&MemorySource::new(d)).is_err());
    }
}
#[cfg(test)]
mod fat32_tests {
    use super::*;
    use bdeye_io::MemorySource;
    #[test]
    fn standard_fat32_esp() {
        let mut d = vec![0u8; 70000 * 512];
        d[510..512].copy_from_slice(&[0x55, 0xaa]);
        d[11..13].copy_from_slice(&512u16.to_le_bytes());
        d[13] = 1;
        d[14] = 32;
        d[16] = 1;
        d[32..36].copy_from_slice(&70000u32.to_le_bytes());
        d[36..40].copy_from_slice(&600u32.to_le_bytes());
        d[44] = 2;
        for c in 2..=6 {
            let o = 32 * 512 + c * 4;
            d[o..o + 4].copy_from_slice(&0x0fffffffu32.to_le_bytes());
        }
        let mut put = |cluster: usize,
                       offset: usize,
                       name: &[u8; 11],
                       next: u16,
                       directory: bool,
                       size: u32| {
            let o = (632 + cluster - 2) * 512 + offset;
            d[o..o + 11].copy_from_slice(name);
            d[o + 11] = if directory { 0x10 } else { 0x20 };
            d[o + 26..o + 28].copy_from_slice(&next.to_le_bytes());
            d[o + 28..o + 32].copy_from_slice(&size.to_le_bytes());
        };
        put(2, 0, b"EFI        ", 3, true, 0);
        put(3, 32, b"MICROS~1   ", 4, true, 0);
        put(4, 0, b"BOOT       ", 5, true, 0);
        put(5, 0, b"BOOTMGFWEFI", 6, false, 4);
        let o = 633 * 512;
        let mut l = [0xffu8; 32];
        l[0] = 0x41;
        l[11] = 0xf;
        l[12] = 0;
        l[13] = b"MICROS~1   "
            .iter()
            .fold(0u8, |s, b| s.rotate_right(1).wrapping_add(*b));
        l[26] = 0;
        l[27] = 0;
        for (i, u) in [1, 3, 5, 7, 9, 14, 16, 18, 20, 22, 24, 28, 30]
            .into_iter()
            .zip(
                "Microsoft"
                    .encode_utf16()
                    .chain(Some(0))
                    .chain(std::iter::repeat(0xffff))
                    .take(13),
            )
        {
            l[i..i + 2].copy_from_slice(&u.to_le_bytes());
        }
        d[o..o + 32].copy_from_slice(&l);
        d[636 * 512..636 * 512 + 4].copy_from_slice(b"MZ32");
        assert_eq!(read_boot_manager(&MemorySource::new(d)).unwrap(), b"MZ32");
    }
}
