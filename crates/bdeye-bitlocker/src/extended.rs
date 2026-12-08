// Copyright (C) 2026 Pascal Gujer, Hands-On Security.
// SPDX-License-Identifier: GPL-3.0-only
// Additional author-attribution term: see LICENSE-NOTICE.md.
//! Public layout observations; unknown fields intentionally retain neutral names.
use bdeye_types::{Bytes, Result};
use serde::Serialize;
#[derive(Debug, Clone, Serialize)]
pub struct KeyAlgorithm {
    pub raw: u16,
    pub name: String,
    pub flags_raw: u16,
    pub enhanced_pin: bool,
    pub enhanced_crypto: bool,
    pub pbkdf2: bool,
    pub unknown_flag_bits: u16,
}
impl KeyAlgorithm {
    pub fn parse(b: &Bytes<'_>) -> Result<Self> {
        let raw = b.u16(8)?;
        let flags = b.u16(10)?;
        Ok(Self {
            raw,
            name: crate::constants::algorithm_name(raw).into(),
            flags_raw: flags,
            enhanced_pin: flags & 4 != 0,
            enhanced_crypto: flags & 0x10 != 0,
            pbkdf2: flags & 0x40 != 0,
            unknown_flag_bits: flags & !0x54,
        })
    }
}
#[derive(Debug, Clone, Serialize)]
pub struct ValidationEntry {
    pub datum_relative_offset: usize,
    pub entry_type_raw: u16,
    pub policy_raw: u16,
    pub bcd_type_raw: u32,
    pub hash_hex: String,
}
#[derive(Debug, Clone, Serialize)]
pub struct AreaExtension {
    pub version_raw: u16,
    pub declared_size: u16,
    pub unknown_u32: u32,
    pub flags_raw: u64,
    pub conversion_log_offset: u64,
    pub conversion_log_size: u32,
    pub logical_sector_size: u32,
    pub physical_sector_size: u32,
    pub remaining_hex: String,
}
impl AreaExtension {
    pub fn parse(b: &Bytes<'_>) -> Result<Self> {
        b.at(24, 36)?;
        let declared = b.u16(26)?;
        if declared < 36 {
            return Err(bdeye_types::malformed(
                b.base + 26,
                "area extension size below 36",
            ));
        }
        b.at(24, usize::from(declared))?;
        Ok(Self {
            version_raw: b.u16(24)?,
            declared_size: declared,
            unknown_u32: b.u32(28)?,
            flags_raw: b.u64(32)?,
            conversion_log_offset: b.u64(40)?,
            conversion_log_size: b.u32(48)?,
            logical_sector_size: b.u32(52)?,
            physical_sector_size: b.u32(56)?,
            remaining_hex: hex::encode(&b.data[60..]),
        })
    }
}
