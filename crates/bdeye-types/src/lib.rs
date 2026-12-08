// Copyright (C) 2026 Pascal Gujer, Hands-On Security.
// SPDX-License-Identifier: GPL-3.0-only
// Additional author-attribution term: see LICENSE-NOTICE.md.
//! Shared binary primitives and evidence types. No operating-system access.
use serde::Serialize;
use sha2::{Digest, Sha256};
use uuid::Uuid;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("source/output I/O: {0}")]
    Io(#[from] std::io::Error),
    #[error("malformed data at 0x{offset:x}: {message}")]
    Parse { offset: u64, message: String },
    #[error("output artifact I/O: {0}")]
    Export(#[source] std::io::Error),
    #[error("unsupported: {0}")]
    Unsupported(String),
    #[error("invalid input: {0}")]
    Input(String),
    #[error("BitLocker signature not found")]
    NotBitlocker,
    #[error("serialization: {0}")]
    Json(#[from] serde_json::Error),
}
pub type Result<T> = std::result::Result<T, Error>;
pub fn malformed(offset: u64, message: impl Into<String>) -> Error {
    Error::Parse {
        offset,
        message: message.into(),
    }
}
pub fn checked_add(a: u64, b: u64) -> Result<u64> {
    a.checked_add(b)
        .ok_or_else(|| malformed(a, "offset overflow"))
}
pub fn checked_mul(a: u64, b: u64) -> Result<u64> {
    a.checked_mul(b)
        .ok_or_else(|| malformed(a, "size overflow"))
}
pub fn sha256(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}
pub fn hex_bytes(bytes: &[u8]) -> String {
    hex::encode(bytes)
}

/// Bounds checked view with absolute provenance. All integers are little-endian.
pub struct Bytes<'a> {
    pub data: &'a [u8],
    pub base: u64,
}
impl<'a> Bytes<'a> {
    pub fn new(data: &'a [u8], base: u64) -> Self {
        Self { data, base }
    }
    pub fn at(&self, offset: usize, length: usize) -> Result<&'a [u8]> {
        offset
            .checked_add(length)
            .and_then(|end| self.data.get(offset..end))
            .ok_or_else(|| {
                malformed(
                    self.base.saturating_add(offset as u64),
                    format!(
                        "need {length} bytes within {}-byte structure",
                        self.data.len()
                    ),
                )
            })
    }
    pub fn u16(&self, o: usize) -> Result<u16> {
        Ok(u16::from_le_bytes(self.at(o, 2)?.try_into().unwrap()))
    }
    pub fn u32(&self, o: usize) -> Result<u32> {
        Ok(u32::from_le_bytes(self.at(o, 4)?.try_into().unwrap()))
    }
    pub fn u64(&self, o: usize) -> Result<u64> {
        Ok(u64::from_le_bytes(self.at(o, 8)?.try_into().unwrap()))
    }
    pub fn guid(&self, o: usize) -> Result<Uuid> {
        Ok(Uuid::from_bytes_le(self.at(o, 16)?.try_into().unwrap()))
    }
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum TimeStatus {
    Unset,
    Decoded,
    OutOfRange,
}
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Filetime {
    pub raw: u64,
    pub semantic: String,
    pub utc: Option<chrono::DateTime<chrono::Utc>>,
    pub status: TimeStatus,
}
impl Filetime {
    pub fn new(raw: u64, semantic: &str) -> Self {
        let ticks = i128::from(raw) - 116_444_736_000_000_000i128;
        let utc = if raw == 0 {
            None
        } else {
            i64::try_from(ticks.div_euclid(10_000_000))
                .ok()
                .and_then(|s| {
                    chrono::DateTime::from_timestamp(s, (ticks.rem_euclid(10_000_000) * 100) as u32)
                })
        };
        let status = if raw == 0 {
            TimeStatus::Unset
        } else if utc.is_some() {
            TimeStatus::Decoded
        } else {
            TimeStatus::OutOfRange
        };
        Self {
            raw,
            semantic: semantic.into(),
            utc,
            status,
        }
    }
}

/// Strict decoding: malformed strings stay available through the caller's raw bytes.
pub fn utf16z(data: &[u8], offset: u64) -> Result<String> {
    if data.len() < 2 || !data.len().is_multiple_of(2) {
        return Err(malformed(
            offset,
            "UTF-16LE needs complete code units and a terminator",
        ));
    }
    let units: Vec<u16> = data
        .chunks_exact(2)
        .map(|b| u16::from_le_bytes([b[0], b[1]]))
        .collect();
    let end = units
        .iter()
        .position(|v| *v == 0)
        .ok_or_else(|| malformed(offset, "missing UTF-16 NUL terminator"))?;
    if units[end..].iter().any(|v| *v != 0) {
        return Err(malformed(offset, "nonzero text after embedded NUL"));
    }
    String::from_utf16(&units[..end])
        .map_err(|_| malformed(offset, "invalid UTF-16 surrogate sequence"))
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn windows_guid() {
        assert_eq!(
            Bytes::new(
                &[
                    0x33, 0x22, 0x11, 0, 0x55, 0x44, 0x77, 0x66, 0x88, 0x99, 0xaa, 0xbb, 0xcc,
                    0xdd, 0xee, 0xff
                ],
                0
            )
            .guid(0)
            .unwrap()
            .to_string(),
            "00112233-4455-6677-8899-aabbccddeeff"
        );
    }
    #[test]
    fn report_timestamp() {
        let t = Filetime::new(0x01dd53f7e1b8e000, "record_created");
        assert_eq!(t.utc.unwrap().to_rfc3339(), "2026-10-04T12:00:00+00:00");
        assert_eq!(Filetime::new(0, "x").status, TimeStatus::Unset);
    }
    #[test]
    fn bounds() {
        assert!(Bytes::new(&[], 0).at(usize::MAX, 2).is_err());
        assert!(checked_add(u64::MAX, 1).is_err());
    }
}
