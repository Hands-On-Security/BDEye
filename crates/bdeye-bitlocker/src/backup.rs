// Copyright (C) 2026 Pascal Gujer, Hands-On Security.
// SPDX-License-Identifier: GPL-3.0-only
// Additional author-attribution term: see LICENSE-NOTICE.md.
//! Supplied report pp. 2–7; offsets include the common eight-byte header.
use bdeye_types::{utf16z, Bytes, Filetime, Result};
use serde::Serialize;
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Category {
    ActiveDirectory,
    PersonalMicrosoftAccount,
    MicrosoftEntraId,
    SavedToFile,
    Printed,
    Unknown,
}
#[derive(Debug, Clone, Serialize)]
pub struct BackupCategory {
    pub raw: u16,
    pub interpreted: Category,
    pub one_bit: bool,
}
impl BackupCategory {
    pub fn new(raw: u16) -> Self {
        Self {
            raw,
            interpreted: match raw {
                1 => Category::ActiveDirectory,
                2 => Category::PersonalMicrosoftAccount,
                4 => Category::MicrosoftEntraId,
                8 => Category::SavedToFile,
                16 => Category::Printed,
                _ => Category::Unknown,
            },
            one_bit: raw.is_power_of_two(),
        }
    }
    pub fn label(&self) -> &str {
        match self.interpreted {
            Category::ActiveDirectory => "Active Directory",
            Category::PersonalMicrosoftAccount => "Personal Microsoft account",
            Category::MicrosoftEntraId => "Microsoft Entra ID",
            Category::SavedToFile => "Saved to file",
            Category::Printed => "Printed",
            Category::Unknown => "Unknown",
        }
    }
}
#[derive(Debug, Clone, Serialize)]
pub struct BackupStatus {
    pub raw: u16,
    pub attempt_request_marker: bool,
    pub recorded_success: bool,
    pub unknown_bits: u16,
}
#[derive(Debug, Clone, Serialize)]
pub struct RecoveryBackup {
    pub category: BackupCategory,
    pub status: BackupStatus,
    pub record_created: Filetime,
    pub recorded_success_time: Filetime,
    pub trailing_hex: String,
}
#[derive(Debug, Clone, Serialize)]
pub struct AccountHint {
    pub category: BackupCategory,
    pub stored_hint: String,
    pub encoding: String,
}
pub fn parse_backup(b: &Bytes<'_>) -> Result<RecoveryBackup> {
    b.at(0, 28)?;
    let raw = b.u16(26)?;
    Ok(RecoveryBackup {
        category: BackupCategory::new(b.u16(24)?),
        status: BackupStatus {
            raw,
            attempt_request_marker: raw & 1 != 0,
            recorded_success: raw & 2 != 0,
            unknown_bits: raw & !3,
        },
        record_created: Filetime::new(b.u64(8)?, "backup_record_created"),
        recorded_success_time: Filetime::new(b.u64(16)?, "recorded_backup_success"),
        trailing_hex: hex::encode(&b.data[28..]),
    })
}
pub fn parse_hint(b: &Bytes<'_>) -> Result<AccountHint> {
    b.at(0, 12)?;
    Ok(AccountHint {
        category: BackupCategory::new(b.u16(8)?),
        stored_hint: utf16z(&b.data[10..], b.base + 10)?,
        encoding: "UTF-16LE, NUL terminated".into(),
    })
}
