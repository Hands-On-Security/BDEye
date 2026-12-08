// Copyright (C) 2026 Pascal Gujer, Hands-On Security.
// SPDX-License-Identifier: GPL-3.0-only
// Additional author-attribution term: see LICENSE-NOTICE.md.
//! Numeric identifiers centralized from public format and supplied report.
pub const VMK_INFO: u16 = 0x0008;
pub const BACKUP_INFO: u16 = 0x0015;
pub const BACKUP_ACCOUNT_INFO: u16 = 0x0018;
pub const VMK_ROLE: u16 = 0x0002;
pub fn datum_name(t: u16) -> &'static str {
    match t {
        0 => "Erased",
        1 => "Key",
        2 => "Unicode",
        3 => "Stretch key",
        4 => "Use key",
        5 => "AES-CCM encrypted key",
        6 => "TPM encoded key",
        7 => "Validation",
        8 => "VMK protector",
        9 => "External key",
        10 => "Update",
        11 => "Error",
        12 => "Asymmetric encrypted key",
        13 => "Exported key",
        14 => "Public key",
        15 => "Metadata area descriptors",
        0x10 => "Simple value 1",
        0x11 => "Simple value 2",
        0x12 => "Concatenated hash key",
        0x13 => "Simple value 3",
        0x14 => "Large simple value",
        0x15 => "Recovery backup",
        0x16 => "Windows fixed-size record (0x16)",
        0x17 => "GUID record",
        0x18 => "Backup account hint",
        0x19 => "Generic data record",
        0x1a => "All-purpose array",
        0x1b => "PCR measurement event",
        0x1c => "PCR measurement sequence",
        0x1d => "TPM PCR information",
        0x1e => "TPM binding extension",
        0x1f => "Mismatched TPM binding information",
        0x20 => "PCR unseal information",
        0x21 => "Hardware FVEK record",
        0x22 => "TPM encoded blob information",
        0x23 => "Provisioning information",
        0x24 => "Reserved Windows datum type (0x24)",
        0x25 => "Simple value (0x25)",
        _ => "Unknown datum",
    }
}
pub fn protector_name(t: u16) -> &'static str {
    match t & 0xff00 {
        0 => "Clear key",
        0x100 => "TPM",
        0x200 => "Startup / external key",
        0x300 => "TPM + Startup Key",
        0x500 => "TPM + PIN",
        0x700 => "TPM + PIN + Startup Key",
        0x800 => "Numerical Recovery Password",
        0x2000 => "User password",
        _ => "Unknown protector",
    }
}
pub fn encryption_name(t: u16) -> &'static str {
    match t {
        0x8000 => "AES-CBC-128 with Elephant diffuser",
        0x8001 => "AES-CBC-256 with Elephant diffuser",
        0x8002 => "AES-CBC-128",
        0x8003 => "AES-CBC-256",
        0x8004 => "XTS-AES-128",
        0x8005 => "XTS-AES-256",
        _ => "Unknown",
    }
}

pub fn role_name(t: u16) -> &'static str {
    match t {
        0 => "Property",
        2 => "Volume Master Key",
        3 => "Full Volume Encryption Key",
        4 => "Validation",
        6 => "Startup key",
        7 => "Volume description",
        0xb => "Automatic unlock",
        0xc => "Full Volume Encryption Key (alternate)",
        0xf => "Metadata area descriptors",
        0x11 => "Validation hash",
        0x1c => "PCR measurement digest",
        0x1d => "PCR measurement label",
        0x1e => "TPM PCR information",
        0x1f => "Sealed / expected final PCR values",
        0x20 => "Expected TPM event label",
        0x21 => "Observed TPM event label",
        0x24 => "Expected TPM event digest",
        0x25 => "Observed TPM event digest",
        0x26 => "Hardware FVEK",
        0x27 => "Hardware FVEK wrapped key",
        0x28 => "Hardware FVEK challenge key",
        0x2b => "Hardware FVEK auxiliary key (0x2b)",
        0x2c => "Hardware FVEK auxiliary key (0x2c)",
        _ => "Unknown role",
    }
}
pub fn algorithm_name(t: u16) -> &'static str {
    match t {
        0 => "Unspecified / unencrypted",
        5 => "External key",
        0x1000 => "Stretch key",
        0x1001 => "Stretch key (variant 1)",
        0x2000 | 0x2001 | 0x2004 => "AES-256-CCM key family",
        0x2002 => "External key material",
        0x2003 => "Volume Master Key",
        0x2005 => "256-bit hash",
        0x8000..=0x8005 => encryption_name(t),
        _ => "Unknown algorithm",
    }
}
pub fn state_name(t: u16) -> &'static str {
    match t {
        1 => "Decrypted",
        2 => "Conversion in progress (dirty)",
        3 => "Conversion paused",
        4 => "Encrypted",
        5 => "Conversion in progress",
        _ => "Unknown state",
    }
}
