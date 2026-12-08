// Copyright (C) 2026 Pascal Gujer, Hands-On Security.
// SPDX-License-Identifier: GPL-3.0-only
// Additional author-attribution term: see LICENSE-NOTICE.md.
//! Opt-in regression against the owner's private, non-distributed supplied files.
use bdeye_core::{inspect, InspectOptions};
use bdeye_io::FileSource;
#[test]
#[ignore = "requires BDEYE_LOCAL_FIXTURES pointing to private WindowsArtifacts"]
fn supplied_partial_partition_and_2023_boot_manager() {
    let root = std::path::PathBuf::from(
        std::env::var_os("BDEYE_LOCAL_FIXTURES").expect("set BDEYE_LOCAL_FIXTURES"),
    );
    let source = FileSource::open(&root.join("BitLockerHeader.bin.001"), None).unwrap();
    let r = inspect(&source, &InspectOptions::default()).unwrap();
    assert_eq!(r.volumes.len(), 1);
    let a = r.volumes[0].analysis.as_ref().unwrap();
    assert!(a.copies[0].valid() && a.copies[1].valid());
    assert_eq!(a.copies[0].sha256, a.copies[1].sha256);
    assert!(!a.copies[2].parser_success); // Location exceeds the supplied partial capture.
    for c in &a.copies[..2] {
        let dataset = c.dataset.as_ref().unwrap();
        assert_eq!(dataset.encryption_raw, 0x8004);
        assert_eq!(dataset.protectors.len(), 2);
        let recovery: Vec<_> = dataset
            .datums
            .iter()
            .filter(|d| {
                d.protector()
                    .is_some_and(|p| p.protection_type_raw == 0x800)
            })
            .collect();
        assert_eq!(recovery.len(), 1);
        let backups: Vec<_> = recovery[0]
            .children
            .iter()
            .filter_map(|d| {
                if let bdeye_bitlocker::datum::Value::RecoveryBackup(b) = &d.value {
                    Some(b)
                } else {
                    None
                }
            })
            .collect();
        assert_eq!(backups.len(), 1);
        assert_eq!(backups[0].category.raw, 0x10);
        assert_eq!(backups[0].status.raw, 2);
        assert!(backups[0].status.recorded_success);
        assert!(recovery[0]
            .protector()
            .unwrap()
            .account_hint_offsets
            .is_empty());
        assert_eq!(c.validation_padding.as_ref().unwrap().size, 49480);
    }
    let pe = bdeye_pe::inspect(&std::fs::read(root.join("bootmgfw.efi")).unwrap()).unwrap();
    assert_eq!(pe.cryptographic_validation, "verified");
    assert_eq!(
        pe.signing_generation,
        "Windows Secure Boot signing CA (2023)"
    );
    assert_eq!(pe.machine_raw, 0xaa64);
    assert!(pe
        .signatures
        .iter()
        .any(|s| s.signers.iter().any(|s| s.verification.valid())));
    assert_eq!(pe.chain_trust, "not_evaluated_offline");
}

#[test]
#[ignore = "requires private cloud-backup and x64 EFI samples in BDEYE_LOCAL_FIXTURES"]
fn supplied_cloud_backup_hint_and_2011_boot_manager() {
    use bdeye_bitlocker::datum::Value;
    use std::io::{Read, Seek, SeekFrom};

    let root = std::path::PathBuf::from(
        std::env::var_os("BDEYE_LOCAL_FIXTURES").expect("set BDEYE_LOCAL_FIXTURES"),
    );
    let path = root.join("BL-Header-MSACC.001");
    let source = FileSource::open(&path, None).unwrap();
    let report = inspect(&source, &InspectOptions::default()).unwrap();
    assert_eq!(report.volumes.len(), 1);
    let volume = report.volumes[0].analysis.as_ref().unwrap();
    assert_eq!(volume.copies.len(), 3);
    let mut raw_source = std::fs::File::open(&path).unwrap();
    for copy in &volume.copies {
        assert!(copy.valid());
        assert_eq!(copy.sha256, volume.copies[0].sha256);
        let datums = &copy.dataset.as_ref().unwrap().datums;
        let recovery: Vec<_> = datums
            .iter()
            .filter(|d| {
                d.protector()
                    .is_some_and(|p| p.protection_type_raw == 0x800)
            })
            .collect();
        assert_eq!(recovery.len(), 1);
        let parent = recovery[0];
        let backups: Vec<_> = parent
            .children
            .iter()
            .filter_map(|d| {
                if let Value::RecoveryBackup(b) = &d.value {
                    Some(b)
                } else {
                    None
                }
            })
            .collect();
        assert_eq!(backups.len(), 2);
        assert!(backups
            .iter()
            .any(|b| b.category.raw == 8 && b.status.raw == 2));
        assert!(backups
            .iter()
            .any(|b| b.category.raw == 2 && b.status.raw == 2));
        let hints: Vec<_> = parent
            .children
            .iter()
            .filter_map(|d| {
                if let Value::AccountHint(h) = &d.value {
                    Some((d, h))
                } else {
                    None
                }
            })
            .collect();
        assert_eq!(hints.len(), 1);
        let (datum, hint) = hints[0];
        assert_eq!(hint.category.raw, 2);
        assert!(hint.stored_hint.contains("****"));
        assert!(hint.stored_hint.contains('@'));
        assert_eq!(
            parent.protector().unwrap().account_hint_offsets,
            vec![datum.source_offset]
        );
        // Check directly against source UTF-16, without committing the owner's hint.
        raw_source
            .seek(SeekFrom::Start(datum.source_offset))
            .unwrap();
        let mut raw = vec![0; datum.size];
        raw_source.read_exact(&mut raw).unwrap();
        assert_eq!(hex::encode(&raw), datum.raw_hex);
        assert_eq!(&raw[raw.len() - 2..], &[0, 0]);
        let units: Vec<_> = raw[10..raw.len() - 2]
            .chunks_exact(2)
            .map(|b| u16::from_le_bytes([b[0], b[1]]))
            .collect();
        assert_eq!(String::from_utf16(&units).unwrap(), hint.stored_hint);
    }
    let pe = bdeye_pe::inspect(&std::fs::read(root.join("x64-bootmgfw.efi")).unwrap()).unwrap();
    assert_eq!(pe.machine_raw, 0x8664);
    assert_eq!(pe.cryptographic_validation, "verified");
    assert_eq!(
        pe.signing_generation,
        "Legacy Windows Secure Boot signing CA (2011)"
    );
    assert_eq!(pe.chain_trust, "not_evaluated_offline");
}
