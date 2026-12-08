// Copyright (C) 2026 Pascal Gujer, Hands-On Security.
// SPDX-License-Identifier: GPL-3.0-only
// Additional author-attribution term: see LICENSE-NOTICE.md.
use bdeye_bitlocker::{
    backup::Category,
    datum::{parse_datums, parse_one, Value},
    inspect, parse_volume_header, BlockHeaderExtension, BootExtension,
};
use bdeye_io::MemorySource;
fn backup(cat: u16, status: u16) -> Vec<u8> {
    let mut b = hex::decode("1c0000001500000000e0b8e1f753dd0100e0b8e1f753dd0102000200").unwrap();
    b[24..26].copy_from_slice(&cat.to_le_bytes());
    b[26..28].copy_from_slice(&status.to_le_bytes());
    b
}
fn hint(text: &str, category: u16) -> Vec<u8> {
    let mut b = vec![0; 10];
    b[4] = 0x18;
    b[8..10].copy_from_slice(&category.to_le_bytes());
    for u in text.encode_utf16().chain(Some(0)) {
        b.extend(u.to_le_bytes());
    }
    let n = b.len() as u16;
    b[..2].copy_from_slice(&n.to_le_bytes());
    b
}
fn protector(id: u8, children: &[u8]) -> Vec<u8> {
    let mut b = vec![0; 36];
    b[2] = 2;
    b[4] = 8;
    b[8] = id;
    b[35] = 8;
    b.extend(children);
    let n = b.len() as u16;
    b[..2].copy_from_slice(&n.to_le_bytes());
    b
}
fn image() -> Vec<u8> {
    let mut d = vec![0; 16384];
    d[..3].copy_from_slice(&[0xeb, 0x58, 0x90]);
    d[3..11].copy_from_slice(b"-FVE-FS-");
    d[11..13].copy_from_slice(&512u16.to_le_bytes());
    d[160..176].copy_from_slice(
        &uuid::Uuid::parse_str("4967d63b-2e29-4ad8-8399-f6a339e3d001")
            .unwrap()
            .to_bytes_le(),
    );
    d[510..512].copy_from_slice(&[0x55, 0xaa]);
    let mut child = backup(2, 2);
    child.extend(hint("a****e@e****e.com", 2));
    let mut ds = protector(1, &child);
    ds.extend(protector(2, &backup(16, 2)));
    let body_len = (64 + 48 + ds.len()).div_ceil(16) * 16;
    let mut m = vec![0; body_len + 8];
    m[..8].copy_from_slice(b"-FVE-FS-");
    m[8..10].copy_from_slice(&((body_len / 16) as u16).to_le_bytes());
    m[10] = 2;
    for (i, off) in [4096u64, 8192, 12288].into_iter().enumerate() {
        d[176 + i * 8..184 + i * 8].copy_from_slice(&off.to_le_bytes());
        m[32 + i * 8..40 + i * 8].copy_from_slice(&off.to_le_bytes());
    }
    let dataset_len = (48 + ds.len()) as u32;
    m[64..68].copy_from_slice(&dataset_len.to_le_bytes());
    m[68] = 1;
    m[72] = 48;
    m[76..80].copy_from_slice(&dataset_len.to_le_bytes());
    m[100..102].copy_from_slice(&0x8005u16.to_le_bytes());
    m[104..112].copy_from_slice(&0x01dd53f7e1b8e000u64.to_le_bytes());
    m[112..112 + ds.len()].copy_from_slice(&ds);
    let crc = crc32fast::hash(&m[..body_len]);
    m[body_len..body_len + 2].copy_from_slice(&8u16.to_le_bytes());
    m[body_len + 2] = 1;
    m[body_len + 4..].copy_from_slice(&crc.to_le_bytes());
    for off in [4096, 8192, 12288] {
        d[off..off + m.len()].copy_from_slice(&m);
    }
    d
}
#[test]
fn report_exact_backup_vector() {
    let n = parse_one(&backup(2, 2)).unwrap();
    assert!(n.parse_error.is_none());
    if let Value::RecoveryBackup(b) = n.value {
        assert_eq!(b.category.interpreted, Category::PersonalMicrosoftAccount);
        assert!(b.status.recorded_success);
        assert_eq!(
            b.record_created.utc.unwrap().to_rfc3339(),
            "2026-10-04T12:00:00+00:00"
        );
    } else {
        panic!("wrong type")
    }
}
#[test]
fn categories_and_unknowns() {
    for (cat, expected) in [
        (1, Category::ActiveDirectory),
        (2, Category::PersonalMicrosoftAccount),
        (4, Category::MicrosoftEntraId),
        (8, Category::SavedToFile),
        (16, Category::Printed),
        (64, Category::Unknown),
    ] {
        if let Value::RecoveryBackup(b) = parse_one(&backup(cat, 0x43)).unwrap().value {
            assert_eq!(b.category.interpreted, expected);
            assert!(b.status.attempt_request_marker);
            assert!(b.status.recorded_success);
            assert_eq!(b.status.unknown_bits, 0x40);
        } else {
            panic!()
        }
    }
    let n = parse_one(&backup(0x1a, 0)).unwrap();
    assert!(!n.warnings.is_empty());
}
#[test]
fn zero_success_time() {
    let mut b = backup(2, 1);
    b[16..24].fill(0);
    let n = parse_one(&b).unwrap();
    if let Value::RecoveryBackup(v) = n.value {
        assert!(v.recorded_success_time.utc.is_none());
    } else {
        panic!()
    };
    b[26] = 2;
    assert!(!parse_one(&b).unwrap().warnings.is_empty());
}
#[test]
fn hint_vectors() {
    for s in ["a****e@e****e.com", "", "é****人@例****子.com"] {
        let b = hint(s, 2);
        if s.starts_with('a') {
            assert_eq!(b.len(), 46);
        }
        match parse_one(&b).unwrap().value {
            Value::AccountHint(h) => assert_eq!(h.stored_hint, s),
            _ => panic!(),
        }
    }
}
#[test]
fn malformed_hints() {
    for mut b in [hint("x", 2), hint("x", 2)] {
        b.pop();
        let len = b.len() as u16;
        b[..2].copy_from_slice(&len.to_le_bytes());
        assert!(parse_one(&b).unwrap().parse_error.is_some());
    }
    let mut b = hint("x", 2);
    b[10..12].copy_from_slice(&0xd800u16.to_le_bytes());
    assert!(parse_one(&b).unwrap().parse_error.is_some());
    let b = hint("a\0b", 2);
    assert!(parse_one(&b).unwrap().parse_error.is_some());
}
#[test]
fn truncated_backup_and_trailing_bytes() {
    for len in 0..28 {
        let mut b = backup(2, 2);
        b.truncate(len);
        if len >= 2 {
            b[..2].copy_from_slice(&(len as u16).to_le_bytes());
        }
        if len >= 8 {
            assert!(parse_one(&b).unwrap().parse_error.is_some());
        } else {
            assert!(parse_one(&b).is_err());
        }
    }
    let mut b = backup(2, 2);
    b.extend([0xaa, 0xbb]);
    b[0] = 30;
    if let Value::RecoveryBackup(v) = parse_one(&b).unwrap().value {
        assert_eq!(v.trailing_hex, "aabb");
    } else {
        panic!()
    }
}
#[test]
fn protector_association_not_proximity() {
    let mut children = vec![8, 0, 0, 0, 0x99, 0, 0, 0];
    children.extend(backup(2, 2));
    children.extend(hint("a****e@e****e.com", 2));
    let mut bytes = protector(1, &children);
    bytes.extend(protector(2, &backup(8, 2)));
    let ds = parse_datums(&bytes, 1000, 112);
    let a = ds[0].protector().unwrap();
    let b = ds[1].protector().unwrap();
    assert_ne!(a.id, b.id);
    assert_eq!(a.backup_record_offsets, vec![1044]);
    assert_eq!(a.account_hint_offsets.len(), 1);
    assert_eq!(b.account_hint_offsets.len(), 0);
    assert_eq!(b.backup_record_offsets.len(), 1);
    assert_eq!(ds[0].children[0].raw_hex, "0800000099000000");
}
#[test]
fn copies_and_divergence() {
    let data = image();
    let v = inspect(&MemorySource::new(data.clone()), 100).unwrap();
    assert!(v.all_copies_identical);
    assert!(v.copies.iter().all(|c| c.valid()));
    assert_eq!(v.copies[2].source_offset, 12388);
    assert_eq!(v.copies[0].dataset.as_ref().unwrap().protectors.len(), 2);
    assert!(matches!(
        v.copies[0].header.as_ref().unwrap().extension,
        BlockHeaderExtension::Modern {
            volume_header_sectors: 0,
            ..
        }
    ));
    let mut d = data;
    d[8192 + 120] ^= 1;
    let v = inspect(&MemorySource::new(d), 0).unwrap();
    assert!(!v.all_copies_identical);
    assert_eq!(v.copies[1].crc32_valid, Some(false));
    assert_eq!(v.logical_copy_numbers, vec![1, 2, 3]);
}
#[test]
fn one_bad_copy_does_not_hide_others() {
    let mut d = image();
    d[8192..8200].fill(0);
    let v = inspect(&MemorySource::new(d), 0).unwrap();
    assert!(v.copies[0].valid());
    assert!(!v.copies[1].valid());
    assert!(v.copies[2].valid());
    assert_eq!(v.copies[1].captured_size, 64);
}
#[test]
fn truncated_and_recursive_inputs() {
    for n in 0..512 {
        let _ = parse_volume_header(&vec![0; n], 0);
        let _ = parse_datums(&vec![0xff; n], 0, 0);
    }
    let mut b = vec![8, 0, 0, 0, 0x99, 0, 0, 0];
    for _ in 0..20 {
        b = protector(1, &b);
    }
    let d = parse_one(&b).unwrap();
    assert!(d.has_error());
}

#[test]
fn boot_record_offsets_for_three_layouts() {
    let mut modern = image()[..512].to_vec();
    modern[0..3].copy_from_slice(&[0xeb, 0x58, 0x90]);
    modern[13] = 8;
    modern[14..16].copy_from_slice(&3u16.to_le_bytes());
    modern[28..32].copy_from_slice(&0x11223344u32.to_le_bytes());
    modern[36..40].copy_from_slice(&0x55667788u32.to_le_bytes());
    modern[67..71].copy_from_slice(&0x99aabbccu32.to_le_bytes());
    modern[71..82].copy_from_slice(b"NO NAME    ");
    modern[82..90].copy_from_slice(b"FAT32   ");
    let parsed = parse_volume_header(&modern, 0x1000).unwrap();
    assert_eq!(
        parsed.boot_record.bios_parameter_block.sectors_per_cluster,
        8
    );
    assert_eq!(parsed.boot_record.bios_parameter_block.reserved_sectors, 3);
    assert_eq!(
        parsed.boot_record.bios_parameter_block.hidden_sectors,
        0x11223344
    );
    match parsed.boot_record.extension {
        BootExtension::FatStyle {
            sectors_per_fat_32,
            volume_serial,
            volume_label,
            filesystem_name,
            boot_code_prefix_hex,
            boot_code_suffix_hex,
            ..
        } => {
            assert_eq!(sectors_per_fat_32, 0x55667788);
            assert_eq!(volume_serial, 0x99aabbcc);
            assert_eq!(volume_label, "NO NAME");
            assert_eq!(filesystem_name, "FAT32");
            assert_eq!(boot_code_prefix_hex.len(), 70 * 2);
            assert_eq!(boot_code_suffix_hex.len(), 310 * 2);
        }
        _ => panic!("modern layout"),
    }

    let mut to_go = modern.clone();
    to_go[3..11].copy_from_slice(b"MSWIN4.1");
    to_go[424..440].copy_from_slice(
        &uuid::Uuid::parse_str("4967d63b-2e29-4ad8-8399-f6a339e3d001")
            .unwrap()
            .to_bytes_le(),
    );
    to_go[440..448].copy_from_slice(&4096u64.to_le_bytes());
    let parsed = parse_volume_header(&to_go, 0).unwrap();
    assert_eq!(parsed.layout, "to_go");
    assert_eq!(parsed.metadata_offsets[0], 4096);
    match parsed.boot_record.extension {
        BootExtension::FatStyle {
            boot_code_prefix_hex,
            boot_code_suffix_hex,
            ..
        } => {
            assert_eq!(boot_code_prefix_hex.len(), 334 * 2);
            assert_eq!(boot_code_suffix_hex.len(), 46 * 2);
        }
        _ => panic!("to-go layout"),
    }

    let mut vista = modern;
    vista[0..3].copy_from_slice(&[0xeb, 0x52, 0x90]);
    vista[160..176].fill(0);
    vista[40..48].copy_from_slice(&0x123456789abcdef0u64.to_le_bytes());
    vista[48..56].copy_from_slice(&17u64.to_le_bytes());
    vista[56..64].copy_from_slice(&25u64.to_le_bytes());
    vista[72..80].copy_from_slice(&0xabcdef0123456789u64.to_le_bytes());
    let parsed = parse_volume_header(&vista, 0).unwrap();
    assert_eq!(parsed.layout, "vista");
    assert_eq!(parsed.metadata_offsets, vec![25 * 8 * 512]);
    match parsed.boot_record.extension {
        BootExtension::Vista {
            total_sectors_64,
            mft_cluster,
            first_metadata_cluster,
            volume_serial,
            boot_code_hex,
            ..
        } => {
            assert_eq!(total_sectors_64, 0x123456789abcdef0);
            assert_eq!(mft_cluster, 17);
            assert_eq!(first_metadata_cluster, 25);
            assert_eq!(volume_serial, 0xabcdef0123456789);
            assert_eq!(boot_code_hex.len(), 426 * 2);
        }
        _ => panic!("vista layout"),
    }
}

#[test]
fn windows_datum_descriptors_and_new_record_fields() {
    let mut guid = vec![0; 24];
    guid[0] = 24;
    guid[4] = 0x17;
    guid[8..24].copy_from_slice(&uuid::Uuid::nil().to_bytes_le());
    assert!(matches!(
        parse_one(&guid).unwrap().value,
        Value::Guid { .. }
    ));
    guid.pop();
    guid[0] = 23;
    assert!(parse_one(&guid).unwrap().parse_error.is_some());

    let mut record = vec![0; 87];
    record[0] = 87;
    record[4] = 0x19;
    record[8..10].copy_from_slice(&1u16.to_le_bytes());
    record[10..12].copy_from_slice(&3u16.to_le_bytes());
    record[44..50].copy_from_slice(&[b'A', 0, b'B', 0, 0, 0]);
    record[84..].copy_from_slice(b"abc");
    match parse_one(&record).unwrap().value {
        Value::GenericDataRecord {
            version_raw,
            declared_data_length,
            label,
            data_hex,
            ..
        } => {
            assert_eq!(version_raw, 1);
            assert_eq!(declared_data_length, 3);
            assert_eq!(label, "AB");
            assert_eq!(data_hex, "616263");
        }
        _ => panic!("generic data record"),
    }
    record[8] = 2;
    assert!(matches!(
        parse_one(&record).unwrap().value,
        Value::UnsupportedVersion { version_raw: 2, .. }
    ));

    let mut tpm = vec![0; 60];
    tpm[0] = 60;
    tpm[4] = 0x22;
    tpm[8] = 1;
    let pcr_info_id = uuid::Uuid::from_u128(0x1234);
    tpm[40..56].copy_from_slice(&pcr_info_id.to_bytes_le());
    tpm[56..60].copy_from_slice(&((1u32 << 7) | (1u32 << 11)).to_le_bytes());
    match parse_one(&tpm).unwrap().value {
        Value::TpmEncodedBlobInfo {
            pcr_indices,
            pcr_info_id: linked,
            ..
        } => {
            assert_eq!(pcr_indices, [7, 11]);
            assert_eq!(linked, pcr_info_id);
        }
        _ => panic!("TPM encoded blob info"),
    }
    tpm[8] = 2;
    assert!(matches!(
        parse_one(&tpm).unwrap().value,
        Value::UnsupportedVersion { version_raw: 2, .. }
    ));

    let mut provision = vec![0; 40];
    provision[0] = 40;
    provision[4] = 0x23;
    provision[8] = 1;
    provision[12..16].copy_from_slice(&0x10203040u32.to_le_bytes());
    provision[16..24].copy_from_slice(&0x01dd53f7e1b8e000u64.to_le_bytes());
    let profile_id = uuid::Uuid::parse_str("12345678-1234-5678-9abc-def012345678").unwrap();
    provision[24..40].copy_from_slice(&profile_id.to_bytes_le());
    let parsed = parse_one(&provision).unwrap();
    assert!(matches!(
        &parsed.value,
        Value::ProvisioningInfo {
            reserved_at_10_raw: 0,
            scenario_raw: 0x10203040,
            created_at,
            default_pcr_profile_id,
            ..
        } if created_at.raw == 0x01dd53f7e1b8e000 && *default_pcr_profile_id == profile_id
    ));
    let json = serde_json::to_value(&parsed.value).unwrap();
    assert_eq!(json["created_at"]["status"], "decoded");
    assert_eq!(json["default_pcr_profile_id"], profile_id.to_string());
    assert!(json.get("field_at_12_raw").is_none());

    let mut unseal = vec![0; 29];
    unseal[0] = 29;
    unseal[4] = 0x20;
    unseal[8] = 1;
    unseal[19..21].copy_from_slice(&0x000bu16.to_le_bytes());
    unseal[21..25].copy_from_slice(&(1u32 << 7).to_le_bytes());
    unseal[25..29].copy_from_slice(&(1u32 << 11).to_le_bytes());
    match parse_one(&unseal).unwrap().value {
        Value::PcrUnsealInfo {
            all_final_pcr_values_indices,
            all_pcr_data_indices,
            ..
        } => {
            assert_eq!(all_final_pcr_values_indices, [7]);
            assert_eq!(all_pcr_data_indices, [11]);
        }
        _ => panic!("PCR unseal info"),
    }

    let mut mismatch = vec![0; 104];
    mismatch[0..2].copy_from_slice(&104u16.to_le_bytes());
    mismatch[4] = 0x1f;
    mismatch[8] = 1;
    mismatch[66..70].copy_from_slice(&((1u32 << 7) | (1u32 << 11)).to_le_bytes());
    mismatch[86..88].copy_from_slice(&0x000bu16.to_le_bytes());
    mismatch[88..90].copy_from_slice(&0x0004u16.to_le_bytes());
    mismatch[94..96].copy_from_slice(&3u16.to_le_bytes());
    match parse_one(&mismatch).unwrap().value {
        Value::MismatchedBindingInfo {
            pcr_indices,
            expected_algorithm_raw,
            observed_algorithm_raw,
            mismatched_event_index,
            ..
        } => {
            assert_eq!(pcr_indices, [7, 11]);
            assert_eq!(expected_algorithm_raw, 0x000b);
            assert_eq!(observed_algorithm_raw, 0x0004);
            assert_eq!(mismatched_event_index, 3);
        }
        _ => panic!("mismatched binding info"),
    }

    let mut hardware = vec![0; 58];
    hardware[0] = 58;
    hardware[2] = 0x26;
    hardware[4] = 0x21;
    hardware[8] = 1;
    hardware[10..14].copy_from_slice(&1u32.to_le_bytes());
    hardware[14..16].copy_from_slice(&44u16.to_le_bytes());
    hardware[16..18].copy_from_slice(&0x27u16.to_le_bytes());
    hardware[18..20].copy_from_slice(&1u16.to_le_bytes());
    hardware[22..24].copy_from_slice(&0x8004u16.to_le_bytes());
    let parsed = parse_one(&hardware).unwrap();
    assert!(matches!(
        parsed.value,
        Value::HardwareFvek {
            record_mode_raw: 1,
            ..
        }
    ));
    assert!(matches!(
        &parsed.children[0].value,
        Value::Key { algorithm, .. } if algorithm.raw == 0x8004
    ));
}
#[test]
fn optional_malformed_child_keeps_siblings() {
    let mut b = vec![8, 0, 0, 0, 0x15, 0, 0, 0];
    b.extend(backup(16, 2));
    let p = parse_one(&protector(1, &b)).unwrap();
    assert!(p.children[0].parse_error.is_some());
    assert!(matches!(p.children[1].value, Value::RecoveryBackup(_)));
}
#[test]
fn future_category_hint() {
    let d = parse_one(&hint("unknown", 64)).unwrap();
    if let Value::AccountHint(h) = d.value {
        assert_eq!(h.category.raw, 64);
    } else {
        panic!()
    }
}
#[test]
fn deterministic_parser_mutations() {
    let fixture = image();
    let mut state = 0x12345678u32;
    for _ in 0..1000 {
        let mut b = fixture.clone();
        for _ in 0..4 {
            state = state.wrapping_mul(1664525).wrapping_add(1013904223);
            let at = state as usize % b.len();
            b[at] ^= (state >> 24) as u8;
        }
        let _ = inspect(&MemorySource::new(b), 0);
    }
}

#[test]
fn extended_typed_records_and_offsets() {
    fn record(t: u16, p: &[u8]) -> Vec<u8> {
        let mut b = vec![];
        b.extend(((8 + p.len()) as u16).to_le_bytes());
        b.extend([0, 0]);
        b.extend(t.to_le_bytes());
        b.extend([1, 0]);
        b.extend(p);
        b
    }
    let key = parse_one(&record(1, &[3, 32, 84, 128, 0xaa])).unwrap();
    if let Value::Key { algorithm, .. } = key.value {
        assert_eq!(algorithm.raw, 0x2003);
        assert!(algorithm.enhanced_pin && algorithm.enhanced_crypto && algorithm.pbkdf2);
        assert_eq!(algorithm.unknown_flag_bits, 0x8000);
    } else {
        panic!()
    }
    let tpm = parse_one(&record(6, &[0x81, 0, 0, 0, 1, 2])).unwrap();
    if let Value::TpmEncoded {
        pcr_indices,
        sealed_blob_hex,
        ..
    } = tpm.value
    {
        assert_eq!(pcr_indices, vec![0, 7]);
        assert_eq!(sealed_blob_hex, "0102");
    } else {
        panic!()
    }
    let mut validation = vec![0; 40];
    validation[4..8].copy_from_slice(&0x12000002u32.to_le_bytes());
    assert!(matches!(
        parse_one(&record(7, &validation)).unwrap().value,
        Value::Validation { .. }
    ));
    assert!(parse_one(&record(7, &validation[..39]))
        .unwrap()
        .parse_error
        .is_some());
    let mut update = vec![0; 36];
    update.extend(record(0x14, &9u64.to_le_bytes()));
    let d = parse_one(&record(10, &update)).unwrap();
    assert_eq!(d.children.len(), 1);
    assert!(matches!(
        d.children[0].value,
        Value::Simple {
            value_raw: 9,
            width_bits: 64,
            ..
        }
    ));
    assert!(matches!(
        parse_one(&record(11, &[0; 44])).unwrap().value,
        Value::ErrorLog { .. }
    ));
    let mut area = vec![0; 52];
    area[16..18].copy_from_slice(&3u16.to_le_bytes());
    area[18..20].copy_from_slice(&36u16.to_le_bytes());
    area[44..48].copy_from_slice(&512u32.to_le_bytes());
    area[48..52].copy_from_slice(&4096u32.to_le_bytes());
    if let Value::AreaDescriptors {
        extension: Some(e), ..
    } = parse_one(&record(15, &area)).unwrap().value
    {
        assert_eq!(e.physical_sector_size, 4096);
    } else {
        panic!()
    }
    let v = inspect(&MemorySource::new(image()), 1000).unwrap();
    let n = &v.copies[0].dataset.as_ref().unwrap().datums[0];
    assert_eq!(n.partition_offset, Some(n.source_offset - 1000));
    assert_eq!(n.role, "Volume Master Key");
}

#[test]
fn structured_copy_comparison_preserves_ambiguity() {
    let data = include_bytes!("../../../testdata/synthetic/divergent.raw");
    let volume = bdeye_bitlocker::inspect(&bdeye_io::MemorySource::new(data.to_vec()), 0).unwrap();
    assert_eq!(volume.logical_copy_numbers, vec![1, 2, 3]);
    let ab = &volume.differences[0];
    assert_eq!((ab.left_copy, ab.right_copy), (1, 2));
    assert!(!ab.byte_identical);
    assert!(ab.field_differences.iter().any(|d| d.path.contains("id")));
    assert!(volume.differences.iter().any(|d| d.left_copy == 1
        && d.right_copy == 3
        && d.byte_identical
        && d.field_differences.is_empty()));
}

#[test]
fn validation_allocation_padding_is_preserved_without_accepting_nonzero_damage() {
    let mut data = image();
    let body = usize::from(u16::from_le_bytes([data[4104], data[4105]])) * 16;
    for offset in [4096, 8192, 12288] {
        let start = offset + body;
        data[start..start + 2].copy_from_slice(&128u16.to_le_bytes());
        data[start + 2..start + 4].copy_from_slice(&2u16.to_le_bytes());
        // A complete 80-byte encrypted validation datum, including trailing zero
        // ciphertext. Padding starts only after its declared boundary.
        data[start + 8..start + 88].fill(0);
        data[start + 8..start + 16].copy_from_slice(&[80, 0, 0, 0, 5, 0, 1, 0]);
    }
    let v = inspect(&MemorySource::new(data.clone()), 100).unwrap();
    assert!(v.copies.iter().all(|c| c.valid()));
    let c = &v.copies[0];
    assert_eq!(c.validation_datums.len(), 1);
    assert_eq!(c.validation_datums[0].size, 80);
    let p = c.validation_padding.as_ref().unwrap();
    assert_eq!(p.size, 40);
    assert_eq!(p.source_offset, 100 + 4096 + body as u64 + 88);
    assert_eq!(p.raw_hex, "00".repeat(40));
    assert_eq!(c.captured_size, body + 128);
    data[4096 + body + 127] = 1;
    let bad = inspect(&MemorySource::new(data), 0).unwrap();
    assert!(!bad.copies[0].valid());
    assert!(bad.copies[0].validation_padding.is_none());
    assert!(bad.copies[0]
        .validation_datums
        .last()
        .unwrap()
        .parse_error
        .is_some());
    assert!(bad.copies[1].valid());
}
