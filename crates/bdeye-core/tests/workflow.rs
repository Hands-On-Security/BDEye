// Copyright (C) 2026 Pascal Gujer, Hands-On Security.
// SPDX-License-Identifier: GPL-3.0-only
// Additional author-attribution term: see LICENSE-NOTICE.md.
use bdeye_core::{device_layout, export, inspect, search, InspectOptions};
use bdeye_io::{FileSource, MemorySource, Source};
const RAW: &[u8] = include_bytes!("../../../testdata/synthetic/partition.raw");
#[test]
fn whole_disks_and_sector_inference() {
    for (data, sector) in [
        (
            include_bytes!("../../../testdata/synthetic/disk-gpt512.dd").as_slice(),
            512,
        ),
        (
            include_bytes!("../../../testdata/synthetic/disk-gpt4096.dd").as_slice(),
            4096,
        ),
    ] {
        let r = inspect(
            &MemorySource::new(data.to_vec()),
            &InspectOptions::default(),
        )
        .unwrap();
        assert_eq!(r.partition_table.as_ref().unwrap().sector_size, sector);
        assert!(r.partition_table.as_ref().unwrap().warnings.is_empty());
        assert_eq!(r.volumes.len(), 1);
        assert_eq!(r.volumes[0].offset, 16 * u64::from(sector));
        assert_eq!(
            r.volumes[0].analysis.as_ref().unwrap().copies[0]
                .dataset
                .as_ref()
                .unwrap()
                .protectors
                .len(),
            3
        );
    }
}
#[test]
fn search_has_paths_and_hints() {
    let r = inspect(&MemorySource::new(RAW.to_vec()), &InspectOptions::default()).unwrap();
    let hits = search(&r, "a****e@e****e.com").unwrap();
    assert_eq!(hits.len(), 1);
    assert!(hits[0].path.contains("children"));
    assert!(search(&r, "0x0015").unwrap().len() >= 3);
    assert!(hits.iter().all(|h| h.source_offset.is_some()
        && h.partition_offset.is_some()
        && h.metadata_offset.is_some()));
    assert!(search(&r, "0x8005")
        .unwrap()
        .iter()
        .any(|h| h.path.ends_with("encryption_raw")));
}
#[test]
fn export_preserves_original_and_refuses_overwrite() {
    let dir = std::env::temp_dir().join(format!("bdeye-export-test-{}", std::process::id()));
    let evidence =
        std::env::temp_dir().join(format!("bdeye-evidence-test-{}.raw", std::process::id()));
    export::create_new(&evidence, RAW).unwrap();
    let source = FileSource::open(&evidence, None).unwrap();
    let r = inspect(&source, &InspectOptions::default()).unwrap();
    export::dump(&r, &dir).unwrap();
    assert!(export::dump(&r, &dir).is_err());
    assert!(export::create_new(&evidence, b"modified").is_err());
    let c = &r.volumes[0].analysis.as_ref().unwrap().copies[0];
    let raw = std::fs::read(dir.join("metadata-copy-1.bin")).unwrap();
    assert_eq!(bdeye_types::sha256(&raw), c.sha256);
    let synthetic = std::fs::read(dir.join("metadata-copy-1.raw")).unwrap();
    assert_eq!(
        &synthetic[65536 + 64..65536 + c.body_size.unwrap()],
        &raw[64..c.body_size.unwrap()]
    );
    assert_ne!(&synthetic[65536..], raw);
    assert_eq!(&synthetic[65536 + 32..65536 + 40], &65536u64.to_le_bytes());
    let derived = inspect(&MemorySource::new(synthetic), &InspectOptions::default()).unwrap();
    assert!(
        derived.volumes[0]
            .analysis
            .as_ref()
            .unwrap()
            .all_copies_identical
    );
    assert_eq!(source.read_vec(0, RAW.len()).unwrap(), RAW);
    let manifest: serde_json::Value =
        serde_json::from_slice(&std::fs::read(dir.join("manifest.json")).unwrap()).unwrap();
    assert_eq!(manifest["artifacts"].as_array().unwrap().len(), 2);
    assert_eq!(
        manifest["report"]["volumes"][0]["analysis"]["physical_copy_locations"]
            .as_array()
            .unwrap()
            .len(),
        3
    );
    assert!(!dir.join("metadata-copy-2.bin").exists());
    std::fs::remove_dir_all(dir).unwrap();
    // Windows keeps the evidence handle open without delete-sharing.
    drop(source);
    std::fs::remove_file(evidence).unwrap();
}
#[test]
fn explicit_partition_and_offset() {
    let d = include_bytes!("../../../testdata/synthetic/disk-gpt512.dd");
    let s = MemorySource::new(d.to_vec());
    assert_eq!(
        inspect(
            &s,
            &InspectOptions {
                partition: Some(1),
                ..Default::default()
            }
        )
        .unwrap()
        .volumes
        .len(),
        1
    );
    assert!(inspect(
        &s,
        &InspectOptions {
            partition: Some(2),
            ..Default::default()
        }
    )
    .is_err());
    assert_eq!(
        inspect(
            &s,
            &InspectOptions {
                offset: Some(8192),
                ..Default::default()
            }
        )
        .unwrap()
        .volumes
        .len(),
        1
    );
}

#[test]
fn vista_locator_export_is_explicit_and_readable() {
    let mut bytes = RAW.to_vec();
    bytes[..3].copy_from_slice(&[0xeb, 0x52, 0x90]);
    bytes[160..176].fill(0);
    bytes[56..64].copy_from_slice(&1u64.to_le_bytes()); // 8 * 512-byte cluster
    let r = inspect(&MemorySource::new(bytes), &InspectOptions::default()).unwrap();
    assert_eq!(
        r.volumes[0].analysis.as_ref().unwrap().header.layout,
        "vista"
    );
    let dir = std::env::temp_dir().join(format!("bdeye-vista-export-{}", std::process::id()));
    export::dump(&r, &dir).unwrap();
    for n in 1..=1 {
        let bytes = std::fs::read(dir.join(format!("metadata-copy-{n}.raw"))).unwrap();
        let reread = inspect(&MemorySource::new(bytes), &InspectOptions::default()).unwrap();
        assert!(reread.volumes[0]
            .analysis
            .as_ref()
            .unwrap()
            .copies
            .iter()
            .all(|c| c.valid()));
    }
    std::fs::remove_dir_all(dir).unwrap();
}
#[test]
fn device_layout_marks_bitlocker_partitions_and_whole_disks() {
    for data in [
        include_bytes!("../../../testdata/synthetic/disk-gpt512.dd").as_slice(),
        include_bytes!("../../../testdata/synthetic/disk-gpt4096.dd").as_slice(),
    ] {
        let l = device_layout(&MemorySource::new(data.to_vec())).unwrap();
        assert!(!l.whole_disk_bitlocker);
        assert_eq!(l.partition_table.unwrap().partitions.len(), 1);
        assert_eq!(l.bitlocker_partitions, vec![1]);
    }
    let l = device_layout(&MemorySource::new(RAW.to_vec())).unwrap();
    assert!(l.whole_disk_bitlocker);
    assert!(l.partition_table.is_none());
    let l = device_layout(&MemorySource::new(vec![0; 64 * 1024])).unwrap();
    assert!(!l.whole_disk_bitlocker);
    assert!(l.partition_table.unwrap().partitions.is_empty());
    assert!(l.bitlocker_partitions.is_empty());
}
