// Copyright (C) 2026 Pascal Gujer, Hands-On Security.
// SPDX-License-Identifier: GPL-3.0-only
// Additional author-attribution term: see LICENSE-NOTICE.md.
use bdeye_bitlocker::{
    datum::{parse_one, Datum, Value},
    parse_dataset,
    tpm::{bindings, Binding, ReplayStatus, PLACEHOLDER_ID},
};

fn datums(name: &str) -> Vec<Datum> {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../testdata/synthetic")
        .join(name);
    let bytes = std::fs::read(path).unwrap();
    parse_dataset(&bytes[4160..], 4160).unwrap().datums
}
fn sample() -> Vec<Datum> {
    datums("tpm-binding.raw")
}
fn binding(ds: &[Datum]) -> Binding {
    let mut bs = bindings(ds);
    assert_eq!(bs.len(), 1);
    bs.remove(0)
}
fn array_mut(ds: &mut [Datum]) -> &mut String {
    let Value::AllPurposeArray { payload_hex } = &mut ds[1].children[1].children[0].value else {
        panic!()
    };
    payload_hex
}
fn no_replay(b: &Binding) {
    assert!(!b.expected_pcr_values.is_empty());
    assert!(b
        .expected_pcr_values
        .iter()
        .all(|p| p.replay.status == ReplayStatus::Unavailable));
    assert!(!b.warnings.is_empty());
}

#[test]
fn decodes_and_replays_independent_python_sha256_and_sha1_vectors() {
    for (name, alg, expected) in [
        (
            "tpm-binding.raw",
            11,
            "6945caf7cae70765d07f23955f51fb56435b476c97982082d93ae6d37105105a",
        ),
        (
            "tpm-sha1.raw",
            4,
            "d37a4db5252bb230072b8cf5a9f19759e39992d8",
        ),
    ] {
        let ds = datums(name);
        let b = binding(&ds);
        assert!(b.warnings.is_empty(), "{:?}", b.warnings);
        assert_eq!(b.extension.version_raw, 1);
        assert_eq!(b.extension.binding_id, PLACEHOLDER_ID);
        assert!(b.extension.binding_id_is_placeholder);
        assert_eq!(b.extension.hash_algorithm_raw, alg);
        assert_eq!(b.extension.creation_scenario_raw, 1);
        assert_eq!(
            b.extension.seal_time.utc.unwrap().to_rfc3339(),
            "2026-10-04T12:00:00+00:00"
        );
        assert_eq!(b.pcr_indices, [7, 11]);
        assert_eq!(b.pcr_info_status, "linked");
        assert_eq!(b.pcr_info_source_offset, Some(ds[0].source_offset));
        assert_eq!(
            b.sealed_blob_source_offset,
            Some(ds[1].children[0].source_offset)
        );
        let pcr = &b.expected_pcr_values[0];
        assert_eq!(pcr.expected_digest_hex, expected);
        assert_eq!(pcr.replay.computed_digest_hex.as_deref(), Some(expected));
        assert_eq!(pcr.replay.status, ReplayStatus::Match);
        assert_eq!(pcr.events.len(), 7);
        assert_eq!(pcr.events[0].label.as_deref(), Some("SecureBoot"));
        assert_eq!(
            pcr.events[6].label.as_deref(),
            Some("OSLoaderAuthoritySignature")
        );
        assert_eq!(
            pcr.events[0].source_offset,
            ds[0].children[0].children[0].source_offset
        );
        let zero = &b.expected_pcr_values[1];
        assert!(zero.events.is_empty());
        assert_eq!(zero.replay.status, ReplayStatus::Match);
        assert_eq!(zero.expected_digest_hex, "0".repeat(expected.len()));
    }
}

#[test]
fn resolves_additional_encoded_blob_info_with_its_own_pcr_link() {
    let ds = datums("tpm-multiple-bindings.raw");
    let found = bindings(&ds);
    assert_eq!(found.len(), 2);
    assert_eq!(found[0].format, "encoded_key_with_extension");
    assert_eq!(found[1].format, "encoded_blob_info_v1");
    assert_eq!(found[0].pcr_indices, [7, 11]);
    assert_eq!(found[1].pcr_indices, [11]);
    assert_eq!(found[1].pcr_info_status, "linked");
    assert_eq!(found[1].pcr_info_source_offset, Some(ds[1].source_offset));
    assert_eq!(
        found[1].sealed_blob_source_offset,
        Some(ds[2].children[2].children[1].source_offset)
    );
    assert_eq!(found[1].extension.binding_id, uuid::Uuid::from_u128(0x5678));
    assert_eq!(
        found[1].extension.pcr_info_id,
        uuid::Uuid::from_u128(0x9abc)
    );
    assert_eq!(found[1].extension.hash_algorithm_raw, 11);
    assert_eq!(
        found[1].extension.seal_time.utc.unwrap().to_rfc3339(),
        "2026-10-04T12:00:00+00:00"
    );
    assert_eq!(found[1].expected_pcr_values.len(), 1);
    assert_eq!(found[1].expected_pcr_values[0].pcr_index, 11);
    assert_eq!(
        found[1].expected_pcr_values[0].replay.status,
        ReplayStatus::Match
    );
    assert!(found[1].warnings.is_empty(), "{:?}", found[1].warnings);
}

#[test]
fn malformed_additional_binding_does_not_inherit_the_primary_pcr_values() {
    for fault in [
        "link",
        "flag",
        "duplicate_info",
        "sealed_role",
        "extra_child",
        "digest_width",
        "bitmap",
    ] {
        let mut ds = datums("tpm-multiple-bindings.raw");
        match fault {
            "link" => {
                if let Value::PcrInfo { binding_id, .. } = &mut ds[1].value {
                    *binding_id = uuid::Uuid::nil();
                }
            }
            "flag" => ds[1].flags_raw ^= 4,
            "duplicate_info" => ds.push(ds[1].clone()),
            "sealed_role" => ds[2].children[2].children[1].role_raw = 0,
            "extra_child" => {
                let child = ds[2].children[2].children[1].clone();
                ds[2].children[2].children.push(child);
            }
            "digest_width" => {
                let Value::AllPurposeArray { payload_hex } =
                    &mut ds[2].children[2].children[0].value
                else {
                    panic!()
                };
                payload_hex.truncate(16);
            }
            "bitmap" => {
                let Value::TpmEncodedBlobInfo { pcr_bitmap_raw, .. } = &mut ds[2].children[2].value
                else {
                    panic!()
                };
                *pcr_bitmap_raw |= 1 << 24;
            }
            _ => unreachable!(),
        }
        let found = bindings(&ds);
        assert_eq!(found.len(), 2, "{fault}");
        assert_eq!(found[0].pcr_indices, [7, 11], "{fault}");
        let bad_link = ["link", "flag", "duplicate_info"].contains(&fault);
        assert_eq!(found[1].pcr_info_status == "linked", !bad_link, "{fault}");
        if bad_link {
            assert_eq!(found[1].expected_pcr_values.len(), 1);
            assert_eq!(
                found[1].expected_pcr_values[0].replay.status,
                ReplayStatus::Unavailable
            );
        } else {
            assert!(found[1].expected_pcr_values.is_empty(), "{fault}");
        }
        assert!(!found[1].warnings.is_empty(), "{fault}");
    }
}

#[test]
fn missing_info_retains_expected_values_and_cannot_claim_replay() {
    let ds = sample();
    let b = binding(&ds[1..]);
    assert_eq!(b.pcr_info_status, "missing");
    assert_eq!(b.expected_pcr_values.len(), 2);
    no_replay(&b);
}

#[test]
fn validates_reciprocal_id_flag_and_unique_link() {
    for field in ["id", "flag", "duplicate", "role"] {
        let mut ds = sample();
        match field {
            "id" => {
                if let Value::PcrInfo { binding_id, .. } = &mut ds[0].value {
                    *binding_id = uuid::Uuid::nil();
                }
            }
            "flag" => ds[0].flags_raw ^= 4,
            "duplicate" => ds.push(ds[0].clone()),
            "role" => ds[0].role_raw = 0,
            _ => unreachable!(),
        }
        let b = binding(&ds);
        assert_ne!(b.pcr_info_status, "linked");
        no_replay(&b);
    }
}

#[test]
fn preserves_mismatch_instead_of_replacing_expected_value() {
    let mut ds = sample();
    array_mut(&mut ds).replace_range(..2, "ff");
    let b = binding(&ds);
    assert!(b.expected_pcr_values[0]
        .expected_digest_hex
        .starts_with("ff"));
    assert_eq!(
        b.expected_pcr_values[0].replay.status,
        ReplayStatus::Mismatch
    );
    assert_eq!(b.expected_pcr_values[1].replay.status, ReplayStatus::Match);
    assert_eq!(
        b.expected_pcr_values[0]
            .replay
            .computed_digest_hex
            .as_deref(),
        Some("6945caf7cae70765d07f23955f51fb56435b476c97982082d93ae6d37105105a")
    );
    assert!(b.warnings.iter().any(|w| w.contains("does not match")));
}

#[test]
fn malformed_arrays_and_ambiguous_siblings_cannot_assign_digest_indices() {
    for fault in [
        "short",
        "long",
        "role",
        "duplicate_array",
        "duplicate_blob",
        "duplicate_extension",
        "missing_blob",
        "bitmap",
    ] {
        let mut ds = sample();
        match fault {
            "short" => {
                array_mut(&mut ds).truncate(64);
            }
            "long" => array_mut(&mut ds).push_str("00"),
            "role" => ds[1].children[1].children[0].role_raw = 0,
            "duplicate_array" => {
                let child = ds[1].children[1].children[0].clone();
                ds[1].children[1].children.push(child);
            }
            "duplicate_blob" => {
                let child = ds[1].children[0].clone();
                ds[1].children.push(child);
            }
            "duplicate_extension" => {
                let child = ds[1].children[1].clone();
                ds[1].children.push(child);
            }
            "missing_blob" => {
                ds[1].children.remove(0);
            }
            "bitmap" => {
                if let Value::TpmEncoded { pcr_bitmap_raw, .. } = &mut ds[1].children[0].value {
                    *pcr_bitmap_raw |= 1 << 24;
                }
            }
            _ => unreachable!(),
        }
        let bs = bindings(&ds);
        assert!(!bs.is_empty());
        for b in bs {
            assert!(b.expected_pcr_values.is_empty(), "{fault}");
            assert!(!b.warnings.is_empty(), "{fault}");
        }
    }
}

#[test]
fn counts_order_digest_width_and_unknown_event_fields_block_replay() {
    for fault in [
        "pcr_count",
        "pcr_order",
        "event_count",
        "event_order",
        "digest_width",
        "duplicate_digest",
        "unknown_field",
    ] {
        let mut ds = sample();
        match fault {
            "pcr_count" => {
                if let Value::PcrInfo { pcr_count, .. } = &mut ds[0].value {
                    *pcr_count = 3;
                }
            }
            "pcr_order" => ds[0].children.swap(0, 1),
            "event_count" => {
                if let Value::PcrData { event_count, .. } = &mut ds[0].children[0].value {
                    *event_count = 0;
                }
            }
            "event_order" => ds[0].children[0].children.swap(0, 1),
            "digest_width" => {
                if let Value::AllPurposeArray { payload_hex } =
                    &mut ds[0].children[0].children[0].children[1].value
                {
                    payload_hex.truncate(10);
                }
            }
            "duplicate_digest" | "unknown_field" => {
                let mut child = ds[0].children[0].children[0].children[1].clone();
                if fault == "unknown_field" {
                    child.role_raw = 0xffff;
                }
                ds[0].children[0].children[0].children.push(child);
            }
            _ => unreachable!(),
        }
        let b = binding(&ds);
        assert_eq!(
            b.expected_pcr_values[0].replay.status,
            ReplayStatus::Unavailable,
            "{fault}"
        );
        assert!(b.expected_pcr_values[0]
            .replay
            .computed_digest_hex
            .is_none());
    }
}

#[test]
fn future_versions_remain_raw_without_decoding_v1_offsets() {
    let ds = sample();
    for d in [&ds[0], &ds[0].children[0], &ds[1].children[1]] {
        let mut bytes = hex::decode(&d.raw_hex).unwrap();
        bytes[8..10].copy_from_slice(&2u16.to_le_bytes());
        let parsed = parse_one(&bytes).unwrap();
        assert!(matches!(
            parsed.value,
            Value::UnsupportedVersion { version_raw: 2, .. }
        ));
        assert_eq!(parsed.raw_hex, hex::encode(bytes));
        assert!(parsed.children.is_empty());
        assert!(!parsed.warnings.is_empty());
        assert!(!parsed.has_error());
    }
}

#[test]
fn truncated_tpm_headers_and_children_preserve_bytes_and_error() {
    let ds = sample();
    for d in [
        &ds[0],
        &ds[0].children[0],
        &ds[0].children[0].children[0],
        &ds[1].children[1],
    ] {
        let full = hex::decode(&d.raw_hex).unwrap();
        for end in 8..full.len() {
            let mut short = full[..end].to_vec();
            short[..2].copy_from_slice(&(end as u16).to_le_bytes());
            let parsed = parse_one(&short).unwrap();
            assert_eq!(parsed.raw_hex, hex::encode(&short));
            // Cutting precisely between children is structurally parseable;
            // counts/array-length validation in bindings handles those cuts.
            if end
                < match d.type_raw {
                    0x1d => 52,
                    0x1e => 56,
                    _ => 14,
                }
            {
                assert!(parsed.has_error());
            }
        }
    }
}

#[test]
fn unknown_hash_bank_retains_array_without_guessing_digest_size() {
    let mut ds = sample();
    let Value::TpmBindingExtension(e) = &mut ds[1].children[1].value else {
        panic!()
    };
    e.hash_algorithm_raw = 0xffff;
    let b = binding(&ds);
    assert!(b.expected_pcr_values.is_empty());
    assert!(b.warnings.iter().any(|w| w.contains("0xffff")));
    assert!(!array_mut(&mut ds).is_empty());
}
