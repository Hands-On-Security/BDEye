// Copyright (C) 2026 Pascal Gujer, Hands-On Security.
// SPDX-License-Identifier: GPL-3.0-only
// Additional author-attribution term: see LICENSE-NOTICE.md.
use std::process::Command;
fn fixture(name: &str) -> String {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../testdata/synthetic")
        .join(name)
        .to_string_lossy()
        .into()
}
fn run(args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_bdeye"))
        .args(args)
        .output()
        .unwrap()
}

#[test]
fn text_commands_show_project_header_and_json_stays_machine_readable() {
    let source = fixture("partition.raw");
    let version_line = format!(
        "BDEye v{} [{}]",
        env!("CARGO_PKG_VERSION"),
        bdeye_core::BUILD_ID
    );
    for args in [
        vec!["inspect", &source],
        vec!["partitions", &source],
        vec!["metadata", "search", &source, "Microsoft"],
    ] {
        let output = run(&args);
        assert!(output.status.success());
        let text = String::from_utf8(output.stdout).unwrap();
        assert!(text.starts_with("       .--------.\n   ----<  o  o  >----\n"));
        assert!(text.contains(&version_line));
        assert!(text.contains("by Hands-On Security | hands-on-security.com\n"));
    }
    let output = run(&["inspect", &source, "--json"]);
    assert!(output.status.success());
    assert!(output.stdout.starts_with(b"{"));
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["build"]["build_id"], bdeye_core::BUILD_ID);
    let help = run(&["--help"]);
    let help = String::from_utf8(help.stdout).unwrap();
    assert!(help.starts_with("       .--------.\n   ----<  o  o  >----\n"));
    assert!(help.contains(&version_line));
    assert!(help.contains(
        "Use only on systems and evidence you are authorized to examine.\n\nUsage: bdeye"
    ));
    let no_args = run(&[]);
    assert_eq!(no_args.status.code(), Some(2));
    assert!(String::from_utf8(no_args.stdout)
        .unwrap()
        .starts_with("       .--------.\n   ----<  o  o  >----\n"));
    let version = run(&["--version"]);
    assert!(String::from_utf8(version.stdout)
        .unwrap()
        .contains(&format!(
            "v{} [{}]",
            env!("CARGO_PKG_VERSION"),
            bdeye_core::BUILD_ID
        )));
}

#[test]
fn tpm_binding_details_are_expert_only_and_remain_in_json_and_search() {
    let source = fixture("tpm-binding.raw");
    let expected = "6945caf7cae70765d07f23955f51fb56435b476c97982082d93ae6d37105105a";
    let output = run(&["inspect", &source]);
    assert!(output.status.success());
    let text = String::from_utf8(output.stdout).unwrap();
    assert_eq!(
        text.matches(
            "TPM platform validation PCRs: 7 (Secure Boot state), 11 (BitLocker access control)"
        )
        .count(),
        1
    );
    assert!(!text.contains("TPM binding: expected PCR values at seal time"));
    assert!(!text.contains(expected));
    assert!(!text.contains("Measurement replay from zero"));
    assert!(!text.contains("Stored PCR event chain"));
    assert!(!text.contains("SecureBoot → PK → KEK"));
    assert!(!text.contains("Current Host TPM"));

    let output = run(&["inspect", &source, "--json"]);
    assert!(output.status.success());
    let json: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    let analysis = &json["volumes"][0]["analysis"];
    assert_eq!(analysis["copies"].as_array().unwrap().len(), 1);
    assert_eq!(
        analysis["physical_copy_locations"]
            .as_array()
            .unwrap()
            .len(),
        3
    );
    let dataset = &analysis["copies"][0]["dataset"];
    let binding = &dataset["tpm_bindings"][0];
    assert_eq!(binding["pcr_indices"], serde_json::json!([7, 11]));
    assert_eq!(
        binding["expected_pcr_values"][0]["expected_digest_hex"],
        expected
    );
    assert_eq!(
        binding["expected_pcr_values"][0]["replay"]["status"],
        "match"
    );
    assert_eq!(
        binding["expected_pcr_values"][0]["events"]
            .as_array()
            .unwrap()
            .len(),
        7
    );
    assert_eq!(dataset["datums"][0]["value"]["kind"], "pcr_info");
    assert_eq!(
        dataset["datums"][1]["children"][1]["value"]["kind"],
        "tpm_binding_extension"
    );

    let output = run(&["inspect", &source, "--expert"]);
    assert!(output.status.success());
    let expert = String::from_utf8(output.stdout).unwrap();
    assert!(expert.contains("TPM binding: expected PCR values at seal time"));
    assert!(expert.contains(expected));
    assert_eq!(
        expert
            .matches("Measurement replay from zero: MATCH")
            .count(),
        2
    );
    assert!(expert.contains("Windows placeholder"));
    assert!(expert.contains("Stored PCR event chain (PCR-info):"));
    assert!(expert
        .contains("SecureBoot → PK → KEK → db → dbx → Separator → OSLoaderAuthoritySignature"));
    assert!(expert.contains("PCR measurement event [0x001b]"));
    assert!(expert.contains("TPM binding extension [0x001e]"));
    assert!(!expert.contains("Unknown datum"));

    let output = run(&["metadata", "search", &source, expected, "--json"]);
    assert!(output.status.success());
    let search: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert!(search["hits"]
        .as_array()
        .unwrap()
        .iter()
        .any(|hit| hit["path"].as_str().unwrap().contains("tpm_bindings")));
}

#[test]
fn additional_tpm_binding_is_visible_in_inspect_expert_and_json() {
    let source = fixture("tpm-multiple-bindings.raw");
    let output = run(&["inspect", &source]);
    assert!(output.status.success());
    let text = String::from_utf8(output.stdout).unwrap();
    assert_eq!(
        text.matches("TPM platform validation bindings: 2").count(),
        1
    );
    assert!(text.contains("Binding 1 PCRs: 7 (Secure Boot state), 11 (BitLocker access control)"));
    assert!(text.contains("Binding 2 PCRs: 11 (BitLocker access control)"));
    assert!(!text.contains("PCR 11 expected:"));

    let output = run(&["inspect", &source, "--json"]);
    assert!(output.status.success());
    let json: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    let analysis = &json["volumes"][0]["analysis"];
    assert_eq!(
        analysis["physical_copy_locations"]
            .as_array()
            .unwrap()
            .len(),
        3
    );
    assert_eq!(analysis["copies"].as_array().unwrap().len(), 1);
    let dataset = &analysis["copies"][0]["dataset"];
    let bindings = dataset["tpm_bindings"].as_array().unwrap();
    assert_eq!(bindings.len(), 2);
    assert_eq!(bindings[1]["format"], "encoded_blob_info_v1");
    assert_eq!(bindings[1]["pcr_indices"], serde_json::json!([11]));
    assert_eq!(bindings[1]["pcr_info_status"], "linked");
    assert_eq!(
        bindings[1]["expected_pcr_values"][0]["replay"]["status"],
        "match"
    );
    assert_eq!(
        dataset["datums"][2]["children"][2]["value"]["pcr_info_id"],
        "00000000-0000-0000-0000-000000009abc"
    );

    let output = run(&["inspect", &source, "--expert"]);
    assert!(output.status.success());
    let expert = String::from_utf8(output.stdout).unwrap();
    assert_eq!(
        expert
            .matches("TPM binding: expected PCR values at seal time")
            .count(),
        2
    );
    assert!(expert.contains("Record format: 0x0022 encoded blob info V1"));
    assert!(expert.contains("TPM encoded blob information [0x0022]"));
}

#[test]
fn tpm_copy_divergence_keeps_saved_values_and_reports_replay_mismatch() {
    let source = fixture("tpm-binding.raw");
    let original = run(&["inspect", &source, "--json"]);
    let json: serde_json::Value = serde_json::from_slice(&original.stdout).unwrap();
    let extension = json["volumes"][0]["analysis"]["copies"][0]["dataset"]["tpm_bindings"][0]
        ["source_offset"]
        .as_u64()
        .unwrap() as usize;
    let mut bytes = std::fs::read(&source).unwrap();
    bytes[extension + 8192 + 64] ^= 1;
    let body = u16::from_le_bytes(bytes[12296..12298].try_into().unwrap()) as usize * 16;
    let crc = crc32fast::hash(&bytes[12288..12288 + body]);
    bytes[12288 + body + 4..12288 + body + 8].copy_from_slice(&crc.to_le_bytes());
    let path =
        std::env::temp_dir().join(format!("bdeye-tpm-divergence-{}.raw", std::process::id()));
    bdeye_core::export::create_new(&path, &bytes).unwrap();
    let output = run(&["inspect", path.to_str().unwrap(), "--json"]);
    // Divergent copies intentionally use the existing evidence-warning exit code.
    assert_eq!(output.status.code(), Some(6));
    let changed: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    let analysis = &changed["volumes"][0]["analysis"];
    assert_eq!(analysis["all_copies_identical"], false);
    let copies = analysis["copies"].as_array().unwrap();
    assert_eq!(copies.len(), 3);
    for (index, copy) in copies.iter().enumerate() {
        assert_eq!(copy["crc32_valid"], true);
        assert_eq!(
            copy["dataset"]["tpm_bindings"][0]["expected_pcr_values"][0]["replay"]["status"],
            if index == 1 { "mismatch" } else { "match" }
        );
    }
    let differences = analysis["differences"][0]["field_differences"]
        .as_array()
        .unwrap();
    assert!(differences
        .iter()
        .any(|d| d["path"].as_str().unwrap().contains("expected_digest_hex")));
    assert!(differences
        .iter()
        .all(|d| !d["path"].as_str().unwrap().contains("source_offset")));
    let text = run(&["inspect", path.to_str().unwrap(), "--expert"]);
    assert!(
        String::from_utf8_lossy(&text.stdout).contains("Measurement replay from zero: MISMATCH")
    );
    assert_eq!(std::fs::read(&path).unwrap(), bytes);
    std::fs::remove_file(path).unwrap();
}
#[test]
fn json_has_no_banner_and_preserves_hint() {
    let p = fixture("disk-gpt4096.dd");
    let o = run(&["inspect", &p, "--json", "--debug"]);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let j: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(j["schema_version"], 3);
    assert_eq!(
        j["volumes"][0]["analysis"]["copies"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    let analysis = &j["volumes"][0]["analysis"];
    assert_eq!(
        analysis["physical_copy_locations"]
            .as_array()
            .unwrap()
            .len(),
        3
    );
    assert!(analysis["all_copies_identical"].as_bool().unwrap());
    assert!(String::from_utf8_lossy(&o.stdout).contains("a****e@e****e.com"));
}
#[test]
fn malformed_copy_returns_evidence_and_failure_code() {
    let p = fixture("malformed-copy.raw");
    let o = run(&["inspect", &p, "--json"]);
    assert_eq!(o.status.code(), Some(6));
    let j: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(
        j["volumes"][0]["analysis"]["copies"][0]["crc32_valid"],
        true
    );
    assert_eq!(
        j["volumes"][0]["analysis"]["copies"][1]["parser_success"],
        false
    );
    assert!(String::from_utf8_lossy(&o.stderr).contains("WARNING"));
}
#[test]
fn search_returns_hierarchical_paths() {
    let p = fixture("partition.raw");
    let o = run(&["metadata", "search", &p, "0x0015", "--json"]);
    assert!(o.status.success());
    let j: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(
        j["hits"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|h| h["path"].as_str().unwrap().ends_with("type_hex"))
            .count(),
        3
    );
    assert!(j["hits"]
        .as_array()
        .unwrap()
        .iter()
        .all(|h| h["source_offset"].is_u64()));
    assert!(j["hits"][0]["path"].as_str().unwrap().contains("children"));
}
#[test]
fn reports_never_overwrite_evidence() {
    let p = fixture("partition.raw");
    let before = std::fs::read(&p).unwrap();
    let o = run(&["inspect", &p, "--report", &p, "--json"]);
    assert_eq!(o.status.code(), Some(8));
    assert_eq!(before, std::fs::read(&p).unwrap());
    serde_json::from_slice::<serde_json::Value>(&o.stdout).unwrap();
}
#[test]
fn help_and_host_scope() {
    for args in [
        vec!["--help"],
        vec!["inspect", "--help"],
        vec!["metadata", "--help"],
        vec!["dump-metadata", "--help"],
        vec!["tpm", "--help"],
        vec!["devices", "--help"],
        vec!["--version"],
    ] {
        assert!(run(&args).status.success());
    }
    // Listing never fails on missing privileges; per-disk errors are reported instead.
    let o = run(&["devices", "--json"]);
    assert!(o.status.success());
    let j: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(j["schema_version"], 1);
    assert!(j["devices"].is_array());
    let o = run(&["tpm", "--json"]);
    assert!(o.status.success());
    let j: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(j["current_host_tpm"]["scope"], "Current Host TPM");
}

#[test]
fn inspect_only_collects_host_tpm_when_requested() {
    let source = fixture("partition.raw");
    let ordinary_text = run(&["inspect", &source]);
    assert!(ordinary_text.status.success());
    assert!(!String::from_utf8_lossy(&ordinary_text.stdout).contains("Current Host TPM"));

    let ordinary = run(&["inspect", &source, "--json"]);
    assert!(ordinary.status.success());
    let ordinary: serde_json::Value = serde_json::from_slice(&ordinary.stdout).unwrap();
    assert!(ordinary["current_host_tpm"].is_null());

    let requested = run(&["inspect", &source, "--host-tpm", "--json"]);
    assert!(requested.status.success());
    let requested: serde_json::Value = serde_json::from_slice(&requested.stdout).unwrap();
    assert_eq!(requested["current_host_tpm"]["scope"], "Current Host TPM");
    assert_eq!(requested["volumes"], ordinary["volumes"]);

    let requested_text = run(&["inspect", &source, "--host-tpm"]);
    assert!(requested_text.status.success());
    assert!(String::from_utf8_lossy(&requested_text.stdout).contains("Current Host TPM"));
}

#[test]
fn malformed_eow_is_reported_without_hiding_valid_fve_copies() {
    let mut bytes = std::fs::read(fixture("partition.raw")).unwrap();
    bytes[160..176].copy_from_slice(&[
        0x3b, 0x4d, 0xa8, 0x92, 0x80, 0xdd, 0x0e, 0x4d, 0x9e, 0x4e, 0xb1, 0xe3, 0x28, 0x4e, 0xae,
        0xd8,
    ]);
    let path = std::env::temp_dir().join(format!("bdeye-eow-cli-{}.raw", std::process::id()));
    bdeye_core::export::create_new(&path, &bytes).unwrap();
    let o = run(&["inspect", path.to_str().unwrap(), "--json"]);
    assert_eq!(o.status.code(), Some(6));
    let j: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
    let a = &j["volumes"][0]["analysis"];
    assert_eq!(a["all_copies_identical"], true);
    assert_eq!(a["eow"].as_array().unwrap().len(), 2);
    assert!(a["eow"][0]["error"].is_string());
    assert_eq!(std::fs::read(&path).unwrap(), bytes);
    std::fs::remove_file(path).unwrap();
}

#[test]
fn keymaterial_recovers_both_directions_and_distinguishes_fveks_by_copy() {
    let source = fixture("keymaterial.raw");
    let expected: serde_json::Value =
        serde_json::from_slice(&std::fs::read(fixture("keymaterial-expected.json")).unwrap())
            .unwrap();
    let before = std::fs::read(&source).unwrap();
    let password = expected["recovery_password"].as_str().unwrap();
    let vmk = expected["vmk_hex"].as_str().unwrap();
    let password_path =
        std::env::temp_dir().join(format!("bdeye-password-{}.txt", std::process::id()));
    std::fs::write(&password_path, format!("{password}\n")).unwrap();
    let forward = run(&[
        "keymaterial",
        "recovery",
        &source,
        "--password-file",
        password_path.to_str().unwrap(),
        "--json",
    ]);
    assert!(
        forward.status.success(),
        "{}",
        String::from_utf8_lossy(&forward.stderr)
    );
    let forward: serde_json::Value = serde_json::from_slice(&forward.stdout).unwrap();
    assert_eq!(forward["build"]["build_id"], bdeye_core::BUILD_ID);
    assert_eq!(forward["attempts"].as_array().unwrap().len(), 3);
    for (index, attempt) in forward["attempts"].as_array().unwrap().iter().enumerate() {
        assert!(attempt["error"].is_null());
        let chain = &attempt["chains"][0];
        assert_eq!(chain["recovery_password"], password);
        assert_eq!(chain["vmk_hex"], vmk);
        assert_eq!(chain["protector_id"], expected["protector_id"]);
        let fvek = if index == 1 {
            &expected["fvek_hex_copy2"]
        } else {
            &expected["fvek_hex"]
        };
        assert_eq!(chain["fveks"][0]["key_hex"], *fvek);
    }
    let report_path =
        std::env::temp_dir().join(format!("bdeye-keymaterial-{}.json", std::process::id()));
    let reverse = run(&[
        "keymaterial",
        "vmk",
        &source,
        "--vmk",
        vmk,
        "--copy",
        "2",
        "--json",
        "--report",
        report_path.to_str().unwrap(),
    ]);
    assert!(
        reverse.status.success(),
        "{}",
        String::from_utf8_lossy(&reverse.stderr)
    );
    let reverse_stdout = reverse.stdout;
    let reverse: serde_json::Value = serde_json::from_slice(&reverse_stdout).unwrap();
    assert_eq!(reverse["attempts"].as_array().unwrap().len(), 1);
    assert_eq!(reverse["attempts"][0]["copy_number"], 2);
    let chain = &reverse["attempts"][0]["chains"][0];
    assert_eq!(chain["recovery_password"], password);
    assert_eq!(chain["vmk_hex"], vmk);
    assert_eq!(chain["fveks"][0]["key_hex"], expected["fvek_hex_copy2"]);
    assert_eq!(
        std::fs::read(&report_path).unwrap(),
        reverse_stdout.strip_suffix(b"\n").unwrap()
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&report_path)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
    }
    std::fs::remove_file(report_path).unwrap();
    std::fs::remove_file(password_path).unwrap();
    assert_eq!(before, std::fs::read(&source).unwrap());
}

#[test]
fn identical_copies_show_keymaterial_once_and_keep_explicit_copy_selection() {
    let mut bytes = std::fs::read(fixture("keymaterial.raw")).unwrap();
    let first = bytes[4096..8200].to_vec();
    bytes[12288..16392].copy_from_slice(&first);
    let path =
        std::env::temp_dir().join(format!("bdeye-identical-keys-{}.raw", std::process::id()));
    std::fs::write(&path, &bytes).unwrap();
    let expected: serde_json::Value =
        serde_json::from_slice(&std::fs::read(fixture("keymaterial-expected.json")).unwrap())
            .unwrap();
    let vmk = expected["vmk_hex"].as_str().unwrap();
    let source = path.to_str().unwrap();

    let text = run(&["keymaterial", "vmk", source, "--vmk", vmk]);
    assert!(
        text.status.success(),
        "{}",
        String::from_utf8_lossy(&text.stderr)
    );
    let text = String::from_utf8(text.stdout).unwrap();
    assert_eq!(text.matches("    VMK  ").count(), 1);
    assert!(text.contains("metadata copies 1, 2, 3"));
    assert_eq!(text.matches("RECOVERY PASSWORD  ").count(), 1);
    assert!(text.contains("Recovery key ID   12345678-1234-5678-9abc-def012345678"));

    let json = run(&["keymaterial", "vmk", source, "--vmk", vmk, "--json"]);
    assert!(json.status.success());
    let report: serde_json::Value = serde_json::from_slice(&json.stdout).unwrap();
    assert_eq!(report["attempts"].as_array().unwrap().len(), 1);
    assert_eq!(
        report["attempts"][0]["physical_copy_locations"]
            .as_array()
            .unwrap()
            .len(),
        3
    );

    let selected = run(&[
        "keymaterial",
        "vmk",
        source,
        "--vmk",
        vmk,
        "--copy",
        "2",
        "--json",
    ]);
    assert!(selected.status.success());
    let selected: serde_json::Value = serde_json::from_slice(&selected.stdout).unwrap();
    assert_eq!(selected["attempts"].as_array().unwrap().len(), 1);
    assert_eq!(selected["attempts"][0]["copy_number"], 2);
    assert_eq!(
        selected["attempts"][0]["physical_copy_locations"]
            .as_array()
            .unwrap()
            .len(),
        1
    );

    let expert = run(&["inspect", source, "--expert"]);
    assert!(expert.status.success());
    let expert = String::from_utf8(expert.stdout).unwrap();
    assert!(expert.contains("Byte-identical locations:"));
    assert_eq!(expert.matches("Complete copy bytes:").count(), 1);
    std::fs::remove_file(path).unwrap();
}

#[test]
fn identical_copies_show_clear_key_alert_once() {
    let mut bytes = std::fs::read(fixture("clear-key.raw")).unwrap();
    let first = bytes[4096..8200].to_vec();
    bytes[12288..16392].copy_from_slice(&first);
    let path =
        std::env::temp_dir().join(format!("bdeye-identical-clear-{}.raw", std::process::id()));
    std::fs::write(&path, &bytes).unwrap();
    let source = path.to_str().unwrap();

    let output = run(&["inspect", source, "--json"]);
    assert!(output.status.success());
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    let analysis = &report["volumes"][0]["analysis"];
    assert_eq!(analysis["copies"].as_array().unwrap().len(), 1);
    assert_eq!(analysis["clear_key_findings"].as_array().unwrap().len(), 1);
    assert_eq!(analysis["differences"].as_array().unwrap().len(), 0);

    let output = run(&["inspect", source]);
    assert!(output.status.success());
    let text = String::from_utf8(output.stdout).unwrap();
    assert_eq!(text.matches("!!! CRITICAL: CLEAR KEY PRESENT").count(), 1);
    assert_eq!(text.matches("    VMK: ").count(), 1);
    assert!(text.contains("Metadata copies 1, 2, 3: OFFLINE ACCESS CONFIRMED"));
    std::fs::remove_file(path).unwrap();
}

#[test]
fn keymaterial_rejects_wrong_credentials_and_invalid_recovery_groups() {
    let source = fixture("keymaterial.raw");
    let expected: serde_json::Value =
        serde_json::from_slice(&std::fs::read(fixture("keymaterial-expected.json")).unwrap())
            .unwrap();
    let vmk = expected["vmk_hex"].as_str().unwrap();
    let mut wrong_vmk = vmk.to_owned();
    wrong_vmk.replace_range(0..2, "ff");
    let out = run(&[
        "keymaterial",
        "vmk",
        &source,
        "--vmk",
        &wrong_vmk,
        "--copy",
        "1",
        "--json",
    ]);
    assert_eq!(out.status.code(), Some(6));
    let report: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert!(report["attempts"][0]["chains"]
        .as_array()
        .unwrap()
        .is_empty());
    assert!(report["attempts"][0]["error"]
        .as_str()
        .unwrap()
        .contains("authenticated"));

    let password = expected["recovery_password"].as_str().unwrap();
    let wrong_password = password.replacen(&password[..6], "000000", 1);
    let out = run(&[
        "keymaterial",
        "recovery",
        &source,
        "--password",
        &wrong_password,
        "--copy",
        "1",
        "--json",
    ]);
    assert_eq!(out.status.code(), Some(6));
    let report: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert!(report["attempts"][0]["chains"]
        .as_array()
        .unwrap()
        .is_empty());

    let invalid = password.replacen(&password[..6], "000001", 1);
    let out = run(&[
        "keymaterial",
        "recovery",
        &source,
        "--password",
        &invalid,
        "--copy",
        "1",
        "--json",
    ]);
    assert_eq!(out.status.code(), Some(2));
    assert!(!String::from_utf8_lossy(&out.stderr).contains(password));
}

#[test]
fn clear_key_alert_displays_authenticated_keys_and_recovery_password() {
    let source = fixture("clear-key.raw");
    let expected: serde_json::Value =
        serde_json::from_slice(&std::fs::read(fixture("keymaterial-expected.json")).unwrap())
            .unwrap();
    let before = std::fs::read(&source).unwrap();
    let report_path =
        std::env::temp_dir().join(format!("bdeye-clear-report-{}.json", std::process::id()));
    let output = run(&[
        "inspect",
        &source,
        "--json",
        "--report",
        report_path.to_str().unwrap(),
    ]);
    // Copy 2 deliberately contains a different FVEK, so ordinary inspection
    // returns the copy-divergence status while retaining the complete report.
    assert_eq!(output.status.code(), Some(6));
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(
        std::fs::read(&report_path).unwrap(),
        output.stdout.strip_suffix(b"\n").unwrap()
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&report_path)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
    }
    std::fs::remove_file(report_path).unwrap();
    let findings = report["volumes"][0]["analysis"]["clear_key_findings"]
        .as_array()
        .unwrap();
    assert_eq!(findings.len(), 3);
    for (index, finding) in findings.iter().enumerate() {
        assert_eq!(finding["status"], "offline_access_confirmed");
        assert_eq!(finding["protector_id"], expected["clear_protector_id"]);
        assert_eq!(finding["clear_key_hex"], expected["clear_key_hex"]);
        assert_eq!(finding["vmk_hex"], expected["vmk_hex"]);
        assert_eq!(
            finding["recovery_passwords"][0]["password"],
            expected["recovery_password"]
        );
        let fvek = if index == 1 {
            &expected["fvek_hex_copy2"]
        } else {
            &expected["fvek_hex"]
        };
        assert_eq!(finding["fveks"][0]["key_hex"], *fvek);
        assert!(finding["remaining_reboots"].is_null());
    }
    assert_eq!(before, std::fs::read(&source).unwrap());

    let mut damaged = before;
    let key_offset = findings[1]["clear_key_source_offset"].as_u64().unwrap() as usize + 12;
    damaged[key_offset] ^= 1;
    let damaged_path =
        std::env::temp_dir().join(format!("bdeye-clear-damaged-{}.raw", std::process::id()));
    std::fs::write(&damaged_path, damaged).unwrap();
    let damaged_output = run(&["inspect", damaged_path.to_str().unwrap(), "--json"]);
    std::fs::remove_file(damaged_path).unwrap();
    let damaged_report: serde_json::Value = serde_json::from_slice(&damaged_output.stdout).unwrap();
    let damaged_finding = &damaged_report["volumes"][0]["analysis"]["clear_key_findings"][1];
    assert_eq!(
        damaged_finding["status"],
        "metadata_copy_invalid_unverified"
    );
    assert!(damaged_finding["vmk_hex"].is_null());
    assert!(damaged_finding["recovery_passwords"]
        .as_array()
        .unwrap()
        .is_empty());

    let text = run(&["inspect", &source]);
    assert_eq!(text.status.code(), Some(6));
    let text = String::from_utf8(text.stdout).unwrap();
    assert!(text.contains("!!! CRITICAL: CLEAR KEY PRESENT"));
    assert!(text.contains("OFFLINE ACCESS CONFIRMED"));
    assert!(text.contains(expected["recovery_password"].as_str().unwrap()));
    assert_eq!(text.matches("RECOVERY PASSWORD  ").count(), 1);
    assert_eq!(text.matches("Recovery key ID   ").count(), 1);
    assert_eq!(text.matches("    Clear key: ").count(), 1);
    assert_eq!(text.matches("    VMK: ").count(), 1);
    assert_eq!(text.matches("    FVEK (algorithm").count(), 2);
    assert!(text.contains("Metadata copies 1, 3"));
    assert!(text.contains("Reboots until automatic protection resumes (captured): unknown"));

    let partitions = run(&["partitions", &fixture("disk-gpt512.dd")]);
    let partitions = String::from_utf8(partitions.stdout).unwrap();
    assert!(partitions.contains("Partition 1 | BITLOCKER"));
    assert!(!partitions.contains("Metadata copy"));

    let no_clear = run(&["inspect", &fixture("keymaterial.raw"), "--json"]);
    let no_clear: serde_json::Value = serde_json::from_slice(&no_clear.stdout).unwrap();
    assert!(no_clear["volumes"][0]["analysis"]["clear_key_findings"]
        .as_array()
        .unwrap()
        .is_empty());

    let clear_128 = run(&["inspect", &fixture("clear-key-128.raw"), "--json"]);
    let clear_128: serde_json::Value = serde_json::from_slice(&clear_128.stdout).unwrap();
    let finding = &clear_128["volumes"][0]["analysis"]["clear_key_findings"][0];
    assert_eq!(finding["status"], "offline_access_confirmed");
    assert_eq!(finding["clear_key_hex"], expected["clear_key_hex_128"]);
    assert_eq!(
        finding["recovery_passwords"][0]["password"],
        expected["recovery_password"]
    );
}

#[test]
fn clear_key_reboot_counter_comes_from_protector_flags() {
    let mut bytes = std::fs::read(fixture("clear-key.raw")).unwrap();
    let copy = 4096usize;
    let body_size = u16::from_le_bytes([bytes[copy + 8], bytes[copy + 9]]) as usize * 16;
    let dataset =
        bdeye_bitlocker::parse_dataset(&bytes[copy + 64..copy + body_size], (copy + 64) as u64)
            .unwrap();
    let protector = dataset
        .datums
        .iter()
        .find(|datum| {
            matches!(
                datum.value,
                bdeye_bitlocker::datum::Value::Protector {
                    protection_type_raw: 0,
                    ..
                }
            )
        })
        .unwrap();
    let flags = protector.source_offset as usize + 6;
    bytes[flags..flags + 2].copy_from_slice(&0x0704u16.to_le_bytes());
    let crc = crc32fast::hash(&bytes[copy..copy + body_size]);
    bytes[copy + body_size + 4..copy + body_size + 8].copy_from_slice(&crc.to_le_bytes());
    let path = std::env::temp_dir().join(format!(
        "bdeye-clear-reboot-counter-{}.raw",
        std::process::id()
    ));
    std::fs::write(&path, &bytes).unwrap();
    let source = path.to_str().unwrap();

    let output = run(&["inspect", source, "--json"]);
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    let finding = report["volumes"][0]["analysis"]["clear_key_findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|finding| finding["copy_number"] == 1)
        .unwrap();
    assert_eq!(finding["status"], "offline_access_confirmed");
    assert_eq!(finding["remaining_reboots"], 7);
    assert!(finding["remaining_reboots_note"]
        .as_str()
        .unwrap()
        .contains("captured value is a snapshot"));

    let output = run(&["inspect", source]);
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(text.contains("Reboots until automatic protection resumes (captured): 7"));
    std::fs::remove_file(path).unwrap();
}
