// Copyright (C) 2026 Pascal Gujer, Hands-On Security.
// SPDX-License-Identifier: GPL-3.0-only
// Additional author-attribution term: see LICENSE-NOTICE.md.
use bdeye_bitlocker::{
    backup::*,
    datum::{Datum, Value},
    tpm::{Binding, ReplayStatus},
};
use bdeye_core::Report;
use bdeye_types::Filetime;
use std::fmt::Write;
pub fn banner() -> String {
    format!(
        "       .--------.\n   ----<  o  o  >----\n       '--------'\n         BDEye v{} [{}]\n\nBitLocker evidence, made readable.\nby Hands-On Security | hands-on-security.com\nBased in Switzerland, teaching internationally\n\nUse only on systems and evidence you are authorized to examine.",
        env!("CARGO_PKG_VERSION"),
        bdeye_core::BUILD_ID
    )
}
fn time(t: &Filetime) -> String {
    t.utc
        .map(|v| v.to_string())
        .unwrap_or_else(|| format!("{:?}", t.status))
}
fn available<T: std::fmt::Display>(value: Option<T>) -> String {
    value
        .map(|v| v.to_string())
        .unwrap_or_else(|| "Not available".into())
}
fn human_status(value: impl std::fmt::Display) -> String {
    value.to_string().replace('_', " ")
}
pub fn recovery_password(s: &mut String, indent: &str, password: &str, id: Option<uuid::Uuid>) {
    let _ = writeln!(s, "{indent}RECOVERY PASSWORD  {password}");
    if let Some(id) = id {
        let _ = writeln!(s, "{indent}Recovery key ID   {id}");
    }
}
pub fn partitions(r: &Report, expert: bool) -> String {
    let mut s = format!("PARTITIONS | {}\n", r.source.identifier);
    for w in &r.warnings {
        let _ = writeln!(s, "  WARNING: {w}");
    }
    let Some(table) = &r.partition_table else {
        s.push_str("  No partition table found\n");
        return s;
    };
    let _ = writeln!(
        s,
        "  Scheme: {} | {} partitions",
        table.scheme,
        table.partitions.len()
    );
    for p in &table.partitions {
        let bitlocker = r.volumes.iter().any(|v| v.offset == p.start);
        let type_and_name = match p.name.as_deref().filter(|name| !name.is_empty()) {
            Some(name) => format!("{} | {name}", p.type_name),
            None => p.type_name.clone(),
        };
        let _ = writeln!(
            s,
            "\n  Partition {}{}\n    {}\n    Start: 0x{:x} | Size: {}",
            p.number,
            if bitlocker { " | BITLOCKER" } else { "" },
            type_and_name,
            p.start,
            human_size(p.size)
        );
        for w in &p.warnings {
            let _ = writeln!(s, "    WARNING: {w}");
        }
    }
    for w in &table.warnings {
        let _ = writeln!(s, "  WARNING: {w}");
    }
    if expert {
        let _ = writeln!(
            s,
            "\n  Sector size: {} ({})",
            table.sector_size, table.sector_size_basis
        );
    }
    s
}
pub fn report(r: &Report, expert: bool) -> String {
    let mut s = format!("INSPECT | {}\n", r.source.identifier);
    for w in &r.warnings {
        let _ = writeln!(s, "  WARNING: {w}");
    }
    if expert {
        let _ = writeln!(
            s,
            "Source\n  Kind: {}\n  Size: {} bytes\n  Logical sector: {}\n  Physical sector: {}",
            r.source.kind,
            r.source.size,
            available(r.source.logical_sector_size),
            available(r.source.physical_sector_size)
        );
    }
    for w in &r.source.warnings {
        let _ = writeln!(s, "  WARNING: {w}");
    }
    if let Some(m) = &r.source.model {
        let _ = writeln!(s, "  Model: {m}");
    }
    if let Some(v) = &r.source.serial {
        let _ = writeln!(s, "  Serial: {v}");
    }
    if let Some(t) = &r.partition_table {
        let _ = writeln!(s, "\nPartitions ({})", t.scheme);
        if expert {
            let _ = writeln!(s, "  Sector {}: {}", t.sector_size, t.sector_size_basis);
        }
        for p in &t.partitions {
            let _ = writeln!(
                s,
                "  {}  start {}  size {} bytes  {}  {}",
                p.number,
                p.start,
                p.size,
                p.type_name,
                format_args!(
                    "{}{}",
                    p.name.as_deref().unwrap_or(""),
                    if r.volumes.iter().any(|v| v.offset == p.start) {
                        " [BitLocker detected]"
                    } else {
                        ""
                    }
                )
            );
            for w in &p.warnings {
                let _ = writeln!(s, "    WARNING: {w}");
            }
        }
    }
    if r.volumes.is_empty() {
        s.push_str("\nBitLocker: No recognized volumes found\n");
    }
    for v in &r.volumes {
        let _ = writeln!(
            s,
            "\nBITLOCKER VOLUME | offset 0x{:x}{}",
            v.offset,
            v.partition
                .as_ref()
                .map(|p| format!(" | partition {}", p.number))
                .unwrap_or_default()
        );
        if let Some(e) = &v.error {
            let _ = writeln!(s, "  ERROR: {e}");
        }
        if let Some(a) = &v.analysis {
            if !a.clear_key_findings.is_empty() {
                s.push_str(
                    "\n  !!! CRITICAL: CLEAR KEY PRESENT IN CAPTURED BITLOCKER METADATA !!!\n",
                );
                s.push_str("  The unprotected clear key can unlock this volume when its VMK and FVEK authenticate.\n");
                for finding in &a.clear_key_findings {
                    let matching: Vec<_> = a
                        .clear_key_findings
                        .iter()
                        .filter(|other| {
                            a.copies
                                .iter()
                                .find(|c| c.number == other.copy_number)
                                .map(|c| &c.sha256)
                                == a.copies
                                    .iter()
                                    .find(|c| c.number == finding.copy_number)
                                    .map(|c| &c.sha256)
                                && other.protector_id == finding.protector_id
                        })
                        .collect();
                    if !expert
                        && matching
                            .first()
                            .is_some_and(|first| first.copy_number != finding.copy_number)
                    {
                        continue;
                    }
                    let copy_sha = a
                        .copies
                        .iter()
                        .find(|c| c.number == finding.copy_number)
                        .map(|c| &c.sha256);
                    let copy_numbers: Vec<_> = a
                        .copies
                        .iter()
                        .filter(|c| Some(&c.sha256) == copy_sha)
                        .map(|c| c.number.to_string())
                        .collect();
                    let copy_label = copy_numbers.join(", ");
                    let _ = writeln!(
                        s,
                        "\n  Metadata {}: {}",
                        if expert {
                            format!("copy {}", finding.copy_number)
                        } else if copy_numbers.len() > 1 {
                            format!("copies {copy_label}")
                        } else {
                            format!("copy {}", finding.copy_number)
                        },
                        if finding.status == "offline_access_confirmed" {
                            "OFFLINE ACCESS CONFIRMED"
                        } else {
                            "clear key detected; access unverified"
                        }
                    );
                    if expert {
                        let _ = writeln!(s, "    Clear-key protector ID: {}", finding.protector_id);
                    }
                    if let Some(clear_key) = &finding.clear_key_hex {
                        if expert
                            || !a.clear_key_findings.iter().any(|prior| {
                                prior.copy_number < finding.copy_number
                                    && prior.clear_key_hex.as_ref() == Some(clear_key)
                            })
                        {
                            let _ = writeln!(s, "    Clear key: {clear_key}");
                        }
                    }
                    if let Some(vmk) = &finding.vmk_hex {
                        if expert
                            || !a.clear_key_findings.iter().any(|prior| {
                                prior.copy_number < finding.copy_number
                                    && prior.vmk_hex.as_ref() == Some(vmk)
                            })
                        {
                            let _ = writeln!(s, "    VMK: {vmk}");
                        }
                    }
                    for fvek in &finding.fveks {
                        let _ = writeln!(
                            s,
                            "    FVEK (algorithm 0x{:04x}): {}",
                            fvek.algorithm_raw, fvek.key_hex
                        );
                        if expert {
                            let _ = writeln!(s, "      Source: 0x{:x}", fvek.source_offset);
                        }
                    }
                    for recovered in &finding.recovery_passwords {
                        if !expert
                            && a.clear_key_findings.iter().any(|prior| {
                                prior.copy_number < finding.copy_number
                                    && prior.recovery_passwords.iter().any(|v| {
                                        v.password == recovered.password
                                            && v.protector_id == recovered.protector_id
                                    })
                            })
                        {
                            continue;
                        }
                        recovery_password(
                            &mut s,
                            "    ",
                            &recovered.password,
                            recovered.protector_id,
                        );
                    }
                    if expert
                        || !a.clear_key_findings.iter().any(|prior| {
                            prior.copy_number < finding.copy_number
                                && prior.remaining_reboots == finding.remaining_reboots
                        })
                    {
                        let _ = writeln!(
                            s,
                            "    Reboots until automatic protection resumes (captured): {}",
                            finding
                                .remaining_reboots
                                .map(|n| n.to_string())
                                .unwrap_or_else(|| "unknown".into())
                        );
                    }
                    if expert {
                        let _ = writeln!(s, "      {}", finding.remaining_reboots_note);
                    }
                    for warning in &finding.warnings {
                        let _ = writeln!(s, "    WARNING: {warning}");
                    }
                }
            }
            if expert {
                let _ = writeln!(
                    s,
                    "  Volume header: {}",
                    serde_json::to_string_pretty(&a.header).unwrap_or_default()
                );
            }
            for d in &a.eow {
                let _ = writeln!(
                    s,
                    "  Used-space-only descriptor at 0x{:x}: {}",
                    d.source_offset,
                    d.error.as_deref().unwrap_or("parsed")
                );
                if expert {
                    let _ = writeln!(s, "{}", serde_json::to_string_pretty(d).unwrap_or_default());
                }
            }
            let valid = a.copies.iter().filter(|c| c.valid()).count();
            let _ = writeln!(
                s,
                "  Metadata copies: {valid}/{} structurally parsed and CRC-valid",
                a.copies.len()
            );
            if expert && a.all_copies_identical {
                let offsets = a
                    .copies
                    .iter()
                    .map(|c| format!("copy {} at 0x{:x}", c.number, c.source_offset))
                    .collect::<Vec<_>>()
                    .join(", ");
                let _ = writeln!(s, "  Byte-identical locations: {offsets}");
            }
            if expert {
                for c in a.logical_copies() {
                    if a.all_copies_identical {
                        let _ = writeln!(
                            s,
                            "    Shared copy: {} bytes, structural {}, CRC {}\n      SHA-256: {}",
                            c.captured_size,
                            c.structurally_valid,
                            match c.crc32_valid {
                                Some(true) => "valid",
                                Some(false) => "INVALID",
                                None => "not checked",
                            },
                            c.sha256
                        );
                    } else {
                        let _=writeln!(s,"    Copy {}: offset 0x{:x}, {} bytes, structural {}, CRC {}\n      SHA-256: {}",c.number,c.source_offset,c.captured_size,c.structurally_valid,match c.crc32_valid { Some(true) => "valid", Some(false) => "INVALID", None => "not checked" },c.sha256);
                    }
                    for e in &c.errors {
                        let _ = writeln!(s, "      ERROR: {e}");
                    }
                    for w in &c.warnings {
                        let _ = writeln!(s, "      WARNING: {w}");
                    }
                }
            }
            for w in &a.warnings {
                let _ = writeln!(s, "  {w}");
            }
            for c in a.logical_copies() {
                if !expert
                    && a.copies
                        .iter()
                        .any(|prior| prior.number < c.number && prior.sha256 == c.sha256)
                {
                    continue;
                }
                let same_numbers: Vec<_> = a
                    .copies
                    .iter()
                    .filter(|other| other.sha256 == c.sha256)
                    .map(|other| other.number.to_string())
                    .collect();
                let _ = writeln!(
                    s,
                    "\n  Metadata {}{}",
                    if same_numbers.len() > 1 {
                        format!("copies {}", same_numbers.join(", "))
                    } else {
                        format!("copy {}", c.number)
                    },
                    if expert && a.all_copies_identical {
                        " (logical view)"
                    } else {
                        ""
                    }
                );
                if let Some(h) = &c.header {
                    let _ = writeln!(
                        s,
                        "    Volume state: {} → {}",
                        h.current_state, h.next_state
                    );
                    if expert {
                        let _ = writeln!(s, "    Information version: {}", h.version);
                    }
                }
                if expert {
                    let _ = writeln!(
                        s,
                        "    Information header: {}",
                        serde_json::to_string(&c.header).unwrap_or_default()
                    );
                    let _ = writeln!(s, "    Complete copy bytes: {}", c.raw_hex);
                    if let Some(p) = &c.validation_padding {
                        let _=writeln!(s,"    Validation zero padding: source 0x{:x}, metadata +0x{:x}, {} bytes\n      Raw: {}",p.source_offset,p.metadata_offset,p.size,p.raw_hex);
                    }
                    for d in &c.validation_datums {
                        tree(&mut s, d, 2);
                    }
                }
                if let Some(d) = &c.dataset {
                    let _ = writeln!(
                        s,
                        "    Volume ID: {}\n    Encryption: {} (0x{:04x})",
                        d.volume_id, d.encryption, d.encryption_raw
                    );
                    if expert {
                        let _ = writeln!(
                            s,
                            "    Metadata dataset version: {}\n    FVE metadata created: {}",
                            d.version,
                            time(&d.created)
                        );
                    }
                    if expert {
                        let mut fields = serde_json::to_value(d).unwrap_or_default();
                        if let Some(m) = fields.as_object_mut() {
                            m.remove("datums");
                            m.remove("protectors");
                            m.remove("tpm_bindings");
                        }
                        let _ = writeln!(
                            s,
                            "    Dataset header: {}",
                            serde_json::to_string_pretty(&fields).unwrap_or_default()
                        );
                        for n in &d.datums {
                            tree(&mut s, n, 2);
                            for binding in d
                                .tpm_bindings
                                .iter()
                                .filter(|b| b.protector_source_offset == n.source_offset)
                            {
                                tpm_binding(&mut s, binding, "      ");
                            }
                        }
                    } else {
                        for n in &d.datums {
                            if n.protector().is_some() {
                                protector(&mut s, n, &d.tpm_bindings);
                            }
                        }
                    }
                }
            }
        }
    }
    if expert {
        for v in &r.volumes {
            if let Some(a) = &v.analysis {
                for diff in &a.differences {
                    if !diff.byte_identical {
                        let _=writeln!(s,"\nDifferences between copies {} and {} (neither selected as authoritative):",diff.left_copy,diff.right_copy);
                        for f in &diff.field_differences {
                            let _ = writeln!(s, "  {}: {} -> {}", f.path, f.left, f.right);
                        }
                    }
                }
            }
        }
    }
    for b in &r.boot_managers {
        let _ = writeln!(
            s,
            "\nBoot Manager: {} (partition {})",
            b.path,
            available(b.partition_number)
        );
        if let Some(p) = &b.analysis {
            s.push_str(&pe(p, expert));
        }
        if let Some(e) = &b.error {
            let _ = writeln!(s, "  Unavailable: {e}");
        }
    }
    if let Some(t) = &r.current_host_tpm {
        s.push_str(&tpm(t, expert));
    }
    s
}
fn selected_pcrs(indices: &[u8]) -> String {
    indices
        .iter()
        .map(|index| match index {
            7 => "7 (Secure Boot state)".to_string(),
            11 => "11 (BitLocker access control)".to_string(),
            _ => index.to_string(),
        })
        .collect::<Vec<_>>()
        .join(", ")
}
fn protector(s: &mut String, n: &Datum, bindings: &[Binding]) {
    if let Value::Protector {
        id,
        modified,
        protection_type,
        ..
    } = &n.value
    {
        let _ = writeln!(s, "\n    {protection_type}\n      Protector ID: {id}");
        if modified.raw != 0 {
            let _ = writeln!(s, "      Modified: {}", time(modified));
        }
        let linked: Vec<_> = bindings
            .iter()
            .filter(|b| b.protector_source_offset == n.source_offset)
            .collect();
        if linked.len() == 1 && linked[0].pcr_selection_status == "decoded" {
            let _ = writeln!(
                s,
                "      TPM platform validation PCRs: {}",
                selected_pcrs(&linked[0].pcr_indices)
            );
        } else if linked.len() > 1 {
            let _ = writeln!(
                s,
                "      TPM platform validation bindings: {}",
                linked.len()
            );
            for (index, binding) in linked.iter().enumerate() {
                let selected = if binding.pcr_selection_status == "decoded" {
                    selected_pcrs(&binding.pcr_indices)
                } else {
                    "unavailable".into()
                };
                let _ = writeln!(s, "        Binding {} PCRs: {selected}", index + 1);
            }
        } else if linked.is_empty() {
            for c in n.children.iter().filter(|c| c.type_raw == 6) {
                if let Value::TpmEncoded { pcr_indices, .. } = &c.value {
                    let _ = writeln!(
                        s,
                        "      TPM platform validation PCRs: {}",
                        selected_pcrs(pcr_indices)
                    );
                }
            }
        }
        let associated = n.protector().unwrap();
        for c in &n.children {
            if associated.backup_record_offsets.contains(&c.source_offset) {
                if let Value::RecoveryBackup(b) = &c.value {
                    backup(s, b, "      ");
                    let hints: Vec<_> = n
                        .children
                        .iter()
                        .filter_map(|h| {
                            if let Value::AccountHint(v) = &h.value {
                                if v.category.raw == b.category.raw {
                                    Some(v)
                                } else {
                                    None
                                }
                            } else {
                                None
                            }
                        })
                        .collect();
                    if b.category.raw == 2 && hints.is_empty() {
                        // Absence is represented in the structured record; keep the summary concise.
                    }
                }
            }
            if associated.account_hint_offsets.contains(&c.source_offset) {
                if let Value::AccountHint(h) = &c.value {
                    let _ = writeln!(
                        s,
                        "      Stored account hint ({}; 0x{:04x}): {}",
                        h.category.label(),
                        h.category.raw,
                        h.stored_hint
                    );
                }
            }
            if let Some(e) = &c.parse_error {
                let _ = writeln!(s, "      {} parse error: {e}", c.name);
            }
            for w in &c.warnings {
                let _ = writeln!(s, "      WARNING: {w}");
            }
        }
    }
}
fn tpm_binding(s: &mut String, b: &Binding, p: &str) {
    let e = &b.extension;
    let _ = writeln!(s, "{p}TPM binding: expected PCR values at seal time");
    let format = match b.format.as_str() {
        "encoded_blob_info_v1" => "0x0022 encoded blob info V1",
        _ => "0x0006 encoded key + 0x001e extension",
    };
    let _ = writeln!(s, "{p}  Record format: {format}");
    let _ = writeln!(
        s,
        "{p}  Hash bank: {} (0x{:04x})",
        e.hash_algorithm, e.hash_algorithm_raw
    );
    let _ = writeln!(
        s,
        "{p}  Sealed: {}\n{p}  Creation scenario: {}",
        time(&e.seal_time),
        e.creation_scenario_raw
    );
    let _ = writeln!(
        s,
        "{p}  Binding ID: {}{}",
        e.binding_id,
        if e.binding_id_is_placeholder {
            " (Windows placeholder)"
        } else {
            ""
        }
    );
    let _ = writeln!(
        s,
        "{p}  Stored PCR event chain (PCR-info): {} ({})",
        e.pcr_info_id, b.pcr_info_status
    );
    if b.expected_pcr_values.is_empty() {
        let _ = writeln!(
            s,
            "{p}  Expected PCR values: {}",
            if b.pcr_selection_status == "decoded" && b.pcr_indices.is_empty() {
                "no PCRs selected"
            } else {
                "unavailable"
            }
        );
    }
    for value in &b.expected_pcr_values {
        let _ = writeln!(
            s,
            "{p}  PCR {} expected: {}",
            value.pcr_index, value.expected_digest_hex
        );
        let status = match value.replay.status {
            ReplayStatus::Match => "MATCH",
            ReplayStatus::Mismatch => "MISMATCH",
            ReplayStatus::Unavailable => "unavailable",
        };
        let _ = writeln!(s, "{p}    Measurement replay from zero: {status}");
        if let Some(reason) = &value.replay.reason {
            let _ = writeln!(s, "{p}      {reason}");
        }
        if value.replay.status != ReplayStatus::Unavailable || !value.events.is_empty() {
            let chain = value
                .events
                .iter()
                .map(|event| {
                    event.label.clone().unwrap_or_else(|| {
                        format!(
                            "event {} (0x{:08x})",
                            event.event_index, event.event_type_raw
                        )
                    })
                })
                .collect::<Vec<_>>()
                .join(" → ");
            let _ = writeln!(
                s,
                "{p}    Measurements ({}): {}",
                value.events.len(),
                if chain.is_empty() { "none" } else { &chain }
            );
        }
        if value.replay.status == ReplayStatus::Mismatch {
            if let Some(digest) = &value.replay.computed_digest_hex {
                let _ = writeln!(s, "{p}    Replayed value: {digest}");
            }
        }
    }
    for warning in &b.warnings {
        let _ = writeln!(s, "{p}  WARNING: {warning}");
    }
}
fn backup(s: &mut String, b: &RecoveryBackup, p: &str) {
    let state = if b.status.recorded_success {
        "recorded success"
    } else if b.status.attempt_request_marker {
        "recorded attempt"
    } else {
        "status unknown"
    };
    let _ = writeln!(s, "{p}Recovery backup: {} ({state})", b.category.label());
}
fn tree(s: &mut String, d: &Datum, depth: usize) {
    let p = "  ".repeat(depth);
    let _ = writeln!(
        s,
        "{p}{} [{}], role 0x{:04x}, flags 0x{:04x}, size {}\n{p}  source 0x{:x}, metadata +0x{:x}",
        d.name, d.type_hex, d.role_raw, d.flags_raw, d.size, d.source_offset, d.metadata_offset
    );
    let _ = writeln!(
        s,
        "{p}  Role: {}; partition offset: {}",
        d.role,
        d.partition_offset
            .map(|o| format!("0x{o:x}"))
            .unwrap_or_else(|| "unavailable".into())
    );
    if let Value::TpmEncoded { pcr_indices, .. } = &d.value {
        let _ = writeln!(s, "{p}  TPM platform validation PCRs: {pcr_indices:?}");
    }
    if let Ok(value) = serde_json::to_string_pretty(&d.value) {
        for line in value.lines() {
            let _ = writeln!(s, "{p}  {line}");
        }
    }
    let _ = writeln!(s, "{p}  Raw: {}", d.raw_hex);
    if let Some(e) = &d.parse_error {
        let _ = writeln!(s, "{p}  ERROR: {e}");
    }
    for w in &d.warnings {
        let _ = writeln!(s, "{p}  WARNING: {w}");
    }
    for c in &d.children {
        tree(s, c, depth + 1);
    }
}
pub fn pe(r: &bdeye_pe::PeReport, expert: bool) -> String {
    let mut s = format!(
        "  Signature: {}\n  Chain trust: {}\n  Signing identity: {}\n  SHA-256: {}\n  Basis: {}\n",
        human_status(&r.cryptographic_validation),
        human_status(&r.chain_trust),
        r.signing_generation,
        r.sha256,
        r.classification_basis
    );
    if expert {
        let _ = writeln!(
            s,
            "  Size: {} bytes\n  Embedded signature present: {}",
            r.file_size, r.embedded_signature_present
        );
    }
    for sig in &r.signatures {
        for signer in &sig.signers {
            let v = &signer.verification;
            let _=writeln!(s,"  Signer: {}\n    PE digest: {}\n    Signed-content digest: {}\n    Signature: {}\n    Chain: {}",v.signer_subject.as_deref().unwrap_or("unresolved"),human_status(&v.pe_digest.status),human_status(&v.content_digest.status),human_status(&v.signature.status),human_status(&v.chain_status));
        }
        if expert {
            for c in &sig.certificates {
                let _=writeln!(s,"  Embedded certificate\n    Subject: {}\n    Issuer: {}\n    SHA-256: {}\n    Validity: {} – {}",c.subject,c.issuer,c.sha256,c.not_before,c.not_after);
            }
        }
        if expert {
            let _ = writeln!(
                s,
                "  Complete signature structure: {}",
                serde_json::to_string_pretty(sig).unwrap_or_default()
            );
        }
        for w in &sig.warnings {
            let _ = writeln!(s, "  WARNING: {w}");
        }
    }
    for w in &r.warnings {
        let _ = writeln!(s, "  WARNING: {w}");
    }
    s
}

pub fn tpm(r: &bdeye_platform::TpmReport, expert: bool) -> String {
    let mut text=format!("\n{}\n  Platform: {}\n  Status: {}\n  Specification: {}\n  Manufacturer: {}\n  Classification: {}\n  Confidence: {}\n",r.scope,r.platform,human_status(&r.status),r.specification.as_deref().unwrap_or("Unavailable"),r.manufacturer.as_deref().unwrap_or("Unavailable"),r.classification,r.confidence);
    if expert {
        let _ = writeln!(text, "  Firmware raw words: {:08x?}", r.firmware_raw);
    }
    for w in &r.warnings {
        let _ = writeln!(text, "  {w}");
    }
    if expert {
        for e in &r.classification_evidence {
            let _ = writeln!(text, "  Basis: {e}");
        }
        for o in &r.observations {
            let _ = writeln!(text, "  {} / {}: {}", o.source, o.field, o.raw);
        }
    }
    text
}
fn human_size(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["bytes", "KiB", "MiB", "GiB", "TiB"];
    let mut value = bytes as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{bytes} bytes")
    } else {
        format!("{value:.1} {}", UNITS[unit])
    }
}
/// Windows STORAGE_BUS_TYPE.
fn bus_name(raw: u32) -> String {
    match raw {
        1 => "SCSI",
        2 => "ATAPI",
        3 => "ATA",
        4 => "IEEE 1394",
        6 => "Fibre Channel",
        7 => "USB",
        8 => "RAID",
        9 => "iSCSI",
        10 => "SAS",
        11 => "SATA",
        12 => "SD",
        13 => "MMC",
        14 => "Virtual",
        15 => "File-backed virtual",
        16 => "Storage Spaces",
        17 => "NVMe",
        19 => "UFS",
        _ => return format!("type {raw}"),
    }
    .into()
}
pub fn devices(list: &[bdeye_core::DeviceEntry]) -> String {
    let mut s = String::from("DEVICES\n");
    if list.is_empty() {
        s.push_str("  No disks found\n");
    }
    for d in list {
        let _ = writeln!(s, "\n  {}", d.path);
        if let Some(i) = &d.source {
            let _ = writeln!(
                s,
                "    Size: {} ({} bytes); sector {} logical, {} physical",
                human_size(i.size),
                i.size,
                available(i.logical_sector_size),
                available(i.physical_sector_size)
            );
            let details: Vec<String> = [
                i.bus_type_raw.map(|b| format!("Bus: {}", bus_name(b))),
                i.model.as_ref().map(|m| format!("Model: {m}")),
                i.serial.as_ref().map(|v| format!("Serial: {v}")),
            ]
            .into_iter()
            .flatten()
            .collect();
            if !details.is_empty() {
                let _ = writeln!(s, "    {}", details.join("; "));
            }
            for w in &i.warnings {
                let _ = writeln!(s, "    WARNING: {w}");
            }
        }
        if !d.drive_letters.is_empty() {
            let letters: Vec<&str> = d.drive_letters.iter().map(|l| l.letter.as_str()).collect();
            let _ = writeln!(s, "    Drive letters: {}", letters.join(", "));
        }
        if let Some(e) = &d.error {
            let _ = writeln!(s, "    ERROR: {e}");
        }
        let Some(layout) = &d.layout else {
            continue;
        };
        if layout.whole_disk_bitlocker {
            s.push_str(
                "    Whole disk: BitLocker volume, no partition table [BitLocker detected]\n",
            );
        }
        let Some(t) = &layout.partition_table else {
            continue;
        };
        if t.partitions.is_empty() && t.scheme == "none" {
            s.push_str("    Partitions: no partition table found\n");
        } else if t.partitions.is_empty() {
            let _ = writeln!(s, "    Partitions: none found ({})", t.scheme);
        } else {
            let _ = writeln!(
                s,
                "    Partitions ({}, sector {}):",
                t.scheme, t.sector_size
            );
        }
        for w in &t.warnings {
            let _ = writeln!(s, "    WARNING: {w}");
        }
        for p in &t.partitions {
            let mut line = format!(
                "      {:>3}  {:>10}  {}",
                p.number,
                human_size(p.size),
                p.type_name
            );
            if let Some(name) = p.name.as_deref().filter(|n| !n.is_empty()) {
                let _ = write!(line, "  \"{name}\"");
            }
            for l in d.drive_letters.iter().filter(|l| l.offset == p.start) {
                let _ = write!(line, "  {}", l.letter);
            }
            if layout.bitlocker_partitions.contains(&p.number) {
                line.push_str("  [BitLocker detected]");
            }
            let _ = writeln!(s, "{line}");
            for w in &p.warnings {
                let _ = writeln!(s, "        WARNING: {w}");
            }
        }
    }
    if !list.is_empty() {
        s.push_str("\nNext: bdeye partitions <disk>, then bdeye inspect <disk> --partition N\n");
    }
    s
}
