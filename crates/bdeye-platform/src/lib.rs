// Copyright (C) 2026 Pascal Gujer, Hands-On Security.
// SPDX-License-Identifier: GPL-3.0-only
// Additional author-attribution term: see LICENSE-NOTICE.md.
//! Current host observations. These never describe an offline volume's TPM.
use serde::Serialize;
#[derive(Debug, Clone, Serialize)]
pub struct TpmReport {
    pub scope: String,
    pub platform: String,
    pub status: String,
    pub specification: Option<String>,
    pub observations: Vec<Observation>,
    pub classification: String,
    pub confidence: String,
    pub warnings: Vec<String>,
    pub manufacturer: Option<String>,
    pub firmware_raw: Vec<u32>,
    pub classification_evidence: Vec<String>,
}
#[derive(Debug, Clone, Serialize)]
pub struct Observation {
    pub source: String,
    pub field: String,
    pub raw: String,
}
pub fn inspect_tpm() -> TpmReport {
    let mut r = TpmReport {
        scope: "Current Host TPM".into(),
        platform: std::env::consts::OS.into(),
        status: "not_supported".into(),
        specification: None,
        observations: vec![],
        classification: "Unknown".into(),
        confidence: "Not applicable".into(),
        warnings: vec![],
        manufacturer: None,
        firmware_raw: vec![],
        classification_evidence: vec![],
    };
    #[cfg(windows)]
    windows::collect(&mut r);
    #[cfg(target_os = "linux")]
    {
        r.status = "not_implemented".into();
        r.warnings
            .push("Linux TPM collection is not implemented".into());
    }
    #[cfg(target_os = "macos")]
    r.warnings
        .push("Conventional PC TPM inspection is not applicable on macOS".into());
    refine_classification(&mut r);
    r
}
pub mod capability;
#[cfg(windows)]
mod device;
pub mod firmware;
#[cfg(windows)]
mod windows;

fn refine_classification(r: &mut TpmReport) {
    let devices = r
        .observations
        .iter()
        .filter(|o| o.source == "SetupAPI SecurityDevices")
        .map(|o| o.raw.to_lowercase())
        .collect::<Vec<_>>();
    let cpu = r
        .observations
        .iter()
        .find(|o| o.field == "platform_cpu_vendor")
        .map(|o| o.raw.as_str());
    let manufacturer = r.manufacturer.as_deref().unwrap_or("");
    let supported = (manufacturer == "Intel"
        && cpu == Some("GenuineIntel")
        && devices
            .iter()
            .any(|d| d.contains("intel") && d.contains("ptt")))
        || (manufacturer == "AMD"
            && cpu == Some("AuthenticAMD")
            && devices
                .iter()
                .any(|d| d.contains("amd") && d.contains("ftpm")))
        || (manufacturer == "Qualcomm"
            && devices
                .iter()
                .any(|d| d.contains("qualcomm") && d.contains("firmware")));
    if supported && r.specification.as_deref() == Some("2.0") {
        r.confidence = "Medium".into();
        r.classification_evidence.push("Manufacturer, native device description and available CPU-vendor observations corroborate the firmware-TPM hypothesis; firmware configuration was not directly inspected".into());
    }
    if devices.iter().any(|d| d.contains("msft0101")) {
        r.classification_evidence.push("ACPI MSFT0101 identifies a TPM 2.0 interface, not discrete versus firmware implementation".into());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn classification_requires_corroborating_signals() {
        let mut r = TpmReport {
            scope: "Current Host TPM".into(),
            platform: "synthetic".into(),
            status: "present".into(),
            specification: Some("2.0".into()),
            observations: vec![],
            classification: "Likely Intel PTT / firmware TPM".into(),
            confidence: "Low".into(),
            warnings: vec![],
            manufacturer: Some("Intel".into()),
            firmware_raw: vec![],
            classification_evidence: vec![],
        };
        r.observations.push(Observation {
            source: "SetupAPI SecurityDevices".into(),
            field: "hardware_id".into(),
            raw: "ACPI\\MSFT0101".into(),
        });
        refine_classification(&mut r);
        assert_eq!(r.confidence, "Low");
        r.observations.push(Observation {
            source: "CPUID".into(),
            field: "platform_cpu_vendor".into(),
            raw: "GenuineIntel".into(),
        });
        refine_classification(&mut r);
        assert_eq!(r.confidence, "Low");
        r.observations.push(Observation {
            source: "SetupAPI SecurityDevices".into(),
            field: "description".into(),
            raw: "Intel PTT".into(),
        });
        refine_classification(&mut r);
        assert_eq!(r.confidence, "Medium");
        assert!(r
            .classification_evidence
            .iter()
            .any(|e| e.contains("not directly inspected")));
    }
}
