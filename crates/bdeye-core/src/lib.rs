// Copyright (C) 2026 Pascal Gujer, Hands-On Security.
// SPDX-License-Identifier: GPL-3.0-only
// Additional author-attribution term: see LICENSE-NOTICE.md.
//! Reusable forensic operations and report model, shared by CLI and future GUI.
pub mod export;
use bdeye_bitlocker::Volume;
use bdeye_io::{SliceSource, Source, SourceInfo};
use bdeye_partition::{Partition, Table};
use bdeye_pe::PeReport;
use bdeye_types::{Error, Result};
use serde::Serialize;
pub const LONG_VERSION: &str = concat!(
    "v",
    env!("CARGO_PKG_VERSION"),
    " [",
    env!("BDEYE_BUILD_ID"),
    "]",
    " (",
    env!("BDEYE_TARGET"),
    "; commit ",
    env!("BDEYE_COMMIT"),
    "; dirty ",
    env!("BDEYE_DIRTY"),
    ")"
);
pub const BUILD_ID: &str = env!("BDEYE_BUILD_ID");
#[derive(Debug, Serialize)]
pub struct BuildInfo {
    pub version: &'static str,
    pub build_id: &'static str,
    pub target: &'static str,
    pub git_commit: &'static str,
    pub git_dirty_at_build: &'static str,
    pub source_date_epoch: &'static str,
    pub ewf_enabled: bool,
}
pub fn build_info() -> BuildInfo {
    BuildInfo {
        version: env!("CARGO_PKG_VERSION"),
        build_id: BUILD_ID,
        target: env!("BDEYE_TARGET"),
        git_commit: env!("BDEYE_COMMIT"),
        git_dirty_at_build: env!("BDEYE_DIRTY"),
        source_date_epoch: env!("BDEYE_SOURCE_DATE_EPOCH"),
        ewf_enabled: bdeye_io::ewf_enabled(),
    }
}
#[derive(Debug, Clone, Serialize)]
pub struct VolumeResult {
    pub partition: Option<Partition>,
    pub offset: u64,
    pub size: u64,
    pub analysis: Option<Volume>,
    pub error: Option<String>,
}
#[derive(Debug, Clone, Serialize)]
pub struct BootResult {
    pub partition_number: Option<u32>,
    pub path: String,
    pub analysis: Option<PeReport>,
    pub error: Option<String>,
}
#[derive(Debug, Serialize)]
pub struct Report {
    pub build: BuildInfo,
    pub schema_version: u32,
    pub bdeye_version: String,
    pub generated_utc: chrono::DateTime<chrono::Utc>,
    pub host_os: String,
    pub command_line: Vec<String>,
    pub source: SourceInfo,
    pub partition_table: Option<Table>,
    pub volumes: Vec<VolumeResult>,
    pub boot_managers: Vec<BootResult>,
    pub current_host_tpm: Option<bdeye_platform::TpmReport>,
    pub warnings: Vec<String>,
}
#[derive(Debug, Default)]
pub struct InspectOptions {
    pub partition: Option<u32>,
    pub offset: Option<u64>,
    pub include_boot: bool,
    pub include_host_tpm: bool,
}
pub fn inspect(source: &dyn Source, options: &InspectOptions) -> Result<Report> {
    if options.partition.is_some() && options.offset.is_some() {
        return Err(Error::Input("choose partition or offset, not both".into()));
    }
    let mut r = Report {
        build: build_info(),
        schema_version: 3,
        bdeye_version: env!("CARGO_PKG_VERSION").into(),
        generated_utc: chrono::Utc::now(),
        host_os: std::env::consts::OS.into(),
        command_line: std::env::args().collect(),
        source: source.info().clone(),
        partition_table: None,
        volumes: vec![],
        boot_managers: vec![],
        current_host_tpm: if options.include_host_tpm {
            Some(bdeye_platform::inspect_tpm())
        } else {
            None
        },
        warnings: vec![],
    };
    if let Some(offset) = options.offset {
        if offset >= source.info().size {
            return Err(Error::Input("offset outside source".into()));
        }
        inspect_slice(
            source,
            offset,
            source.info().size - offset,
            None,
            true,
            &mut r,
        )?;
    } else if options.partition.is_none() && bdeye_bitlocker::detect(source)? {
        inspect_slice(source, 0, source.info().size, None, true, &mut r)?;
    } else {
        let table = bdeye_partition::discover(source)?;
        if let Some(n) = options.partition {
            let p = table
                .partitions
                .iter()
                .find(|p| p.number == n)
                .ok_or_else(|| Error::Input(format!("partition {n} not found")))?;
            inspect_slice(source, p.start, p.size, Some(p.clone()), true, &mut r)?;
        } else {
            for p in &table.partitions {
                if let Err(e) =
                    inspect_slice(source, p.start, p.size, Some(p.clone()), false, &mut r)
                {
                    r.warnings.push(format!("partition {}: {e}", p.number));
                }
            }
        }
        if options.include_boot {
            for p in &table.partitions {
                if p.type_id == bdeye_partition::ESP_GUID || p.type_id == "0xef" {
                    r.boot_managers
                        .push(boot(source, p.start, p.size, Some(p.number)));
                }
            }
            if table.partitions.is_empty() {
                r.boot_managers
                    .push(boot(source, 0, source.info().size, None));
            }
        }
        r.partition_table = Some(table);
    }
    Ok(r)
}
fn inspect_slice(
    source: &dyn Source,
    offset: u64,
    size: u64,
    p: Option<Partition>,
    required: bool,
    r: &mut Report,
) -> Result<()> {
    let view = SliceSource::new(source, offset, size)?;
    if !bdeye_bitlocker::detect(&view)? {
        if required {
            return Err(Error::NotBitlocker);
        }
        return Ok(());
    }
    let result = bdeye_bitlocker::inspect(&view, offset);
    let (analysis, error) = match result {
        Ok(v) => (Some(v), None),
        Err(e) => (None, Some(e.to_string())),
    };
    r.volumes.push(VolumeResult {
        partition: p,
        offset,
        size,
        analysis,
        error,
    });
    Ok(())
}
#[derive(Debug, Serialize)]
pub struct DeviceEntry {
    pub path: String,
    pub drive_letters: Vec<bdeye_io::DriveLetter>,
    pub source: Option<SourceInfo>,
    pub layout: Option<DeviceLayout>,
    pub error: Option<String>,
}
#[derive(Debug, Serialize)]
pub struct DeviceLayout {
    /// The disk itself starts with a BitLocker volume header (no partition table).
    pub whole_disk_bitlocker: bool,
    pub partition_table: Option<Table>,
    /// Partitions whose first sector carries a BitLocker signature.
    pub bitlocker_partitions: Vec<u32>,
}
/// Lists whole disks. With `partitions`, also reads each partition table and checks each
/// partition's first sector for a BitLocker signature; no FVE metadata is parsed.
pub fn devices(partitions: bool) -> Vec<DeviceEntry> {
    bdeye_io::list_devices()
        .into_iter()
        .map(|d| {
            let mut entry = DeviceEntry {
                path: d.path,
                drive_letters: d.drive_letters,
                source: None,
                layout: None,
                error: None,
            };
            match bdeye_io::FileSource::open(std::path::Path::new(&entry.path), None) {
                Ok(s) => {
                    if partitions {
                        match device_layout(&s) {
                            Ok(l) => entry.layout = Some(l),
                            Err(e) => entry.error = Some(e.to_string()),
                        }
                    }
                    entry.source = Some(s.info().clone());
                }
                Err(e) => entry.error = Some(e.to_string()),
            }
            entry
        })
        .collect()
}
pub fn device_layout(source: &dyn Source) -> Result<DeviceLayout> {
    if bdeye_bitlocker::detect(source)? {
        return Ok(DeviceLayout {
            whole_disk_bitlocker: true,
            partition_table: None,
            bitlocker_partitions: vec![],
        });
    }
    let mut table = bdeye_partition::discover(source)?;
    let mut bitlocker_partitions = vec![];
    for p in &mut table.partitions {
        match SliceSource::new(source, p.start, p.size).and_then(|v| bdeye_bitlocker::detect(&v)) {
            Ok(true) => bitlocker_partitions.push(p.number),
            Ok(false) => {}
            Err(e) => p
                .warnings
                .push(format!("BitLocker signature check failed: {e}")),
        }
    }
    Ok(DeviceLayout {
        whole_disk_bitlocker: false,
        partition_table: Some(table),
        bitlocker_partitions,
    })
}
pub fn boot(
    source: &dyn Source,
    offset: u64,
    size: u64,
    partition_number: Option<u32>,
) -> BootResult {
    let result = (|| -> Result<PeReport> {
        let view = SliceSource::new(source, offset, size)?;
        let bytes = bdeye_pe::fat::read_boot_manager(&view)?;
        bdeye_pe::inspect(&bytes)
    })();
    let (analysis, error) = match result {
        Ok(p) => (Some(p), None),
        Err(e) => (None, Some(e.to_string())),
    };
    BootResult {
        partition_number,
        path: "EFI\\Microsoft\\Boot\\bootmgfw.efi".into(),
        analysis,
        error,
    }
}
/// Locate candidate EFI system partitions without parsing encrypted volumes.
pub fn boot_candidates(
    source: &dyn Source,
    partition: Option<u32>,
    offset: Option<u64>,
) -> Result<Vec<BootResult>> {
    if partition.is_some() && offset.is_some() {
        return Err(Error::Input("choose partition or offset".into()));
    }
    if let Some(o) = offset {
        if o >= source.info().size {
            return Err(Error::Input("offset outside source".into()));
        }
        return Ok(vec![boot(source, o, source.info().size - o, None)]);
    }
    let table = bdeye_partition::discover(source)?;
    if let Some(n) = partition {
        let p = table
            .partitions
            .iter()
            .find(|p| p.number == n)
            .ok_or_else(|| Error::Input(format!("partition {n} not found")))?;
        return Ok(vec![boot(source, p.start, p.size, Some(n))]);
    }
    if table.partitions.is_empty() {
        return Ok(vec![boot(source, 0, source.info().size, None)]);
    }
    Ok(table
        .partitions
        .iter()
        .filter(|p| p.type_id == bdeye_partition::ESP_GUID || p.type_id == "0xef")
        .map(|p| boot(source, p.start, p.size, Some(p.number)))
        .collect())
}
/// Search the serialized typed result. Paths identify every matching leaf.
#[derive(Debug, Serialize)]
pub struct SearchHit {
    pub path: String,
    pub value: serde_json::Value,
    pub source_offset: Option<u64>,
    pub partition_offset: Option<u64>,
    pub metadata_offset: Option<u64>,
}
pub fn search<T: Serialize>(value: &T, query: &str) -> Result<Vec<SearchHit>> {
    fn visit(
        v: &serde_json::Value,
        path: String,
        q: &str,
        offsets: [Option<u64>; 3],
        out: &mut Vec<SearchHit>,
    ) {
        match v {
            serde_json::Value::Object(map) => {
                let offsets = std::array::from_fn(|i| {
                    map.get(["source_offset", "partition_offset", "metadata_offset"][i])
                        .and_then(|v| v.as_u64())
                        .or(offsets[i])
                });
                for (k, v) in map {
                    visit(v, format!("{path}.{k}"), q, offsets, out)
                }
            }
            serde_json::Value::Array(a) => {
                for (i, v) in a.iter().enumerate() {
                    visit(v, format!("{path}[{i}]"), q, offsets, out)
                }
            }
            _ => {
                let numeric_match = q
                    .strip_prefix("0x")
                    .and_then(|n| u64::from_str_radix(n, 16).ok())
                    .is_some_and(|n| v.as_u64() == Some(n));
                if path.to_lowercase().contains(q)
                    || v.to_string().to_lowercase().contains(q)
                    || numeric_match
                {
                    out.push(SearchHit {
                        source_offset: offsets[0],
                        partition_offset: offsets[1],
                        metadata_offset: offsets[2],
                        path,
                        value: v.clone(),
                    })
                }
            }
        }
    }
    let mut hits = vec![];
    visit(
        &serde_json::to_value(value)?,
        "$".into(),
        &query.to_lowercase(),
        [None; 3],
        &mut hits,
    );
    Ok(hits)
}

/// Search evidence-derived volume structures, excluding the query's own command line.
pub fn search_metadata(report: &Report, query: &str) -> Result<Vec<SearchHit>> {
    search(&serde_json::json!({"volumes":report.volumes}), query)
}
