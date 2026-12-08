// Copyright (C) 2026 Pascal Gujer, Hands-On Security.
// SPDX-License-Identifier: GPL-3.0-only
// Additional author-attribution term: see LICENSE-NOTICE.md.
use bdeye_core::{InspectOptions, Report};
use bdeye_io::{open_source, Source};
use bdeye_types::{Error, Result};
use clap::{Args, CommandFactory, Parser, Subcommand};
use std::{path::PathBuf, process::ExitCode};
mod render;

#[derive(Parser)]
#[command(
    name = "bdeye",
    version = bdeye_core::LONG_VERSION,
    before_help = render::banner(),
    before_long_help = render::banner(),
    help_template = "{before-help}{usage-heading} {usage}\n\n{all-args}{after-help}",
    after_help = "Examples:\n  bdeye devices --partitions\n  bdeye inspect disk.dd --partition 3\n  bdeye keymaterial recovery testdata/synthetic/keymaterial.raw --password 002816-008470-014124-019778-025432-031086-036740-042394\n  bdeye metadata search disk.dd Microsoft\n  bdeye dump-metadata partition.raw --out case-export\n\nReports may contain plaintext key material. JSON has no text banner."
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
    /// Emit a versioned JSON report to stdout.
    #[arg(long, global = true)]
    json: bool,
    /// Write a new JSON report; existing files are never overwritten.
    #[arg(long, global = true)]
    report: Option<PathBuf>,
    /// Expand raw metadata, copy hashes, source offsets and diagnostic detail.
    #[arg(long, global = true)]
    expert: bool,
    /// Write diagnostic details to stderr.
    #[arg(long, global = true)]
    verbose: bool,
    /// Include additional diagnostic context on stderr.
    #[arg(long, global = true)]
    debug: bool,
}
#[derive(Args)]
struct Input {
    /// RAW/DD image, physical disk, or direct partition path.
    source: PathBuf,
    /// Partition number from GPT/MBR (one-based).
    #[arg(long, conflicts_with = "offset")]
    partition: Option<u32>,
    /// Explicit volume start in bytes (decimal or 0x hexadecimal).
    #[arg(long,value_parser=number,conflicts_with="partition")]
    offset: Option<u64>,
    /// Logical sector size for images/unknown devices. GPT can infer 512/4096.
    #[arg(long)]
    sector_size: Option<u32>,
}
fn number(s: &str) -> std::result::Result<u64, String> {
    if let Some(h) = s.strip_prefix("0x") {
        u64::from_str_radix(h, 16)
    } else {
        s.parse()
    }
    .map_err(|e| e.to_string())
}
#[derive(Subcommand)]
enum Command {
    /// List physical disks with size, bus, model, serial and drive letters.
    Devices {
        /// Also list each disk's partitions and mark BitLocker signatures.
        #[arg(long)]
        partitions: bool,
    },
    /// Discover volumes, protectors, TPM binding PCRs, backups and copy consistency.
    Inspect {
        #[command(flatten)]
        input: Input,
        /// Include observations from the CURRENT HOST TPM, not the evidence source.
        #[arg(long)]
        host_tpm: bool,
    },
    /// Enumerate GPT/MBR partitions and inspect their BitLocker signatures.
    Partitions {
        #[command(flatten)]
        input: Input,
    },
    /// Inspect or search the physical metadata hierarchy.
    Metadata {
        #[command(subcommand)]
        command: MetadataCommand,
    },
    /// Export exact captured copies, synthetic carriers and provenance manifests.
    DumpMetadata {
        #[command(flatten)]
        input: Input,
        #[arg(long)]
        out: PathBuf,
    },
    /// Inspect an ESP/disk, or parse a supplied PE file with --file.
    Boot {
        #[command(flatten)]
        input: Input,
        /// Treat SOURCE as an extracted PE file rather than a disk or ESP.
        #[arg(long)]
        file: bool,
    },
    /// Inspect the TPM of the CURRENT HOST (not an offline image's original TPM).
    Tpm,
    /// Derive authenticated recovery passwords with key IDs, VMKs and FVEKs.
    Keymaterial {
        #[command(subcommand)]
        command: KeymaterialCommand,
    },
}
#[derive(Subcommand)]
enum KeymaterialCommand {
    /// Numerical recovery password to VMK to FVEK.
    Recovery {
        #[command(flatten)]
        input: Input,
        /// Eight-group numerical recovery password supplied directly.
        #[arg(
            long,
            conflicts_with = "password_file",
            required_unless_present = "password_file"
        )]
        password: Option<String>,
        /// Read a numerical recovery password from a text file.
        #[arg(long)]
        password_file: Option<PathBuf>,
        /// Derive from only this metadata copy (one-based).
        #[arg(long)]
        copy: Option<usize>,
    },
    /// Captured 32-byte VMK to numerical recovery password and FVEK.
    Vmk {
        #[command(flatten)]
        input: Input,
        /// Captured 32-byte VMK as 64 hexadecimal characters.
        #[arg(
            long,
            conflicts_with = "vmk_file",
            required_unless_present = "vmk_file"
        )]
        vmk: Option<String>,
        /// Read a captured VMK from a text file.
        #[arg(long)]
        vmk_file: Option<PathBuf>,
        /// Derive from only this metadata copy (one-based).
        #[arg(long)]
        copy: Option<usize>,
    },
}
#[derive(serde::Serialize)]
struct KeyAttempt {
    volume_offset: u64,
    copy_number: usize,
    copy_source_offset: u64,
    physical_copy_locations: Vec<bdeye_bitlocker::CopyLocation>,
    copy_sha256: String,
    metadata_crc32_valid: bool,
    chains: Vec<bdeye_bitlocker::keymaterial::KeyMaterial>,
    error: Option<String>,
}
#[derive(Subcommand)]
enum MetadataCommand {
    /// Show every physical metadata copy as a hierarchy.
    Tree {
        #[command(flatten)]
        input: Input,
    },
    /// Show the complete typed report including raw bytes.
    Show {
        #[command(flatten)]
        input: Input,
    },
    /// Search names, values, raw type IDs, GUIDs and hex; return matching paths.
    Search {
        #[command(flatten)]
        input: Input,
        query: String,
    },
}
fn analyze(input: &Input, boot: bool, host_tpm: bool, verbose: bool) -> Result<Report> {
    let s = open_source(&input.source, input.sector_size)?;
    if verbose {
        eprintln!(
            "Read-only source: {} ({} bytes)",
            s.info().identifier,
            s.info().size
        );
    }
    bdeye_core::inspect(
        &s,
        &InspectOptions {
            partition: input.partition,
            offset: input.offset,
            include_boot: boot,
            include_host_tpm: host_tpm,
        },
    )
}
fn emit<T: serde::Serialize>(value: &T, text: &str, cli: &Cli) -> Result<()> {
    let json = serde_json::to_vec_pretty(value)?;
    if let Some(path) = &cli.report {
        bdeye_core::export::create_new(path, &json)?;
    }
    if cli.json {
        println!("{}", String::from_utf8_lossy(&json));
    } else {
        print!("{}\n\n{text}", render::banner());
    }
    Ok(())
}
fn emit_keymaterial<T: serde::Serialize>(value: &T, text: &str, cli: &Cli) -> Result<()> {
    use std::io::Write;
    let json = serde_json::to_vec_pretty(value)?;
    if let Some(path) = &cli.report {
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(path).map_err(Error::Export)?;
        file.write_all(&json).map_err(Error::Export)?;
        file.sync_all().map_err(Error::Export)?;
    }
    if cli.json {
        println!("{}", String::from_utf8_lossy(&json));
    } else {
        print!("{}\n\n{text}", render::banner());
    }
    Ok(())
}
fn credential(inline: &Option<String>, file: &Option<PathBuf>) -> Result<String> {
    match (inline, file) {
        (Some(value), None) => Ok(value.clone()),
        (None, Some(path)) => {
            let value = std::fs::read_to_string(path)?;
            Ok(value.trim_end_matches(['\r', '\n']).to_owned())
        }
        _ => Err(Error::Input("provide exactly one credential source".into())),
    }
}
fn keymaterial(
    input: &Input,
    value: &str,
    recovery: bool,
    selected_copy: Option<usize>,
    cli: &Cli,
) -> Result<u8> {
    if selected_copy == Some(0) || selected_copy.is_some_and(|n| n > 3) {
        return Err(Error::Input("--copy must be 1, 2 or 3".into()));
    }
    let mut password = if recovery {
        Some(bdeye_bitlocker::keymaterial::RecoveryPassword::new(value)?)
    } else {
        None
    };
    if !recovery && hex::decode(value).map_or(true, |v| v.len() != 32) {
        return Err(Error::Input(
            "VMK must be exactly 32 hexadecimal bytes".into(),
        ));
    }
    let report = analyze(input, false, false, cli.verbose || cli.debug)?;
    let mut attempts = Vec::new();
    for volume in &report.volumes {
        let Some(analysis) = &volume.analysis else {
            continue;
        };
        for copy in &analysis.copies {
            if selected_copy.is_some_and(|n| n != copy.number) {
                continue;
            }
            if selected_copy.is_none() && !analysis.logical_copy_numbers.contains(&copy.number) {
                continue;
            }
            let result = if !copy.valid() {
                Err(Error::Input(
                    "metadata copy is not structurally valid and CRC-valid".into(),
                ))
            } else if let Some(dataset) = &copy.dataset {
                if let Some(password) = &mut password {
                    password.derive(dataset)
                } else {
                    bdeye_bitlocker::keymaterial::from_vmk(dataset, value)
                }
            } else {
                Err(Error::Input("metadata dataset unavailable".into()))
            };
            let (chains, error) = match result {
                Ok(chains) => (chains, None),
                Err(error) => (Vec::new(), Some(error.to_string())),
            };
            attempts.push(KeyAttempt {
                volume_offset: volume.offset,
                copy_number: copy.number,
                copy_source_offset: copy.source_offset,
                physical_copy_locations: if selected_copy.is_none() && analysis.all_copies_identical
                {
                    analysis.physical_copy_locations()
                } else {
                    vec![bdeye_bitlocker::CopyLocation {
                        number: copy.number,
                        source_offset: copy.source_offset,
                        volume_offset: copy.volume_offset,
                    }]
                },
                copy_sha256: copy.sha256.clone(),
                metadata_crc32_valid: copy.crc32_valid == Some(true),
                chains,
                error,
            });
        }
    }
    if attempts.is_empty() {
        return Err(Error::Input(
            "no BitLocker metadata copies matched the selected volume and copy".into(),
        ));
    }
    let successes = attempts.iter().any(|a| {
        a.chains
            .iter()
            .any(|chain| chain.recovery_password.is_some() && !chain.fveks.is_empty())
    });
    let mut text = format!("KEY MATERIAL | {}\n", input.source.display());
    for attempt in &attempts {
        if !cli.expert
            && attempts.iter().any(|prior| {
                prior.copy_number < attempt.copy_number
                    && prior.volume_offset == attempt.volume_offset
                    && prior.copy_sha256 == attempt.copy_sha256
            })
        {
            continue;
        }
        let copies = if attempt.physical_copy_locations.len() > 1 {
            attempt
                .physical_copy_locations
                .iter()
                .map(|c| c.number.to_string())
                .collect::<Vec<_>>()
                .join(", ")
        } else {
            attempts
                .iter()
                .filter(|a| {
                    a.volume_offset == attempt.volume_offset && a.copy_sha256 == attempt.copy_sha256
                })
                .map(|a| a.copy_number.to_string())
                .collect::<Vec<_>>()
                .join(", ")
        };
        text.push_str(&format!(
            "\nVOLUME 0x{:x} | metadata {}\n",
            attempt.volume_offset,
            if copies.contains(", ") {
                format!("copies {copies}")
            } else {
                format!("copy {copies}")
            }
        ));
        if cli.expert {
            text.push_str(&format!(
                "  Copy source: 0x{:x}\n  Copy SHA-256: {}\n",
                attempt.copy_source_offset, attempt.copy_sha256
            ));
        }
        if cli.expert && attempt.physical_copy_locations.len() > 1 {
            let locations = attempt
                .physical_copy_locations
                .iter()
                .skip(1)
                .map(|copy| format!("copy {} at 0x{:x}", copy.number, copy.source_offset))
                .collect::<Vec<_>>()
                .join(", ");
            text.push_str(&format!("  Identical bytes also at: {locations}\n"));
        }
        if let Some(error) = &attempt.error {
            text.push_str(&format!("  ERROR: {error}\n"));
        }
        for chain in &attempt.chains {
            text.push_str(
                if chain.recovery_password.is_some() && !chain.fveks.is_empty() {
                    "  AUTHENTICATED KEY CHAIN\n"
                } else {
                    "  PARTIAL KEY CHAIN\n"
                },
            );
            let recovery_value = chain.recovery_password.as_deref().unwrap_or("unavailable");
            let previous = attempts
                .iter()
                .filter(|prior| {
                    prior.volume_offset == attempt.volume_offset
                        && prior.copy_number < attempt.copy_number
                })
                .flat_map(|prior| &prior.chains);
            let show_password = cli.expert
                || !previous.clone().any(|prior| {
                    prior.recovery_password == chain.recovery_password
                        && prior.protector_id == chain.protector_id
                });
            let show_vmk =
                cli.expert || !previous.clone().any(|prior| prior.vmk_hex == chain.vmk_hex);
            if recovery {
                if chain.recovery_password.is_some() && show_password {
                    render::recovery_password(
                        &mut text,
                        "    ",
                        recovery_value,
                        chain.protector_id,
                    );
                } else if chain.recovery_password.is_none() && show_password {
                    text.push_str("    Recovery password: unavailable\n");
                }
                if show_vmk {
                    text.push_str(&format!("    VMK  {}\n", chain.vmk_hex));
                }
            } else {
                if show_vmk {
                    text.push_str(&format!("    VMK  {}\n", chain.vmk_hex));
                }
                if chain.recovery_password.is_some() && show_password {
                    render::recovery_password(
                        &mut text,
                        "    ",
                        recovery_value,
                        chain.protector_id,
                    );
                } else if chain.recovery_password.is_none() && show_password {
                    text.push_str("    Recovery password: unavailable\n");
                }
            }
            if cli.expert {
                for (label, offset) in [
                    ("Protector", chain.protector_source_offset),
                    ("Recovery datum", chain.recovery_datum_source_offset),
                    ("Encrypted VMK datum", chain.vmk_datum_source_offset),
                ] {
                    if let Some(offset) = offset {
                        text.push_str(&format!("    {label} source: 0x{offset:x}\n"));
                    }
                }
            }
            for fvek in &chain.fveks {
                if !cli.expert
                    && previous.clone().any(|prior| {
                        prior.fveks.iter().any(|old| {
                            old.algorithm_raw == fvek.algorithm_raw && old.key_hex == fvek.key_hex
                        })
                    })
                {
                    continue;
                }
                text.push_str(&format!(
                    "    FVEK (algorithm 0x{:04x}): {}\n",
                    fvek.algorithm_raw, fvek.key_hex
                ));
                if cli.expert {
                    text.push_str(&format!("      Source: 0x{:x}\n", fvek.source_offset));
                }
            }
            if chain.fveks.is_empty() {
                text.push_str("    FVEK: unavailable\n");
            }
            for warning in &chain.warnings {
                text.push_str(&format!("  WARNING: {warning}\n"));
            }
        }
    }
    emit_keymaterial(
        &serde_json::json!({"schema_version":2,"bdeye_version":env!("CARGO_PKG_VERSION"),"build":bdeye_core::build_info(),"source":report.source,"mode":if recovery {"recovery_to_vmk_to_fvek"} else {"vmk_to_recovery_and_fvek"},"attempts":attempts}),
        &text,
        cli,
    )?;
    Ok(if successes { 0 } else { 6 })
}
fn run(cli: &Cli) -> Result<u8> {
    let verbose = cli.verbose || cli.debug;
    match &cli.command {
        Command::Keymaterial { command } => match command {
            KeymaterialCommand::Recovery {
                input,
                password,
                password_file,
                copy,
            } => keymaterial(
                input,
                &credential(password, password_file)?,
                true,
                *copy,
                cli,
            ),
            KeymaterialCommand::Vmk {
                input,
                vmk,
                vmk_file,
                copy,
            } => keymaterial(input, &credential(vmk, vmk_file)?, false, *copy, cli),
        },
        Command::Devices { partitions } => {
            let devices = bdeye_core::devices(*partitions);
            let text = render::devices(&devices);
            emit(
                &serde_json::json!({"schema_version":1,"bdeye_version":env!("CARGO_PKG_VERSION"),"build":bdeye_core::build_info(),"host_os":std::env::consts::OS,"devices":devices}),
                &text,
                cli,
            )?;
            Ok(0)
        }
        Command::Tpm => {
            let r = bdeye_platform::inspect_tpm();
            let text = render::tpm(&r, cli.expert);
            emit(
                &serde_json::json!({"schema_version":1,"bdeye_version":env!("CARGO_PKG_VERSION"),"build":bdeye_core::build_info(),"current_host_tpm":r}),
                &text,
                cli,
            )?;
            Ok(0)
        }
        Command::Boot { input, file: true } => {
            let s = open_source(&input.source, input.sector_size)?;
            if input.offset.is_some() || input.partition.is_some() {
                return Err(Error::Input(
                    "--file does not accept partition/offset".into(),
                ));
            }
            let bytes = s.read_vec(
                0,
                usize::try_from(s.info().size)
                    .map_err(|_| Error::Input("PE file too large".into()))?,
            )?;
            let r = bdeye_pe::inspect(&bytes)?;
            let text = format!(
                "BOOT IMAGE | {}\n{}",
                input.source.display(),
                render::pe(&r, cli.expert)
            );
            emit(
                &serde_json::json!({"schema_version":1,"bdeye_version":env!("CARGO_PKG_VERSION"),"build":bdeye_core::build_info(),"source":s.info(),"pe":r}),
                &text,
                cli,
            )?;
            Ok(0)
        }
        Command::Boot { input, file: false } => {
            let s = open_source(&input.source, input.sector_size)?;
            let result = bdeye_core::boot_candidates(&s, input.partition, input.offset)?;
            let mut text = format!("BOOT MANAGERS | {}\n", input.source.display());
            for b in &result {
                text.push_str(&format!("\n  Boot manager: {}\n", b.path));
                if let Some(p) = &b.analysis {
                    text.push_str(&render::pe(p, cli.expert));
                }
                if let Some(e) = &b.error {
                    text.push_str(&format!("  Unavailable: {e}\n"));
                }
            }
            if result.is_empty() {
                text.push_str("  No boot manager found\n");
            }
            let code = if result.iter().any(|b| b.analysis.is_some()) {
                0
            } else {
                4
            };
            emit(
                &serde_json::json!({"schema_version":1,"bdeye_version":env!("CARGO_PKG_VERSION"),"build":bdeye_core::build_info(),"boot_managers":result}),
                &text,
                cli,
            )?;
            Ok(code)
        }
        Command::Inspect { input, .. } => {
            let host_tpm = matches!(cli.command, Command::Inspect { host_tpm: true, .. });
            let r = analyze(input, true, host_tpm, verbose)?;
            let text = render::report(&r, cli.expert);
            emit(&r, &text, cli)?;
            if cli.json {
                warnings(&r);
            }
            Ok(status(&r))
        }
        Command::Partitions { input } => {
            let r = analyze(input, false, false, verbose)?;
            let text = render::partitions(&r, cli.expert);
            emit(&r, &text, cli)?;
            if cli.json {
                warnings(&r);
            }
            Ok(0)
        }
        Command::Metadata { command } => match command {
            MetadataCommand::Tree { input } | MetadataCommand::Show { input } => {
                let r = analyze(input, false, false, verbose)?;
                let text = render::report(&r, true);
                emit(&r, &text, cli)?;
                if cli.json {
                    warnings(&r);
                }
                Ok(status(&r))
            }
            MetadataCommand::Search { input, query } => {
                let r = analyze(input, false, false, verbose)?;
                let hits = bdeye_core::search_metadata(&r, query)?;
                let mut text = format!("METADATA SEARCH | {} | {} matches\n", query, hits.len());
                text.push_str(
                    &hits
                        .iter()
                        .map(|h| {
                            format!(
                                "{} [source {}] = {}\n",
                                h.path,
                                h.source_offset
                                    .map(|o| format!("0x{o:x}"))
                                    .unwrap_or_else(|| "unavailable".into()),
                                h.value
                            )
                        })
                        .collect::<String>(),
                );
                emit(
                    &serde_json::json!({"schema_version":1,"bdeye_version":env!("CARGO_PKG_VERSION"),"build":bdeye_core::build_info(),"query":query,"source":r.source,"hits":hits}),
                    &text,
                    cli,
                )?;
                Ok(status(&r))
            }
        },
        Command::DumpMetadata { input, out } => {
            let r = analyze(input, false, false, verbose)?;
            bdeye_core::export::dump(&r, out)?;
            let text = format!(
                "METADATA EXPORT | {}\n  Derived artifacts written\n",
                out.display()
            );
            emit(&r, &text, cli)?;
            warnings(&r);
            Ok(status(&r))
        }
    }
}
fn status(r: &Report) -> u8 {
    if r.volumes.is_empty() {
        5
    } else if r.volumes.iter().any(|v| {
        v.analysis.as_ref().is_none_or(|a| {
            !a.all_copies_identical
                || a.copies.iter().any(|c| !c.valid())
                || !bdeye_bitlocker::eow::warnings(&a.eow).is_empty()
        })
    }) {
        6
    } else {
        0
    }
}
fn warnings(r: &Report) {
    for w in &r.warnings {
        eprintln!("WARNING: {w}");
    }
    if let Some(t) = &r.partition_table {
        for w in &t.warnings {
            eprintln!("WARNING: {w}");
        }
    }
    for v in &r.volumes {
        if let Some(a) = &v.analysis {
            for w in &a.warnings {
                eprintln!("{w}");
            }
        }
    }
}
fn main() -> ExitCode {
    if std::env::args_os().len() == 1 {
        let mut command = Cli::command();
        if command.print_long_help().is_err() {
            return ExitCode::from(2);
        }
        println!();
        return ExitCode::from(2);
    }
    let cli = Cli::parse();
    match run(&cli) {
        Ok(c) => ExitCode::from(c),
        Err(e) => {
            let code = match &e {
                Error::Input(_) => 2,
                Error::Io(_) => 3,
                Error::Unsupported(_) => 4,
                Error::NotBitlocker => 5,
                Error::Parse { .. } => 6,
                Error::Json(_) | Error::Export(_) => 8,
            };
            if cli.json {
                println!(
                    "{}",
                    serde_json::json!({"schema_version":1,"bdeye_version":env!("CARGO_PKG_VERSION"),"build":bdeye_core::build_info(),"error":e.to_string(),"exit_code":code})
                );
            }
            eprintln!("BDEye: {e}");
            ExitCode::from(code)
        }
    }
}
