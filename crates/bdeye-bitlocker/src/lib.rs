// Copyright (C) 2026 Pascal Gujer, Hands-On Security.
// SPDX-License-Identifier: GPL-3.0-only
// Additional author-attribution term: see LICENSE-NOTICE.md.
//! Independent read-only FVE parsing. All physical copies remain in the model.
pub mod backup;
pub mod compare;
pub mod constants;
pub mod datum;
pub mod eow;
pub mod extended;
pub mod keymaterial;
pub mod tpm;
use bdeye_io::Source;
use bdeye_types::{checked_add, checked_mul, malformed, sha256, Bytes, Error, Filetime, Result};
use datum::{Datum, Protector};
use serde::{ser::SerializeStruct, Serialize, Serializer};
use uuid::Uuid;

#[derive(Debug, Clone, Serialize)]
pub struct VolumeHeader {
    pub source_offset: u64,
    pub signature: String,
    pub layout: String,
    pub sector_size: u16,
    pub recognition_guid: Option<Uuid>,
    pub metadata_offsets: Vec<u64>,
    pub pointer_table_offset: Option<usize>,
    pub eow_offsets: Vec<u64>,
    pub boot_record: BootRecord,
    pub raw_hex: String,
}
/// The 512-byte on-disk boot sector. Hex fields retain bytes whose interpretation is
/// version-dependent or whose semantics are not established by the format sources.
#[derive(Debug, Clone, Serialize)]
pub struct BootRecord {
    pub jump_hex: String,
    pub bios_parameter_block: BiosParameterBlock,
    pub extension: BootExtension,
    pub trailer_hex: String,
}
#[derive(Debug, Clone, Serialize)]
pub struct BiosParameterBlock {
    pub bytes_per_sector: u16,
    pub sectors_per_cluster: u8,
    pub reserved_sectors: u16,
    pub fat_count: u8,
    pub root_directory_entries: u16,
    pub total_sectors_16: u16,
    pub media_descriptor: u8,
    pub sectors_per_fat_16: u16,
    pub sectors_per_track: u16,
    pub head_count: u16,
    pub hidden_sectors: u32,
    pub total_sectors_32: u32,
}
#[derive(Debug, Clone, Serialize)]
#[serde(tag = "layout", rename_all = "snake_case")]
pub enum BootExtension {
    Vista {
        drive_number: u8,
        flags_raw: u8,
        extended_signature_raw: u8,
        reserved_byte_raw: u8,
        total_sectors_64: u64,
        mft_cluster: u64,
        first_metadata_cluster: u64,
        mft_entry_size_raw: u8,
        mft_entry_reserved_hex: String,
        index_entry_size_raw: u8,
        index_entry_reserved_hex: String,
        volume_serial: u64,
        checksum_raw: u32,
        boot_code_hex: String,
    },
    FatStyle {
        sectors_per_fat_32: u32,
        fat_flags_raw: u16,
        fat_version_raw: u16,
        root_cluster: u32,
        fsinfo_sector: u16,
        backup_boot_sector: u16,
        reserved_hex: String,
        drive_number: u8,
        reserved_byte_raw: u8,
        extended_signature_raw: u8,
        volume_serial: u32,
        volume_label_raw_hex: String,
        volume_label: String,
        filesystem_name_raw_hex: String,
        filesystem_name: String,
        boot_code_prefix_hex: String,
        boot_code_suffix_hex: String,
    },
}
#[derive(Debug, Clone, Serialize)]
pub struct Dataset {
    pub source_offset: u64,
    pub raw_header_hex: String,
    pub header_extension_hex: String,
    pub unused_hex: String,
    pub size: u32,
    pub version: u32,
    pub start_offset: u32,
    pub end_offset: u32,
    pub volume_id: Uuid,
    pub nonce_counter: u32,
    pub encryption_raw: u16,
    pub encryption: String,
    pub encryption_upper_raw: u16,
    pub created: Filetime,
    pub datums: Vec<Datum>,
    pub protectors: Vec<Protector>,
    pub tpm_bindings: Vec<tpm::Binding>,
}
#[derive(Debug, Clone, Serialize)]
pub struct BlockHeader {
    pub signature: String,
    pub size_raw: u16,
    pub version: u16,
    pub current_state_raw: u16,
    pub current_state: String,
    pub next_state: String,
    pub next_state_raw: u16,
    pub metadata_offsets: [u64; 3],
    pub extension: BlockHeaderExtension,
}
#[derive(Debug, Clone, Serialize)]
#[serde(tag = "layout", rename_all = "snake_case")]
pub enum BlockHeaderExtension {
    Vista {
        reserved_hex: String,
        mft_mirror_cluster: u64,
    },
    Modern {
        encrypted_volume_size: u64,
        field_at_24_raw: u32,
        volume_header_sectors: u32,
        volume_header_offset: u64,
    },
}
/// Zero-filled unused allocation following validation datums, not another datum.
#[derive(Debug, Clone, Serialize)]
pub struct ValidationPadding {
    pub source_offset: u64,
    pub partition_offset: u64,
    pub metadata_offset: u64,
    pub size: usize,
    pub raw_hex: String,
}
#[derive(Debug, Clone, Serialize)]
pub struct MetadataCopy {
    pub number: usize,
    pub source_offset: u64,
    pub volume_offset: u64,
    pub body_size: Option<usize>,
    pub captured_size: usize,
    pub sha256: String,
    pub hash_range: String,
    pub structurally_valid: bool,
    pub parser_success: bool,
    pub crc32_stored: Option<u32>,
    pub crc32_computed: Option<u32>,
    pub crc32_valid: Option<bool>,
    pub header: Option<BlockHeader>,
    pub dataset: Option<Dataset>,
    pub errors: Vec<String>,
    pub warnings: Vec<String>,
    pub raw_hex: String,
    pub validation_version_raw: Option<u16>,
    pub validation_datums: Vec<Datum>,
    pub validation_padding: Option<ValidationPadding>,
}
impl MetadataCopy {
    pub fn valid(&self) -> bool {
        self.structurally_valid && self.crc32_valid == Some(true)
    }
}
#[derive(Debug, Clone, Serialize)]
pub struct CopyLocation {
    pub number: usize,
    pub source_offset: u64,
    pub volume_offset: u64,
}
#[derive(Debug, Clone)]
pub struct Volume {
    pub header: VolumeHeader,
    pub copies: Vec<MetadataCopy>,
    pub clear_key_findings: Vec<keymaterial::ClearKeyFinding>,
    pub eow: Vec<eow::Region<eow::Descriptor>>,
    pub all_copies_identical: bool,
    pub logical_copy_numbers: Vec<usize>,
    pub differences: Vec<compare::CopyComparison>,
    pub warnings: Vec<String>,
}
impl Volume {
    /// Retain every physical copy internally, but decode identical bytes only once in reports.
    pub fn logical_copies(&self) -> impl Iterator<Item = &MetadataCopy> {
        self.copies
            .iter()
            .filter(|copy| self.logical_copy_numbers.contains(&copy.number))
    }
    pub fn physical_copy_locations(&self) -> Vec<CopyLocation> {
        self.copies
            .iter()
            .map(|copy| CopyLocation {
                number: copy.number,
                source_offset: copy.source_offset,
                volume_offset: copy.volume_offset,
            })
            .collect()
    }
}
impl Serialize for Volume {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        let mut out = serializer.serialize_struct("Volume", 9)?;
        out.serialize_field("header", &self.header)?;
        out.serialize_field("copies", &self.logical_copies().collect::<Vec<_>>())?;
        out.serialize_field("physical_copy_locations", &self.physical_copy_locations())?;
        out.serialize_field("clear_key_findings", &self.clear_key_findings)?;
        out.serialize_field("eow", &self.eow)?;
        out.serialize_field("all_copies_identical", &self.all_copies_identical)?;
        out.serialize_field("logical_copy_numbers", &self.logical_copy_numbers)?;
        out.serialize_field("differences", &self.differences)?;
        out.serialize_field("warnings", &self.warnings)?;
        out.end()
    }
}
pub fn detect(source: &dyn Source) -> Result<bool> {
    if source.info().size < 512 {
        return Ok(false);
    }
    let b = source.read_vec(0, 512)?;
    Ok(&b[3..11] == b"-FVE-FS-"
        || (&b[3..11] == b"MSWIN4.1" && recognized(&Bytes::new(&b, 0).guid(424)?)))
}
fn recognized(id: &Uuid) -> bool {
    [
        "4967d63b-2e29-4ad8-8399-f6a339e3d001",
        "92a84d3b-dd80-4d0e-9e4e-b1e3284eaed8",
    ]
    .contains(&id.to_string().as_str())
}
pub fn parse_volume_header(data: &[u8], base: u64) -> Result<VolumeHeader> {
    let b = Bytes::new(data, base);
    b.at(0, 512)?;
    let sector = b.u16(11)?;
    if !(512..=4096).contains(&sector) || !sector.is_power_of_two() {
        return Err(malformed(base + 11, "invalid FVE bytes per sector"));
    }
    let (layout, loc, guid, offsets) = if &data[3..11] == b"-FVE-FS-" {
        let id = b.guid(160)?;
        if recognized(&id) {
            (
                "modern",
                Some(176),
                Some(id),
                vec![b.u64(176)?, b.u64(184)?, b.u64(192)?],
            )
        } else if data[0..3] == [0xeb, 0x52, 0x90] {
            let cluster = data[13];
            if cluster == 0 {
                return Err(malformed(base + 13, "zero sectors per cluster"));
            }
            (
                "vista",
                None,
                None,
                vec![checked_mul(
                    b.u64(56)?,
                    checked_mul(u64::from(cluster), u64::from(sector))?,
                )?],
            )
        } else {
            return Err(Error::Unsupported(format!(
                "FVE signature with unknown recognition GUID {id}"
            )));
        }
    } else if &data[3..11] == b"MSWIN4.1" && recognized(&b.guid(424)?) {
        (
            "to_go",
            Some(440),
            Some(b.guid(424)?),
            vec![b.u64(440)?, b.u64(448)?, b.u64(456)?],
        )
    } else {
        return Err(Error::NotBitlocker);
    };
    let bios_parameter_block = BiosParameterBlock {
        bytes_per_sector: sector,
        sectors_per_cluster: data[13],
        reserved_sectors: b.u16(14)?,
        fat_count: data[16],
        root_directory_entries: b.u16(17)?,
        total_sectors_16: b.u16(19)?,
        media_descriptor: data[21],
        sectors_per_fat_16: b.u16(22)?,
        sectors_per_track: b.u16(24)?,
        head_count: b.u16(26)?,
        hidden_sectors: b.u32(28)?,
        total_sectors_32: b.u32(32)?,
    };
    let extension = if layout == "vista" {
        BootExtension::Vista {
            drive_number: data[36],
            flags_raw: data[37],
            extended_signature_raw: data[38],
            reserved_byte_raw: data[39],
            total_sectors_64: b.u64(40)?,
            mft_cluster: b.u64(48)?,
            first_metadata_cluster: b.u64(56)?,
            mft_entry_size_raw: data[64],
            mft_entry_reserved_hex: hex::encode(&data[65..68]),
            index_entry_size_raw: data[68],
            index_entry_reserved_hex: hex::encode(&data[69..72]),
            volume_serial: b.u64(72)?,
            checksum_raw: b.u32(80)?,
            boot_code_hex: hex::encode(&data[84..510]),
        }
    } else {
        let boot_end = if layout == "to_go" { 424 } else { 160 };
        let suffix_start = if layout == "to_go" {
            464
        } else if guid.is_some_and(|id| id.to_string() == "92a84d3b-dd80-4d0e-9e4e-b1e3284eaed8") {
            216
        } else {
            200
        };
        BootExtension::FatStyle {
            sectors_per_fat_32: b.u32(36)?,
            fat_flags_raw: b.u16(40)?,
            fat_version_raw: b.u16(42)?,
            root_cluster: b.u32(44)?,
            fsinfo_sector: b.u16(48)?,
            backup_boot_sector: b.u16(50)?,
            reserved_hex: hex::encode(&data[52..64]),
            drive_number: data[64],
            reserved_byte_raw: data[65],
            extended_signature_raw: data[66],
            volume_serial: b.u32(67)?,
            volume_label_raw_hex: hex::encode(&data[71..82]),
            volume_label: String::from_utf8_lossy(&data[71..82]).trim_end().into(),
            filesystem_name_raw_hex: hex::encode(&data[82..90]),
            filesystem_name: String::from_utf8_lossy(&data[82..90]).trim_end().into(),
            boot_code_prefix_hex: hex::encode(&data[90..boot_end]),
            boot_code_suffix_hex: hex::encode(&data[suffix_start..510]),
        }
    };
    Ok(VolumeHeader {
        source_offset: base,
        signature: String::from_utf8_lossy(&data[3..11]).into(),
        layout: layout.into(),
        sector_size: sector,
        recognition_guid: guid,
        metadata_offsets: offsets,
        pointer_table_offset: loc,
        eow_offsets: if layout == "modern"
            && guid.is_some_and(|id| id.to_string() == "92a84d3b-dd80-4d0e-9e4e-b1e3284eaed8")
        {
            vec![b.u64(200)?, b.u64(208)?]
        } else {
            vec![]
        },
        boot_record: BootRecord {
            jump_hex: hex::encode(&data[..3]),
            bios_parameter_block,
            extension,
            trailer_hex: hex::encode(&data[510..512]),
        },
        raw_hex: hex::encode(&data[..512]),
    })
}
pub fn inspect(source: &dyn Source, source_base: u64) -> Result<Volume> {
    let raw = source.read_vec(0, 512)?;
    let mut header = parse_volume_header(&raw, source_base)?;
    let mut warnings = vec![];
    if raw[510..512] != [0x55, 0xaa] {
        warnings.push("volume sector trailer is not 55 AA".into());
    }
    if header.layout == "vista" {
        let first = source.read_vec(header.metadata_offsets[0], 64)?;
        let b = Bytes::new(&first, header.metadata_offsets[0]);
        if b.at(0, 8)? == b"-FVE-FS-" {
            header.metadata_offsets = vec![b.u64(32)?, b.u64(40)?, b.u64(48)?];
        }
    }
    let copies: Vec<_> = header
        .metadata_offsets
        .iter()
        .enumerate()
        .map(|(n, o)| read_copy(source, *o, source_base, n + 1))
        .collect();
    let all_copies_identical = copies.len() == 3
        && copies
            .iter()
            .all(|c| c.parser_success && c.captured_size > 0 && c.raw_hex == copies[0].raw_hex);
    if !all_copies_identical {
        warnings.push("WARNING: metadata copies differ, are missing, or could not be parsed; no authoritative copy selected".into());
    }
    let mut seen = std::collections::BTreeSet::new();
    if header.metadata_offsets.iter().any(|o| !seen.insert(o)) {
        warnings.push(
            "metadata pointers alias the same location; these are not independent copies".into(),
        );
    }
    let logical_copy_numbers = if all_copies_identical {
        vec![1]
    } else {
        copies.iter().map(|c| c.number).collect()
    };
    let differences = if all_copies_identical {
        Vec::new()
    } else {
        compare::compare_copies(&copies)
    };
    let mut verification_cache = keymaterial::RecoveryVerificationCache::default();
    let clear_key_findings = copies
        .iter()
        .filter(|copy| logical_copy_numbers.contains(&copy.number))
        .flat_map(|copy| {
            copy.dataset
                .as_ref()
                .map(|dataset| {
                    keymaterial::inspect_clear_keys(
                        dataset,
                        copy.number,
                        copy.source_offset,
                        copy.valid(),
                        &mut verification_cache,
                    )
                })
                .unwrap_or_default()
        })
        .collect();
    let eow: Vec<_> = header
        .eow_offsets
        .iter()
        .map(|o| eow::read(source, *o, source_base))
        .collect();
    warnings.extend(eow::warnings(&eow));
    Ok(Volume {
        eow,
        header,
        copies,
        clear_key_findings,
        all_copies_identical,
        logical_copy_numbers,
        differences,
        warnings,
    })
}
fn read_copy(source: &dyn Source, offset: u64, base: u64, number: usize) -> MetadataCopy {
    let mut c=MetadataCopy{number,source_offset:base.saturating_add(offset),volume_offset:offset,body_size:None,captured_size:0,sha256:sha256(&[]),hash_range:"captured bytes starting at source_offset; defined block body plus validation trailer when available".into(),structurally_valid:false,parser_success:false,crc32_stored:None,crc32_computed:None,crc32_valid:None,header:None,dataset:None,errors:vec![],warnings:vec![],raw_hex:String::new(),validation_version_raw:None,validation_datums:vec![],validation_padding:None};
    let result = (|| -> Result<()> {
        checked_add(base, offset)?;
        if offset == 0 {
            return Err(malformed(base, "zero metadata pointer"));
        }
        let prefix = source.read_vec(offset, 64)?;
        c.raw_hex = hex::encode(&prefix);
        c.captured_size = 64;
        c.sha256 = sha256(&prefix);
        let b = Bytes::new(&prefix, c.source_offset);
        if b.at(0, 8)? != b"-FVE-FS-" {
            return Err(malformed(
                c.source_offset,
                "metadata block signature missing",
            ));
        }
        let version = b.u16(10)?;
        if !(1..=3).contains(&version) {
            return Err(Error::Unsupported(format!(
                "FVE information version {version}"
            )));
        }
        let size = usize::from(b.u16(8)?) * if version >= 2 { 16 } else { 1 };
        if !(112..=1024 * 1024).contains(&size) {
            return Err(malformed(c.source_offset + 8, "invalid metadata body size"));
        }
        c.body_size = Some(size);
        let body = source.read_vec(offset, size)?;
        c.raw_hex = hex::encode(&body);
        c.captured_size = size;
        c.sha256 = sha256(&body);
        c.header = Some(BlockHeader {
            signature: String::from_utf8_lossy(&prefix[..8]).into(),
            size_raw: b.u16(8)?,
            version,
            current_state_raw: b.u16(12)?,
            current_state: constants::state_name(b.u16(12)?).into(),
            next_state: constants::state_name(b.u16(14)?).into(),
            next_state_raw: b.u16(14)?,
            metadata_offsets: [b.u64(32)?, b.u64(40)?, b.u64(48)?],
            extension: if version == 1 {
                BlockHeaderExtension::Vista {
                    reserved_hex: hex::encode(&prefix[16..32]),
                    mft_mirror_cluster: b.u64(56)?,
                }
            } else {
                BlockHeaderExtension::Modern {
                    encrypted_volume_size: b.u64(16)?,
                    field_at_24_raw: b.u32(24)?,
                    volume_header_sectors: b.u32(28)?,
                    volume_header_offset: b.u64(56)?,
                }
            },
        });
        c.crc32_computed = Some(crc32fast::hash(&body));
        let trailer_offset = checked_add(offset, size as u64)?;
        match source.read_vec(trailer_offset, 8) {
            Ok(p) => {
                let tb = Bytes::new(&p, checked_add(base, trailer_offset)?);
                let len = tb.u16(0)? as usize;
                c.validation_version_raw = Some(tb.u16(2)?);
                c.crc32_stored = Some(tb.u32(4)?);
                c.crc32_valid = Some(c.crc32_stored == c.crc32_computed);
                if (8..=65536).contains(&len) {
                    match source.read_vec(trailer_offset, len) {
                        Ok(t) => {
                            let mut full = body.clone();
                            c.validation_datums = datum::parse_datums(
                                &t[8..],
                                base + trailer_offset + 8,
                                size as u64 + 8,
                            );
                            datum::set_partition_offsets(&mut c.validation_datums, base);
                            // Real version-2 validation allocations can fill the remainder
                            // of a 64 KiB metadata region with zeros. Preserve that tail
                            // separately. Nonzero malformed tails remain parser failures.
                            if c.validation_datums.last().is_some_and(|d| {
                                matches!(d.value, datum::Value::Malformed)
                                    && d.size > 0
                                    && d.raw_hex.bytes().all(|b| b == b'0')
                            }) {
                                if let Some(d) = c.validation_datums.pop() {
                                    c.validation_padding = Some(ValidationPadding {
                                        source_offset: d.source_offset,
                                        partition_offset: d.source_offset - base,
                                        metadata_offset: d.metadata_offset,
                                        size: d.size,
                                        raw_hex: d.raw_hex,
                                    });
                                }
                            }

                            full.extend(t);
                            c.captured_size = full.len();
                            c.sha256 = sha256(&full);
                            c.raw_hex = hex::encode(&full);
                        }
                        Err(e) => c.errors.push(format!("validation trailer: {e}")),
                    }
                } else {
                    c.errors
                        .push(format!("invalid validation trailer size {len}"));
                }
            }
            Err(e) => c
                .errors
                .push(format!("validation trailer unavailable: {e}")),
        }
        if c.crc32_valid == Some(false) {
            c.warnings.push("metadata CRC32 mismatch".into());
        }
        let mut d = parse_dataset(&body[64..], c.source_offset + 64)?;
        datum::set_partition_offsets(&mut d.datums, base);
        c.parser_success = true;
        c.structurally_valid = !d
            .datums
            .iter()
            .chain(&c.validation_datums)
            .any(Datum::has_error)
            && c.errors.is_empty();
        c.dataset = Some(d);
        Ok(())
    })();
    if let Err(e) = result {
        c.errors.push(e.to_string());
    }
    c
}
pub fn parse_dataset(data: &[u8], base: u64) -> Result<Dataset> {
    let b = Bytes::new(data, base);
    b.at(0, 48)?;
    let size = b.u32(0)?;
    let version = b.u32(4)?;
    let start = b.u32(8)?;
    let end = b.u32(12)?;
    if version != 1 {
        return Err(Error::Unsupported(format!("FVE dataset version {version}")));
    }
    if size as usize > data.len() || start < 48 || end < start || end > size {
        return Err(malformed(base, "dataset size/start/end inconsistent"));
    }
    let datums = datum::parse_datums(
        &data[start as usize..end as usize],
        checked_add(base, u64::from(start))?,
        64 + u64::from(start),
    );
    let protectors = datums.iter().filter_map(Datum::protector).collect();
    let tpm_bindings = tpm::bindings(&datums);
    let encryption_raw = b.u16(36)?;
    Ok(Dataset {
        source_offset: base,
        raw_header_hex: hex::encode(&data[..48]),
        header_extension_hex: hex::encode(&data[48..start as usize]),
        unused_hex: hex::encode(&data[end as usize..size as usize]),
        size,
        version,
        start_offset: start,
        end_offset: end,
        volume_id: b.guid(16)?,
        nonce_counter: b.u32(32)?,
        encryption_raw,
        encryption: constants::encryption_name(encryption_raw).into(),
        encryption_upper_raw: b.u16(38)?,
        created: Filetime::new(b.u64(40)?, "fve_metadata_created"),
        datums,
        protectors,
        tpm_bindings,
    })
}
