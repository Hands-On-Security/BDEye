// Copyright (C) 2026 Pascal Gujer, Hands-On Security.
// SPDX-License-Identifier: GPL-3.0-only
// Additional author-attribution term: see LICENSE-NOTICE.md.
//! Read-only random access. Only this crate opens evidence handles.
use bdeye_types::{checked_add, malformed, Error, Result};
use serde::Serialize;
use std::{
    fs::File,
    io::{Read, Seek, SeekFrom},
    path::Path,
    sync::Mutex,
};
mod native;

#[derive(Debug, Clone, Serialize)]
pub struct SourceInfo {
    pub identifier: String,
    pub kind: String,
    pub size: u64,
    pub logical_sector_size: Option<u32>,
    pub physical_sector_size: Option<u32>,
    pub model: Option<String>,
    pub serial: Option<String>,
    pub bus_type_raw: Option<u32>,
    pub warnings: Vec<String>,
    pub image_metadata: std::collections::BTreeMap<String, String>,
}
/// A whole disk found by [`list_devices`]; no data has been read from it.
#[derive(Debug, Clone, Serialize)]
pub struct DevicePath {
    pub path: String,
    /// Windows drive letters with a volume extent on this disk; empty elsewhere.
    pub drive_letters: Vec<DriveLetter>,
}
#[derive(Debug, Clone, Serialize)]
pub struct DriveLetter {
    pub letter: String,
    /// Byte offset of the volume extent on the disk, i.e. its partition start.
    pub offset: u64,
}
/// Enumerates whole disks without reading them (query-only handles on Windows).
pub fn list_devices() -> Vec<DevicePath> {
    native::list_devices()
}
/// Evidence capabilities deliberately exclude writes, mounting and device control.
pub trait Source: Send + Sync {
    fn info(&self) -> &SourceInfo;
    fn read_exact_at(&self, offset: u64, buffer: &mut [u8]) -> Result<()>;
    fn read_vec(&self, offset: u64, length: usize) -> Result<Vec<u8>> {
        if length > 64 * 1024 * 1024 {
            return Err(malformed(offset, "read exceeds 64 MiB limit"));
        }
        if checked_add(offset, length as u64)? > self.info().size {
            return Err(malformed(offset, "read exceeds source bounds"));
        }
        let mut result = vec![0; length];
        self.read_exact_at(offset, &mut result)?;
        Ok(result)
    }
}
pub struct FileSource {
    file: Mutex<File>,
    info: SourceInfo,
    alignment: u64,
}
impl FileSource {
    pub fn open(path: &Path, sector_override: Option<u32>) -> Result<Self> {
        if let Some(s) = sector_override {
            validate_sector(s)?;
        }
        let identifier = path.to_string_lossy().into_owned();
        let mut options = std::fs::OpenOptions::new();
        options.read(true);
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            options.share_mode(3);
        }
        let file = options.open(path).map_err(|e| {
            if e.kind() == std::io::ErrorKind::PermissionDenied {
                Error::Io(std::io::Error::new(
                    e.kind(),
                    format!("{identifier}: read access denied; {}", access_hint()),
                ))
            } else {
                Error::Io(e)
            }
        })?;
        let meta = file.metadata().ok();
        let is_device = identifier.starts_with("\\\\.\\")
            || identifier.starts_with("\\\\?\\Volume{")
            || meta.as_ref().is_some_and(|m| !m.is_file());
        let mut info = SourceInfo {
            identifier,
            kind: if is_device { "device" } else { "raw" }.into(),
            size: meta.map_or(0, |m| m.len()),
            logical_sector_size: None,
            physical_sector_size: None,
            model: None,
            serial: None,
            bus_type_raw: None,
            warnings: vec![],
            image_metadata: Default::default(),
        };
        if is_device {
            native::query(&file, &mut info)?;
        }
        if let Some(s) = sector_override {
            if is_device
                && info
                    .logical_sector_size
                    .is_some_and(|reported| reported != s)
            {
                return Err(Error::Input(
                    "sector override conflicts with device-reported sector size".into(),
                ));
            }
            info.logical_sector_size = Some(s);
        }
        if let Some(s) = info.logical_sector_size {
            validate_sector(s)?;
        }
        let alignment = if is_device {
            u64::from(info.logical_sector_size.ok_or_else(|| {
                Error::Unsupported("device sector size unavailable; supply --sector-size".into())
            })?)
        } else {
            1
        };
        Ok(Self {
            file: Mutex::new(file),
            info,
            alignment,
        })
    }
}
fn access_hint() -> &'static str {
    #[cfg(target_os = "macos")]
    // SAFETY: geteuid has no preconditions and cannot fail.
    if unsafe { libc::geteuid() } == 0 {
        return "macOS privacy protection can block raw disk reads even for root; grant the terminal app Full Disk Access in System Settings > Privacy & Security";
    }
    "administrator/root privileges may be required"
}
pub fn validate_sector(s: u32) -> Result<()> {
    if !(512..=65536).contains(&s) || !s.is_power_of_two() {
        return Err(Error::Input(
            "sector size must be a power of two from 512 to 65536".into(),
        ));
    }
    Ok(())
}
impl Source for FileSource {
    fn info(&self) -> &SourceInfo {
        &self.info
    }
    fn read_exact_at(&self, offset: u64, buffer: &mut [u8]) -> Result<()> {
        let end = checked_add(offset, buffer.len() as u64)?;
        if end > self.info.size {
            return Err(malformed(offset, "read exceeds source bounds"));
        }
        if buffer.is_empty() {
            return Ok(());
        }
        let mut file = self
            .file
            .lock()
            .map_err(|_| Error::Input("source lock poisoned".into()))?;
        let start = offset / self.alignment * self.alignment;
        let aligned_end = checked_add(end, self.alignment - 1)? / self.alignment * self.alignment;
        file.seek(SeekFrom::Start(start))?;
        if start == offset && end == aligned_end {
            file.read_exact(buffer)?;
        } else {
            let len = usize::try_from(aligned_end - start)
                .map_err(|_| malformed(offset, "read too large"))?;
            if len > 64 * 1024 * 1024 {
                return Err(malformed(offset, "aligned read too large"));
            }
            let mut data = vec![0; len];
            file.read_exact(&mut data)?;
            let skip = (offset - start) as usize;
            buffer.copy_from_slice(&data[skip..skip + buffer.len()]);
        }
        Ok(())
    }
}
/// A bounded partition view; nested offsets cannot escape into another partition.
pub struct SliceSource<'a> {
    source: &'a dyn Source,
    base: u64,
    info: SourceInfo,
}
impl<'a> SliceSource<'a> {
    pub fn new(source: &'a dyn Source, base: u64, size: u64) -> Result<Self> {
        if checked_add(base, size)? > source.info().size {
            return Err(malformed(base, "partition outside source"));
        }
        let mut info = source.info().clone();
        info.size = size;
        Ok(Self { source, base, info })
    }
}
impl Source for SliceSource<'_> {
    fn info(&self) -> &SourceInfo {
        &self.info
    }
    fn read_exact_at(&self, offset: u64, b: &mut [u8]) -> Result<()> {
        if checked_add(offset, b.len() as u64)? > self.info.size {
            return Err(malformed(offset, "read exceeds partition bounds"));
        }
        self.source
            .read_exact_at(checked_add(self.base, offset)?, b)
    }
}
/// In-memory source for reproducible fixtures and parser harnesses.
pub struct MemorySource {
    data: Vec<u8>,
    info: SourceInfo,
}
impl MemorySource {
    pub fn new(data: Vec<u8>) -> Self {
        Self {
            info: SourceInfo {
                identifier: "synthetic-memory".into(),
                kind: "synthetic".into(),
                size: data.len() as u64,
                logical_sector_size: None,
                physical_sector_size: None,
                model: None,
                serial: None,
                bus_type_raw: None,
                warnings: vec![],
                image_metadata: Default::default(),
            },
            data,
        }
    }
}
impl Source for MemorySource {
    fn info(&self) -> &SourceInfo {
        &self.info
    }
    fn read_exact_at(&self, offset: u64, b: &mut [u8]) -> Result<()> {
        let end = checked_add(offset, b.len() as u64)?;
        let data = self
            .data
            .get(
                usize::try_from(offset).unwrap_or(usize::MAX)
                    ..usize::try_from(end).unwrap_or(usize::MAX),
            )
            .ok_or_else(|| malformed(offset, "source bounds"))?;
        b.copy_from_slice(data);
        Ok(())
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn slice_bounds() {
        let s = MemorySource::new(vec![1, 2, 3, 4]);
        let v = SliceSource::new(&s, 1, 2).unwrap();
        assert_eq!(v.read_vec(0, 2).unwrap(), vec![2, 3]);
        assert!(v.read_vec(1, 2).is_err());
        assert!(s.read_vec(u64::MAX, 2).is_err());
    }
}

/// Detect containers by signature, never interpret an E01 container as RAW media.
pub fn open_source(path: &Path, sector: Option<u32>) -> Result<Box<dyn Source>> {
    let raw = FileSource::open(path, sector)?;
    if raw.info.kind == "raw" && raw.info.size >= 8 {
        let magic = raw.read_vec(0, 8)?;
        if magic.starts_with(b"EVF") || magic.starts_with(b"LVF") {
            #[cfg(feature = "ewf")]
            {
                return Ok(Box::new(ewf_backend::EwfSource::open(path, sector)?));
            }
            #[cfg(not(feature = "ewf"))]
            {
                return Err(Error::Unsupported("EWF image detected; rebuild with --features ewf to enable the experimental read-only backend".into()));
            }
        }
    }
    Ok(Box::new(raw))
}
impl<T: Source + ?Sized> Source for Box<T> {
    fn info(&self) -> &SourceInfo {
        (**self).info()
    }
    fn read_exact_at(&self, offset: u64, b: &mut [u8]) -> Result<()> {
        (**self).read_exact_at(offset, b)
    }
}
#[cfg(feature = "ewf")]
mod ewf_backend;

pub const fn ewf_enabled() -> bool {
    cfg!(feature = "ewf")
}
