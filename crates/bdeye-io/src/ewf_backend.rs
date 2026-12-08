// Copyright (C) 2026 Pascal Gujer, Hands-On Security.
// SPDX-License-Identifier: GPL-3.0-only
// Additional author-attribution term: see LICENSE-NOTICE.md.
//! Optional Apache-2.0 pure-Rust backend, with no FUSE/native DLL requirement.
use super::*;
pub struct EwfSource {
    reader: ewf::EwfReader,
    info: SourceInfo,
}
impl EwfSource {
    pub fn open(path: &Path, sector: Option<u32>) -> Result<Self> {
        let reader =
            ewf::EwfReader::open_lazy(path).map_err(|e| Error::Input(format!("EWF open: {e}")))?;
        let m = reader.metadata();
        let mut image_metadata = std::collections::BTreeMap::new();
        for (key, value) in [
            ("case_number", &m.case_number),
            ("evidence_number", &m.evidence_number),
            ("description", &m.description),
            ("examiner", &m.examiner),
            ("notes", &m.notes),
            ("acquisition_software", &m.acquiry_software),
            ("os_version", &m.os_version),
            ("acquisition_date_raw", &m.acquiry_date),
            ("system_date_raw", &m.system_date),
        ] {
            if let Some(v) = value {
                image_metadata.insert(key.into(), v.clone());
            }
        }
        let hashes = reader.stored_hashes();
        if let Some(h) = hashes.md5 {
            image_metadata.insert("stored_md5_unverified".into(), bdeye_types::hex_bytes(&h));
        }
        if let Some(h) = hashes.sha1 {
            image_metadata.insert("stored_sha1_unverified".into(), bdeye_types::hex_bytes(&h));
        }
        for (n, e) in reader.acquisition_errors().iter().enumerate() {
            image_metadata.insert(
                format!("acquisition_error_{n}"),
                format!(
                    "first_sector={},sector_count={}",
                    e.first_sector, e.sector_count
                ),
            );
        }
        let info=SourceInfo{identifier:path.to_string_lossy().into(),kind:"ewf_experimental".into(),size:reader.total_size(),logical_sector_size:sector,physical_sector_size:None,model:None,serial:None,bus_type_raw:None,image_metadata,warnings:vec!["Experimental ewf 0.4.10 backend; segment discovery delegated to library. Full-image stored hashes have not been verified. Geometry and ordered segment list are not exposed by this adapter.".into()]};
        Ok(Self { reader, info })
    }
}
impl Source for EwfSource {
    fn info(&self) -> &SourceInfo {
        &self.info
    }
    fn read_exact_at(&self, offset: u64, b: &mut [u8]) -> Result<()> {
        if checked_add(offset, b.len() as u64)? > self.info.size {
            return Err(malformed(offset, "EWF read exceeds logical image bounds"));
        }
        let mut done = 0;
        while done < b.len() {
            let n = self
                .reader
                .read_at(&mut b[done..], checked_add(offset, done as u64)?)
                .map_err(|e| Error::Input(format!("EWF read: {e}")))?;
            if n == 0 || n > b.len() - done {
                return Err(malformed(offset + done as u64, "short EWF read"));
            }
            done += n;
        }
        Ok(())
    }
}
