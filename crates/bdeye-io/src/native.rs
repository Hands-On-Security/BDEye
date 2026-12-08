// Copyright (C) 2026 Pascal Gujer, Hands-On Security.
// SPDX-License-Identifier: GPL-3.0-only
// Additional author-attribution term: see LICENSE-NOTICE.md.
//! Query-only native interfaces. No write/control-changing IOCTLs are issued.
use super::SourceInfo;
use bdeye_types::{Error, Result};
use std::fs::File;

#[cfg(unix)]
pub fn query(file: &File, info: &mut SourceInfo) -> Result<()> {
    use std::os::fd::AsRawFd;
    let fd = file.as_raw_fd();
    #[cfg(target_os = "linux")]
    {
        let mut size = 0u64;
        let mut logical = 0u32;
        let mut physical = 0u32;
        // SAFETY: read-only block queries, live fd, outputs match kernel ABI sizes.
        unsafe {
            if libc::ioctl(fd, 0x80081272u64 as libc::Ioctl, &mut size) < 0 {
                return Err(std::io::Error::last_os_error().into());
            }
            if libc::ioctl(fd, 0x1268u64 as libc::Ioctl, &mut logical) == 0 {
                info.logical_sector_size = Some(logical);
            }
            if libc::ioctl(fd, 0x127bu64 as libc::Ioctl, &mut physical) == 0 {
                info.physical_sector_size = Some(physical);
            }
        }
        info.size = size;
        linux_identity(file, info);
    }
    #[cfg(target_os = "macos")]
    {
        let mut count = 0u64;
        let mut logical = 0u32;
        let mut physical = 0u32;
        // SAFETY: DKIOCGETBLOCKSIZE/COUNT/PHYSICALBLOCKSIZE are output-only queries.
        unsafe {
            if libc::ioctl(fd, 0x40046418, &mut logical) < 0
                || libc::ioctl(fd, 0x40086419, &mut count) < 0
            {
                return Err(std::io::Error::last_os_error().into());
            }
            if libc::ioctl(fd, 0x4004644d, &mut physical) == 0 {
                info.physical_sector_size = Some(physical);
            }
        }
        info.logical_sector_size = Some(logical);
        info.size = bdeye_types::checked_mul(count, u64::from(logical))?;
    }
    if info.size == 0 {
        return Err(Error::Unsupported("device length unavailable".into()));
    }
    Ok(())
}
#[cfg(windows)]
#[link(name = "kernel32")]
extern "system" {
    fn DeviceIoControl(
        h: *mut std::ffi::c_void,
        c: u32,
        i: *const std::ffi::c_void,
        il: u32,
        o: *mut std::ffi::c_void,
        ol: u32,
        r: *mut u32,
        v: *mut std::ffi::c_void,
    ) -> i32;
    fn GetLogicalDrives() -> u32;
    fn GetDriveTypeW(root: *const u16) -> u32;
}
#[cfg(windows)]
fn call(file: &File, code: u32, input: &[u8], output: &mut [u8]) -> Result<usize> {
    use std::os::windows::io::AsRawHandle;
    let mut n = 0;
    // SAFETY: synchronous call with live file handle and bounded owned buffers.
    let ok = unsafe {
        DeviceIoControl(
            file.as_raw_handle(),
            code,
            input.as_ptr().cast(),
            input.len() as u32,
            output.as_mut_ptr().cast(),
            output.len() as u32,
            &mut n,
            std::ptr::null_mut(),
        )
    };
    if ok == 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    Ok((n as usize).min(output.len()))
}
/// Zero desired access only permits device attribute queries; no data can be read.
#[cfg(windows)]
fn open_query(path: &str) -> std::io::Result<File> {
    use std::os::windows::fs::OpenOptionsExt;
    std::fs::OpenOptions::new()
        .access_mode(0)
        .share_mode(3)
        .open(path)
}
#[cfg(windows)]
pub fn list_devices() -> Vec<super::DevicePath> {
    let letters = drive_letters();
    let mut devices = Vec::new();
    // Disk numbers can have gaps after removals, so probe a fixed range.
    for n in 0..64u32 {
        let path = format!(r"\\.\PhysicalDrive{n}");
        if open_query(&path).is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound) {
            continue;
        }
        let drive_letters = letters
            .iter()
            .filter(|(disk, _)| *disk == n)
            .map(|(_, l)| l.clone())
            .collect();
        devices.push(super::DevicePath {
            path,
            drive_letters,
        });
    }
    devices
}
/// Maps each fixed/removable drive letter to the disk extents of its volume.
#[cfg(windows)]
fn drive_letters() -> Vec<(u32, super::DriveLetter)> {
    // SAFETY: no arguments; returns a bitmask of present drive letters.
    let mask = unsafe { GetLogicalDrives() };
    let mut letters = Vec::new();
    for letter in (b'A'..=b'Z').filter(|l| mask & (1 << (l - b'A')) != 0) {
        let letter = format!("{}:", letter as char);
        let root: Vec<u16> = format!("{letter}\\\0").encode_utf16().collect();
        // SAFETY: NUL-terminated UTF-16 root path that outlives the call.
        // Only DRIVE_REMOVABLE (2) and DRIVE_FIXED (3) are disk-backed; this also skips
        // network drives, whose opens can block.
        if !matches!(unsafe { GetDriveTypeW(root.as_ptr()) }, 2 | 3) {
            continue;
        }
        let Ok(volume) = open_query(&format!(r"\\.\{letter}")) else {
            continue;
        };
        // IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS: count at +0, 24-byte extents from +8
        // with disk number at +0 and starting offset at +8.
        let mut out = [0u8; 8 + 24 * 16];
        let Ok(n) = call(&volume, 0x0056_0000, &[], &mut out) else {
            continue;
        };
        let count = u32::from_le_bytes(out[0..4].try_into().unwrap()) as usize;
        for extent in out.get(8..n).unwrap_or(&[]).chunks_exact(24).take(count) {
            letters.push((
                u32::from_le_bytes(extent[0..4].try_into().unwrap()),
                super::DriveLetter {
                    letter: letter.clone(),
                    offset: u64::from_le_bytes(extent[8..16].try_into().unwrap()),
                },
            ));
        }
    }
    letters
}
#[cfg(target_os = "linux")]
pub fn list_devices() -> Vec<super::DevicePath> {
    let Ok(entries) = std::fs::read_dir("/sys/block") else {
        return Vec::new();
    };
    let mut names: Vec<String> = entries
        .flatten()
        .filter_map(|e| e.file_name().into_string().ok())
        .filter(|n| !n.starts_with("ram") && !n.starts_with("zram"))
        .filter(|n| {
            std::fs::read_to_string(format!("/sys/block/{n}/size")).is_ok_and(|s| s.trim() != "0")
        })
        .collect();
    names.sort();
    names
        .into_iter()
        .map(|n| super::DevicePath {
            path: format!("/dev/{n}"),
            drive_letters: Vec::new(),
        })
        .collect()
}
#[cfg(target_os = "macos")]
pub fn list_devices() -> Vec<super::DevicePath> {
    let Ok(entries) = std::fs::read_dir("/dev") else {
        return Vec::new();
    };
    // Whole disks only: diskN, not partitions such as diskNsM.
    let mut disks: Vec<u32> = entries
        .flatten()
        .filter_map(|e| e.file_name().to_str()?.strip_prefix("disk")?.parse().ok())
        .collect();
    disks.sort_unstable();
    disks
        .into_iter()
        .map(|n| super::DevicePath {
            path: format!("/dev/rdisk{n}"),
            drive_letters: Vec::new(),
        })
        .collect()
}
#[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
pub fn list_devices() -> Vec<super::DevicePath> {
    Vec::new()
}
#[cfg(windows)]
pub fn query(file: &File, info: &mut SourceInfo) -> Result<()> {
    let mut length = [0u8; 8];
    let n = call(file, 0x0007405c, &[], &mut length)?;
    if n != 8 {
        return Err(Error::Unsupported("short disk length query".into()));
    }
    info.size = u64::from_le_bytes(length);
    if info.size == 0 || info.size > i64::MAX as u64 {
        return Err(Error::Unsupported("invalid device length".into()));
    }
    let mut geometry = [0u8; 256];
    for code in [0x000700a0, 0x00070000] {
        if let Ok(n) = call(file, code, &[], &mut geometry) {
            if n >= 24 {
                let sector = u32::from_le_bytes(geometry[20..24].try_into().unwrap());
                if super::validate_sector(sector).is_ok() {
                    info.logical_sector_size = Some(sector);
                    break;
                }
            }
        }
    }
    // STORAGE_ACCESS_ALIGNMENT_DESCRIPTOR: logical/physical sector at +16/+20.
    let mut q = [0u8; 12];
    q[..4].copy_from_slice(&6u32.to_le_bytes());
    let mut a = [0u8; 32];
    if let Ok(n) = call(file, 0x002d1400, &q, &mut a) {
        if n >= 24 {
            let logical = u32::from_le_bytes(a[16..20].try_into().unwrap());
            let physical = u32::from_le_bytes(a[20..24].try_into().unwrap());
            if super::validate_sector(logical).is_ok() {
                info.logical_sector_size = Some(logical);
            }
            if super::validate_sector(physical).is_ok() {
                info.physical_sector_size = Some(physical);
            }
        }
    }
    q[..4].fill(0);
    let mut d = vec![0u8; 65536];
    match call(file, 0x002d1400, &q, &mut d) {
        Ok(n) if n >= 36 => {
            d.truncate(n);
            let b = bdeye_types::Bytes::new(&d, 0);
            let string = |at: usize| -> Option<String> {
                let off = b.u32(at).ok()? as usize;
                if off == 0 {
                    return None;
                }
                let s = d.get(off..)?;
                let end = s.iter().position(|v| *v == 0)?;
                Some(String::from_utf8_lossy(&s[..end]).trim().to_string())
            };
            info.model = string(16);
            info.serial = string(24);
            info.bus_type_raw = b.u32(28).ok();
        }
        _ => info
            .warnings
            .push("optional storage device descriptor unavailable".into()),
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn linux_identity(file: &File, info: &mut SourceInfo) {
    use std::os::unix::fs::MetadataExt;
    let Ok(metadata) = file.metadata() else {
        return;
    };
    let dev = metadata.rdev();
    let path = std::path::PathBuf::from(format!(
        "/sys/dev/block/{}:{}",
        libc::major(dev),
        libc::minor(dev)
    ));
    let Ok(path) = std::fs::canonicalize(path) else {
        return;
    };
    fn text(p: std::path::PathBuf) -> Option<String> {
        use std::io::Read;
        let mut s = String::new();
        std::fs::File::open(p)
            .ok()?
            .take(4096)
            .read_to_string(&mut s)
            .ok()?;
        let s = s.trim();
        (!s.is_empty()).then(|| s.to_string())
    }
    for parent in path.ancestors().take(4) {
        if info.model.is_none() {
            info.model = text(parent.join("device/model")).or_else(|| text(parent.join("model")));
        }
        if info.serial.is_none() {
            info.serial =
                text(parent.join("device/serial")).or_else(|| text(parent.join("serial")));
        }
    }
}
