// Copyright (C) 2026 Pascal Gujer, Hands-On Security.
// SPDX-License-Identifier: GPL-3.0-only
// Additional author-attribution term: see LICENSE-NOTICE.md.
//! Native host queries. Dynamically loads only System32 TBS; no TPM state changes.
use super::*;
use std::ffi::c_void;
#[link(name = "kernel32")]
extern "system" {
    fn LoadLibraryExW(name: *const u16, file: *mut c_void, flags: u32) -> *mut c_void;
    fn GetProcAddress(module: *mut c_void, name: *const u8) -> *mut c_void;
    fn FreeLibrary(module: *mut c_void) -> i32;
    fn GetSystemFirmwareTable(provider: u32, id: u32, buffer: *mut c_void, size: u32) -> u32;
}
fn observation(r: &mut TpmReport, field: &str, value: u32) {
    r.observations.push(Observation {
        source: "TBS".into(),
        field: field.into(),
        raw: format!("0x{value:08x}"),
    });
}
pub fn collect(r: &mut TpmReport) {
    super::device::collect(r);
    smbios(r);
    acpi(r);
    let name: Vec<u16> = "tbs.dll\0".encode_utf16().collect();
    // SAFETY: terminated name, System32-only search; module stays live for all calls.
    let lib = unsafe { LoadLibraryExW(name.as_ptr(), std::ptr::null_mut(), 0x800) };
    if lib.is_null() {
        r.status = "unavailable".into();
        r.warnings.push(
            "System32 TBS DLL unavailable; optional WinPE TPM component may be missing".into(),
        );
        return;
    }
    let symbol = unsafe { GetProcAddress(lib, c"Tbsi_GetDeviceInfo".as_ptr().cast()) };
    if symbol.is_null() {
        r.status = "unavailable".into();
        r.warnings
            .push("Tbsi_GetDeviceInfo export unavailable".into());
    } else {
        // SAFETY: known export signature and four-UINT32 output ABI.
        let get: unsafe extern "system" fn(u32, *mut c_void) -> u32 =
            unsafe { std::mem::transmute(symbol) };
        let mut info = [2u32, 0, 0, 0];
        let status = unsafe { get(16, info.as_mut_ptr().cast()) };
        observation(r, "device_info_return_code", status);
        if status == 0 {
            r.status = "present".into();
            r.specification = Some(
                match info[1] {
                    1 => "1.2",
                    2 => "2.0",
                    _ => "Unknown",
                }
                .into(),
            );
            for (field, value) in [
                "struct_version",
                "tpm_version",
                "reserved_interface",
                "reserved_revision",
            ]
            .iter()
            .zip(info)
            {
                observation(r, field, value);
            }
            if [1, 2].contains(&info[1]) {
                properties(lib, r, info[1]);
            }
        } else {
            r.status = if status == 0x8028400f {
                "not_found"
            } else {
                "query_failed"
            }
            .into();
        }
    }
    // SAFETY: all calls finished; no function pointers escape this module lifetime.
    unsafe {
        FreeLibrary(lib);
    }
}
fn properties(lib: *mut c_void, r: &mut TpmReport, version: u32) {
    // SAFETY: module is live, symbols NUL-terminated and checked before transmute.
    let (a, b, c) = unsafe {
        (
            GetProcAddress(lib, c"Tbsi_Context_Create".as_ptr().cast()),
            GetProcAddress(lib, c"Tbsip_Submit_Command".as_ptr().cast()),
            GetProcAddress(lib, c"Tbsip_Context_Close".as_ptr().cast()),
        )
    };
    if a.is_null() || b.is_null() || c.is_null() {
        r.warnings
            .push("TBS capability-query exports unavailable".into());
        return;
    }
    type Create = unsafe extern "system" fn(*const u32, *mut *mut c_void) -> u32;
    type Submit =
        unsafe extern "system" fn(*mut c_void, u32, u32, *const u8, u32, *mut u8, *mut u32) -> u32;
    type Close = unsafe extern "system" fn(*mut c_void) -> u32;
    let (create, submit, close): (Create, Submit, Close) = unsafe {
        (
            std::mem::transmute::<*mut c_void, Create>(a),
            std::mem::transmute::<*mut c_void, Submit>(b),
            std::mem::transmute::<*mut c_void, Close>(c),
        )
    };
    let params = if version == 2 { [2u32, 4] } else { [1u32, 0] };
    let mut ctx = std::ptr::null_mut();
    // SAFETY: params is TBS_CONTEXT_PARAMS2, includeTpm20 set; valid output pointer.
    let rc = unsafe { create(params.as_ptr(), &mut ctx) };
    observation(r, "context_create_return_code", rc);
    if rc != 0 {
        return;
    }
    let commands: Vec<Vec<u8>> = if version == 2 {
        vec![vec![
            0x80, 1, 0, 0, 0, 22, 0, 0, 1, 0x7a, 0, 0, 0, 6, 0, 0, 1, 5, 0, 0, 0, 8,
        ]]
    } else {
        // TPM 1.2 GetCapability: manufacturer property and version structure only.
        vec![
            vec![
                0, 0xc1, 0, 0, 0, 22, 0, 0, 0, 0x65, 0, 0, 0, 5, 0, 0, 0, 4, 0, 0, 1, 3,
            ],
            vec![
                0, 0xc1, 0, 0, 0, 18, 0, 0, 0, 0x65, 0, 0, 0, 0x1a, 0, 0, 0, 0,
            ],
        ]
    };
    for (index, command) in commands.iter().enumerate() {
        let mut response = [0u8; 4096];
        let mut length = response.len() as u32;
        // SAFETY: fixed GetCapability requests, no authorization/state changes; live context, bounded buffers.
        let rc = unsafe {
            submit(
                ctx,
                0,
                200,
                command.as_ptr(),
                command.len() as u32,
                response.as_mut_ptr(),
                &mut length,
            )
        };
        observation(r, "submit_return_code", rc);
        if rc == 0 {
            if let Some(data) = response.get(..length as usize) {
                let result = if version == 2 {
                    capability::apply_properties(r, data)
                } else {
                    capability::apply_tpm12(r, data, index == 1)
                };
                if let Err(e) = result {
                    r.warnings.push(e.to_string());
                }
            } else {
                r.warnings.push("TBS returned oversized result".into());
            }
        }
    }
    let rc = unsafe { close(ctx) };
    if rc != 0 {
        observation(r, "context_close_return_code", rc);
    }
}
fn acpi(r: &mut TpmReport) {
    // SAFETY: output-only firmware query; initial call requests length, capped at 1 MiB.
    let size = unsafe { GetSystemFirmwareTable(0x41435049, 0x324d5054, std::ptr::null_mut(), 0) };
    if !(52..=1024 * 1024).contains(&size) {
        r.warnings.push("ACPI TPM2 table unavailable".into());
        return;
    }
    let mut bytes = vec![0u8; size as usize];
    let got =
        unsafe { GetSystemFirmwareTable(0x41435049, 0x324d5054, bytes.as_mut_ptr().cast(), size) };
    if got != size {
        r.warnings.push("ACPI TPM2 query size changed".into());
        return;
    }
    r.observations.push(Observation {
        source: "GetSystemFirmwareTable".into(),
        field: "ACPI_TPM2_raw_hex".into(),
        raw: hex::encode(&bytes),
    });
    let b = bdeye_types::Bytes::new(&bytes, 0);
    if bytes.get(..4) != Some(b"TPM2")
        || b.u32(4).ok() != Some(size)
        || bytes.iter().fold(0u8, |s, v| s.wrapping_add(*v)) != 0
    {
        r.warnings
            .push("ACPI TPM2 header/checksum invalid; no semantic interpretation".into());
        return;
    }
    if let Ok(method) = b.u32(48) {
        r.observations.push(Observation {
            source: "ACPI TPM2".into(),
            field: "start_method_raw".into(),
            raw: format!("0x{method:08x}"),
        });
        r.classification_evidence.push("ACPI TPM2 start method is interface evidence; it does not by itself distinguish discrete from firmware TPM".into());
    }
}

fn smbios(r: &mut TpmReport) {
    // SAFETY: read-only firmware table query, output bounded to 1 MiB.
    let n = unsafe { GetSystemFirmwareTable(0x52534d42, 0, std::ptr::null_mut(), 0) };
    if !(8..=1024 * 1024).contains(&n) {
        r.warnings.push("SMBIOS table unavailable".into());
        return;
    }
    let mut data = vec![0u8; n as usize];
    if unsafe { GetSystemFirmwareTable(0x52534d42, 0, data.as_mut_ptr().cast(), n) } != n {
        return;
    }
    match super::firmware::smbios(&data) {
        Ok(v) => r.observations.extend(v),
        Err(e) => r.warnings.push(e.to_string()),
    }
}
