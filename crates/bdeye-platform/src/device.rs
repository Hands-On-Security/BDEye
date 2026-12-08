// Copyright (C) 2026 Pascal Gujer, Hands-On Security.
// SPDX-License-Identifier: GPL-3.0-only
// Additional author-attribution term: see LICENSE-NOTICE.md.
//! Optional native device inventory. No device is opened and no property is set.
use super::{Observation, TpmReport};
use std::ffi::c_void;
#[repr(C)]
#[derive(Clone, Copy)]
struct Guid {
    a: u32,
    b: u16,
    c: u16,
    d: [u8; 8],
}
#[repr(C)]
struct DeviceInfo {
    size: u32,
    class: Guid,
    instance: u32,
    reserved: usize,
}
#[link(name = "kernel32")]
extern "system" {
    fn LoadLibraryExW(name: *const u16, file: *mut c_void, flags: u32) -> *mut c_void;
    fn GetProcAddress(module: *mut c_void, name: *const u8) -> *mut c_void;
    fn FreeLibrary(module: *mut c_void) -> i32;
    fn GetLastError() -> u32;
}
pub fn collect(r: &mut TpmReport) {
    #[cfg(target_arch = "x86_64")]
    {
        // SAFETY: CPUID leaf 0 is available on every x86_64 CPU.
        let v = unsafe { std::arch::x86_64::__cpuid(0) };
        let bytes = [
            v.ebx.to_le_bytes(),
            v.edx.to_le_bytes(),
            v.ecx.to_le_bytes(),
        ]
        .concat();
        r.observations.push(Observation {
            source: "CPUID".into(),
            field: "platform_cpu_vendor".into(),
            raw: String::from_utf8_lossy(&bytes).into(),
        });
    }
    let name: Vec<_> = "setupapi.dll\0".encode_utf16().collect();
    // SAFETY: library loaded only from System32 and retained until all pointers expire.
    let lib = unsafe { LoadLibraryExW(name.as_ptr(), std::ptr::null_mut(), 0x800) };
    if lib.is_null() {
        r.warnings
            .push("optional SetupAPI device inventory unavailable".into());
        return;
    }
    type Get = unsafe extern "system" fn(*const Guid, *const u16, *mut c_void, u32) -> *mut c_void;
    type Enum = unsafe extern "system" fn(*mut c_void, u32, *mut DeviceInfo) -> i32;
    type Property = unsafe extern "system" fn(
        *mut c_void,
        *mut DeviceInfo,
        u32,
        *mut u32,
        *mut u8,
        u32,
        *mut u32,
    ) -> i32;
    type Instance =
        unsafe extern "system" fn(*mut c_void, *mut DeviceInfo, *mut u16, u32, *mut u32) -> i32;
    type Destroy = unsafe extern "system" fn(*mut c_void) -> i32;
    let symbols = [
        c"SetupDiGetClassDevsW",
        c"SetupDiEnumDeviceInfo",
        c"SetupDiGetDeviceRegistryPropertyW",
        c"SetupDiGetDeviceInstanceIdW",
        c"SetupDiDestroyDeviceInfoList",
    ]
    .map(|s| unsafe { GetProcAddress(lib, s.as_ptr().cast()) });
    if symbols.iter().any(|p| p.is_null()) {
        r.warnings
            .push("optional SetupAPI exports unavailable".into());
        unsafe {
            FreeLibrary(lib);
        }
        return;
    }
    // SAFETY: checked exports have the documented Windows ABI signatures above.
    let (get, en, prop, instance, destroy): (Get, Enum, Property, Instance, Destroy) = unsafe {
        (
            std::mem::transmute::<*mut c_void, Get>(symbols[0]),
            std::mem::transmute::<*mut c_void, Enum>(symbols[1]),
            std::mem::transmute::<*mut c_void, Property>(symbols[2]),
            std::mem::transmute::<*mut c_void, Instance>(symbols[3]),
            std::mem::transmute::<*mut c_void, Destroy>(symbols[4]),
        )
    };
    let class = Guid {
        a: 0xd94ee5d8,
        b: 0xd189,
        c: 0x4994,
        d: [0x83, 0xd2, 0xf6, 0x8d, 0x7d, 0x41, 0xb0, 0xe6],
    };
    let set = unsafe { get(&class, std::ptr::null(), std::ptr::null_mut(), 2) };
    if set as isize == -1 {
        r.warnings
            .push("SecurityDevices class inventory unavailable".into());
        unsafe {
            FreeLibrary(lib);
        }
        return;
    }
    for n in 0..256 {
        let mut dev = DeviceInfo {
            size: std::mem::size_of::<DeviceInfo>() as u32,
            class,
            instance: 0,
            reserved: 0,
        };
        if unsafe { en(set, n, &mut dev) } == 0 {
            let error = unsafe { GetLastError() };
            if error != 259 {
                r.warnings
                    .push(format!("SetupAPI enumeration error {error}"));
            }
            break;
        }
        for (field, id) in [
            ("description", 0),
            ("hardware_ids", 1),
            ("compatible_ids", 2),
            ("service", 4),
            ("manufacturer", 11),
            ("friendly_name", 12),
            ("location", 13),
            ("enumerator", 22),
        ] {
            let mut buffer = [0u16; 4096];
            let mut kind = 0;
            let mut needed = 0;
            let ok = unsafe {
                prop(
                    set,
                    &mut dev,
                    id,
                    &mut kind,
                    buffer.as_mut_ptr().cast(),
                    8192,
                    &mut needed,
                )
            };
            if ok != 0 && [1, 7].contains(&kind) && needed <= 8192 && needed % 2 == 0 {
                let text = String::from_utf16_lossy(&buffer[..needed as usize / 2])
                    .trim_end_matches('\0')
                    .replace('\0', "; ");
                r.observations.push(Observation {
                    source: "SetupAPI SecurityDevices".into(),
                    field: format!("device[{n}].{field}"),
                    raw: text,
                });
            }
        }
        let mut id = [0u16; 4096];
        let mut needed = 0;
        if unsafe { instance(set, &mut dev, id.as_mut_ptr(), id.len() as u32, &mut needed) } != 0
            && needed <= 4096
        {
            r.observations.push(Observation {
                source: "SetupAPI SecurityDevices".into(),
                field: format!("device[{n}].instance_id"),
                raw: String::from_utf16_lossy(&id[..needed as usize])
                    .trim_end_matches('\0')
                    .into(),
            });
        }
        if n == 255 {
            r.warnings
                .push("device inventory capped at 256 entries".into());
        }
    }
    // SAFETY: owned inventory handle closed before unloading its function implementations.
    unsafe {
        destroy(set);
        FreeLibrary(lib);
    }
}
