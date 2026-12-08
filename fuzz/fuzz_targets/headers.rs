#![no_main]
// Copyright (C) 2026 Pascal Gujer, Hands-On Security.
// SPDX-License-Identifier: GPL-3.0-only
// Additional author-attribution term: see LICENSE-NOTICE.md.
use libfuzzer_sys::fuzz_target;
fuzz_target!(|data: &[u8]| if data.len() <= 1048576 {
    let _ = bdeye_bitlocker::parse_volume_header(data, 0);
    let source = bdeye_io::MemorySource::new(data.to_vec());
    let _ = bdeye_partition::discover(&source);
    let _ = bdeye_bitlocker::inspect(&source, 0);
});
