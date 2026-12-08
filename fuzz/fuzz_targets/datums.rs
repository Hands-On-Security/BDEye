#![no_main]
// Copyright (C) 2026 Pascal Gujer, Hands-On Security.
// SPDX-License-Identifier: GPL-3.0-only
// Additional author-attribution term: see LICENSE-NOTICE.md.
use libfuzzer_sys::fuzz_target;
fuzz_target!(|data: &[u8]| if data.len() <= 65536 {
    let _ = bdeye_bitlocker::datum::parse_datums(data, 512, 0);
    let _ = bdeye_bitlocker::parse_dataset(data, 0);
    let _ = bdeye_bitlocker::eow::parse_descriptor(data, 0);
    let _ = bdeye_bitlocker::eow::parse_bitmap(data, 0);
});
