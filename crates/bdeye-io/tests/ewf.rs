#![cfg(feature = "ewf")]
// Copyright (C) 2026 Pascal Gujer, Hands-On Security.
// SPDX-License-Identifier: GPL-3.0-only
// Additional author-attribution term: see LICENSE-NOTICE.md.
/// Oracle JSON generated independently with libewf. Images remain outside Git.
#[test]
#[ignore = "requires BDEYE_EWF_CORPUS with public fixtures"]
fn compare_libewf_ranges() {
    let root =
        std::path::PathBuf::from(std::env::var("BDEYE_EWF_CORPUS").expect("set BDEYE_EWF_CORPUS"));
    let cases: serde_json::Value = serde_json::from_slice(
        include_bytes!("../../../testdata/expected/ewf-libewf-oracle.json").as_slice(),
    )
    .unwrap();
    for c in cases.as_array().unwrap() {
        let source = bdeye_io::open_source(&root.join(c["name"].as_str().unwrap()), None).unwrap();
        assert_eq!(source.info().size, c["logical_size"].as_u64().unwrap());
        for r in c["ranges"].as_array().unwrap() {
            let data = source
                .read_vec(
                    r["offset"].as_u64().unwrap(),
                    r["size"].as_u64().unwrap() as usize,
                )
                .unwrap();
            assert_eq!(bdeye_types::sha256(&data), r["sha256"].as_str().unwrap());
        }
    }
}
