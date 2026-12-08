// Copyright (C) 2026 Pascal Gujer, Hands-On Security.
// SPDX-License-Identifier: GPL-3.0-only
// Additional author-attribution term: see LICENSE-NOTICE.md.
use std::{
    env,
    process::Command,
    time::{SystemTime, UNIX_EPOCH},
};
fn git(args: &[&str]) -> Option<String> {
    let root = std::path::PathBuf::from(env::var("CARGO_MANIFEST_DIR").ok()?).join("../..");
    let result = Command::new("git")
        .args(args)
        .current_dir(root)
        .output()
        .ok()?;
    result
        .status
        .success()
        .then(|| String::from_utf8_lossy(&result.stdout).trim().to_string())
}
fn main() {
    println!("cargo:rerun-if-env-changed=SOURCE_DATE_EPOCH");
    println!("cargo:rerun-if-changed=../../.git/HEAD");
    println!("cargo:rerun-if-changed=../../.git/index");
    println!("cargo:rerun-if-changed=../../.git/refs/heads");
    println!(
        "cargo:rustc-env=BDEYE_TARGET={}",
        env::var("TARGET").unwrap()
    );
    let commit = git(&["rev-parse", "HEAD"]).unwrap_or_else(|| "unavailable".into());
    let dirty = git(&["status", "--porcelain"])
        .map(|s| (!s.is_empty()).to_string())
        .unwrap_or_else(|| "unavailable".into());
    let source_date_epoch = env::var("SOURCE_DATE_EPOCH").unwrap_or_else(|_| "unspecified".into());
    let build_id = if commit.len() >= 12 && commit.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        let suffix = if dirty == "true" { "-dirty" } else { "" };
        format!("{}{}", &commit[..12], suffix)
    } else {
        let epoch = source_date_epoch.parse::<u64>().unwrap_or_else(|_| {
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("build clock precedes Unix epoch")
                .as_secs()
        });
        format!("build-{epoch}")
    };
    println!("cargo:rustc-env=BDEYE_COMMIT={commit}");
    println!("cargo:rustc-env=BDEYE_DIRTY={dirty}");
    println!("cargo:rustc-env=BDEYE_BUILD_ID={build_id}");
    println!(
        "cargo:rustc-env=BDEYE_SOURCE_DATE_EPOCH={}",
        source_date_epoch
    );
}
