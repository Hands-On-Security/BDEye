// Copyright (C) 2026 Pascal Gujer, Hands-On Security.
// SPDX-License-Identifier: GPL-3.0-only
// Additional author-attribution term: see LICENSE-NOTICE.md.
//! Pairwise comparisons are observations, never authoritative-copy selection.
use crate::MetadataCopy;
use serde::Serialize;
use serde_json::Value;
#[derive(Debug, Clone, Serialize)]
pub struct FieldDifference {
    pub path: String,
    pub left: Value,
    pub right: Value,
}
#[derive(Debug, Clone, Serialize)]
pub struct CopyComparison {
    pub left_copy: usize,
    pub right_copy: usize,
    pub byte_identical: bool,
    pub field_differences: Vec<FieldDifference>,
    pub differences_truncated: bool,
}
fn normalized(copy: &MetadataCopy) -> Value {
    fn clean(v: &mut Value) {
        match v {
            Value::Object(m) => {
                for k in [
                    "source_offset",
                    "metadata_offset",
                    "partition_offset",
                    "raw_hex",
                    "raw_header_hex",
                    "backup_record_offsets",
                    "account_hint_offsets",
                    "protector_source_offset",
                    "sealed_blob_source_offset",
                    "pcr_info_source_offset",
                ] {
                    m.remove(k);
                }
                for v in m.values_mut() {
                    clean(v);
                }
            }
            Value::Array(a) => {
                for v in a {
                    clean(v);
                }
            }
            _ => {}
        }
    }
    let mut v = serde_json::json!({"header":copy.header,"dataset":copy.dataset,"validation":copy.validation_datums,"validation_padding":copy.validation_padding,"errors":copy.errors});
    clean(&mut v);
    v
}
fn diff(a: &Value, b: &Value, path: String, out: &mut Vec<FieldDifference>) {
    if a == b || out.len() >= 4096 {
        return;
    }
    match (a, b) {
        (Value::Object(x), Value::Object(y)) => {
            let keys: std::collections::BTreeSet<_> = x.keys().chain(y.keys()).collect();
            for k in keys {
                diff(
                    x.get(k).unwrap_or(&Value::Null),
                    y.get(k).unwrap_or(&Value::Null),
                    format!("{path}.{k}"),
                    out,
                );
            }
        }
        (Value::Array(x), Value::Array(y)) => {
            for i in 0..x.len().max(y.len()) {
                diff(
                    x.get(i).unwrap_or(&Value::Null),
                    y.get(i).unwrap_or(&Value::Null),
                    format!("{path}[{i}]"),
                    out,
                );
            }
        }
        _ => out.push(FieldDifference {
            path,
            left: a.clone(),
            right: b.clone(),
        }),
    }
}
pub fn compare_copies(copies: &[MetadataCopy]) -> Vec<CopyComparison> {
    let mut result = vec![];
    for i in 0..copies.len() {
        for j in i + 1..copies.len() {
            let a = &copies[i];
            let b = &copies[j];
            let mut fields = vec![];
            if a.sha256 != b.sha256 {
                diff(&normalized(a), &normalized(b), "$".into(), &mut fields);
            }
            result.push(CopyComparison {
                left_copy: a.number,
                right_copy: b.number,
                byte_identical: a.sha256 == b.sha256 && a.captured_size > 0,
                differences_truncated: fields.len() == 4096,
                field_differences: fields,
            });
        }
    }
    result
}
