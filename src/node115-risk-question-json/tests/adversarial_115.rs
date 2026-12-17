// SPDX-License-Identifier: MIT
#![forbid(unsafe_code)]

use serde::Serialize;
use std::collections::BTreeSet;
use std::process::Command;

#[derive(Serialize, Default)]
struct WireQuestion {
    #[serde(rename = "N")]
    name: String,
    #[serde(rename = "D")]
    description: String,
    #[serde(rename = "u")]
    fallback: u64,
    #[serde(rename = "o")]
    outcomes: BTreeSet<u64>,
    #[serde(rename = "so")]
    settled: BTreeSet<(u64, u64)>,
}

#[test]
fn risk_question_json_binary_exits_cleanly() {
    let out = Command::new(env!("CARGO_BIN_EXE_risk_question_json"))
        .output()
        .expect("run risk_question_json");
    assert!(
        out.status.success(),
        "risk_question_json failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(out.stderr.is_empty());
}

#[test]
fn pretty_question_json_preserves_node115_field_renames_and_btreeset_order() {
    let q = WireQuestion {
        name: "q1".into(),
        description: "desc".into(),
        fallback: u64::MAX,
        outcomes: BTreeSet::from([3, 1, 2]),
        settled: BTreeSet::from([(2, 20), (1, 10)]),
    };
    let rendered = serde_json::to_string_pretty(&q).expect("pretty serialize");
    let parsed: serde_json::Value = serde_json::from_str(&rendered).expect("valid json");
    assert_eq!(parsed["N"], "q1");
    assert_eq!(parsed["D"], "desc");
    assert_eq!(parsed["u"], serde_json::json!(u64::MAX));
    assert_eq!(parsed["o"], serde_json::json!([1, 2, 3]));
    assert_eq!(parsed["so"], serde_json::json!([[1, 10], [2, 20]]));
}
