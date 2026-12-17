// SPDX-License-Identifier: MIT
#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::process::Command;

#[derive(Serialize, Deserialize, Debug, PartialEq, Eq)]
struct WireQuestionRmp {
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
fn risk_question_rmp_binary_exits_cleanly() {
    let out = Command::new(env!("CARGO_BIN_EXE_risk_question_rmp"))
        .output()
        .expect("run risk_question_rmp");
    assert!(
        out.status.success(),
        "risk_question_rmp failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(out.stderr.is_empty());
}

#[test]
fn question_rmp_named_and_positional_roundtrip_and_truncation_rejection() {
    let q = WireQuestionRmp {
        name: "q1".into(),
        description: "desc".into(),
        fallback: u64::MAX,
        outcomes: BTreeSet::from([3, 1, 2]),
        settled: BTreeSet::from([(2, 20), (1, 10)]),
    };
    let named = rmp_serde::to_vec_named(&q).expect("named encode");
    assert_eq!(rmp_serde::from_slice::<WireQuestionRmp>(&named).unwrap(), q);
    let pos = rmp_serde::to_vec(&q).expect("positional encode");
    assert_eq!(rmp_serde::from_slice::<WireQuestionRmp>(&pos).unwrap(), q);
    // Truncated MessagePack payload must be rejected.
    assert!(rmp_serde::from_slice::<WireQuestionRmp>(&named[..named.len() - 1]).is_err());
}
