//! Replays the #115 deploy adapter's account gate against
//! `registry::deploy_account_gate_allows`.
//!
//! Both files come from running the adapter `0x29467e0` from its entry in the
//! offline interpreter, with the identity lookup `0x2a8a770` running from its
//! own bytes on a one-element table and the deploy dispatcher call at
//! `0x294767d` hooked (packet
//! `research/work-items/RE-010-node115-set-sub-deployers-adapter`).
//! `gate.tsv` crosses eight record bytes +0x3c with three values of each
//! state byte (+0x7b8, +0x7b9); `records.tsv` holds the ten capture records.

use dex_registry::registry::{deploy_account_gate_allows, DEPLOY_ACCOUNT_GATE_STATUS};

const GATE: &str =
    include_str!("../../../research/work-items/RE-010-node115-set-sub-deployers-adapter/gate.tsv");
const RECORDS: &str = include_str!(
    "../../../research/work-items/RE-010-node115-set-sub-deployers-adapter/records.tsv"
);

fn refusal() -> String {
    format!("0xf:{DEPLOY_ACCOUNT_GATE_STATUS:#x}")
}

#[test]
fn gate_grid_matches_the_adapter() {
    let (mut calls, mut refusals) = (0, 0);
    for line in GATE.lines().filter(|line| !line.starts_with('#')) {
        let fields: Vec<&str> = line.split('\t').collect();
        assert_eq!(fields.len(), 4, "{line}");
        let byte = |k: usize| -> u8 { fields[k].parse().expect("decimal byte") };
        let allowed = deploy_account_gate_allows(byte(0), byte(1), byte(2));
        if fields[3] == "call" {
            assert!(allowed, "#115 calls the dispatcher: {line}");
            calls += 1;
        } else {
            assert_eq!(fields[3], refusal(), "{line}");
            assert!(!allowed, "#115 refuses with 0x185: {line}");
            refusals += 1;
        }
    }
    assert_eq!((calls, refusals), (57, 15));
}

#[test]
fn capture_records_agree() {
    let mut rows = 0;
    for line in RECORDS.lines().filter(|line| !line.starts_with('#')) {
        let fields: Vec<&str> = line.split('\t').collect();
        // "byte B; +0x7b8 X; +0x7b9 Y"
        let gate: Vec<u8> = fields[2]
            .split("; ")
            .map(|part| part.rsplit(' ').next().unwrap().parse().unwrap())
            .collect();
        let allowed = deploy_account_gate_allows(gate[0], gate[1], gate[2]);
        if fields[3].starts_with("call 0x2c47660") {
            assert!(allowed, "{line}");
        } else {
            assert_eq!(fields[3], "no call; out +0 0xf, +0x10 0x185", "{line}");
            assert!(!allowed, "{line}");
        }
        rows += 1;
    }
    assert_eq!(rows, 10);
}
