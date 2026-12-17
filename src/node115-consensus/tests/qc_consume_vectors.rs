//! Replays the node #115 vectors of RE-008-node115-qc-consume-emulation against the
//! QC consumer model. Every expected outcome below comes from interpreting the target
//! bytes of 0x2e08750, 0x2e1fe30 and 0x24c5f50 (see that packet's verify.py); this
//! file only parses the retained TSV files.

use std::collections::BTreeMap;

use node115_consensus::{
    Address, Certificate, HotStuffVoteState, ProposerProvider, QcSummary, RoundState,
    nested_certificate::sigmap::{SigMap, SigRow},
    voting::StoredQc,
};

const RECORD: &str =
    include_str!("../../../research/work-items/RE-008-node115-qc-consume-emulation/record.tsv");
const PROCESS: &str =
    include_str!("../../../research/work-items/RE-008-node115-qc-consume-emulation/process.tsv");

struct Leader;
impl ProposerProvider for Leader {
    fn proposer_for_round(&self, _: u64) -> Option<Address> {
        Some([1; 20])
    }
}

fn hex32(text: &str) -> [u8; 32] {
    assert_eq!(text.len(), 64, "hash width: {text}");
    let mut out = [0u8; 32];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&text[2 * i..2 * i + 2], 16).unwrap();
    }
    out
}

fn rows(text: &str) -> BTreeMap<u64, [u8; 32]> {
    if text == "-" {
        return BTreeMap::new();
    }
    text.split(',')
        .map(|pair| {
            let (key, value) = pair.split_once('=').unwrap();
            (key.parse().unwrap(), hex32(value))
        })
        .collect()
}

/// Rows of the table body keyed by the header names.
fn table(text: &str) -> Vec<BTreeMap<&str, &str>> {
    let mut lines = text.lines();
    let header: Vec<&str> = lines.next().unwrap().split('\t').collect();
    lines
        .map(|line| {
            let cells: Vec<&str> = line.split('\t').collect();
            assert_eq!(cells.len(), header.len(), "{line}");
            header.iter().copied().zip(cells).collect()
        })
        .collect()
}

#[test]
fn certified_hash_check_matches_emulated_lookups() {
    let vectors = table(RECORD);
    assert_eq!(vectors.len(), 35);
    for v in vectors {
        let id = v["id"];
        let before = rows(v["rows"]);
        let key: u64 = v["key"].parse().unwrap();
        let hash = hex32(v["hash"]);
        let mut state = HotStuffVoteState {
            certified_blocks: before.clone(),
            ..HotStuffVoteState::default()
        };
        let alert = state.record_qc_and_check_equivocation(QcSummary {
            round: key,
            block_hash: hash,
        });
        match v["outcome"] {
            "equal" => {
                assert!(alert.is_none(), "{id}");
                assert_eq!(state.certified_blocks, before, "{id}");
            }
            "conflict" => {
                let alert = alert.unwrap_or_else(|| panic!("{id}: no alert"));
                assert_eq!(alert.round, key, "{id}");
                assert_eq!(alert.conflicting_hash, hash, "{id}");
                assert_eq!(alert.existing_hash, hex32(v["existing"]), "{id}");
                assert_eq!(state.certified_blocks, before, "{id}: conflict must not store");
            }
            "miss" => {
                // Native hands (key, hash) to the FIFO upsert 0x2cacdb0 at owner +0xa0.
                // The model's insert equals it only while the queue stays within its limit.
                assert!(alert.is_none(), "{id}");
                let mut after = before.clone();
                after.insert(key, hash);
                assert_eq!(state.certified_blocks, after, "{id}");
            }
            other => panic!("{id}: unexpected outcome {other}"),
        }
    }
}

fn sigs(text: &str, marker: u8) -> SigMap {
    let row = |i: usize| SigRow {
        key: [marker.wrapping_add(i as u8); 20],
        sig: [marker; 65],
    };
    let (kind, rest) = text.split_once(':').unwrap();
    let count: usize = rest.split(',').next().unwrap().split_once('=').unwrap().1.parse().unwrap();
    match kind {
        "ring" => SigMap::ring((0..count).map(row).collect(), 0, count).unwrap(),
        "tree" => SigMap::tree((0..count).map(row)),
        other => panic!("sig form {other}"),
    }
}

fn certificate(round: u64, hash: &str, form: &str, marker: u8) -> Certificate {
    Certificate {
        sigs: sigs(form, marker),
        pair: [u64::from(marker), 77],
        f30: round,
        f38: 19,
        f40: 99,
        hash: hex32(hash),
    }
}

#[test]
fn process_qc_matches_emulated_consumption() {
    let vectors = table(PROCESS);
    assert_eq!(vectors.len(), 15);
    for v in vectors {
        let id = v["id"];
        let high: u64 = v["highest_round"].parse().unwrap();
        let round: u64 = v["qc_round"].parse().unwrap();
        let old = certificate(high, v["highest_hash"], v["highest_sigs"], 1);
        let new = certificate(round, v["qc_hash"], v["qc_sigs"], 2);
        let before = rows(v["cache_rows"]);
        let mut state = HotStuffVoteState {
            highest_qc: Some(StoredQc::Full(old.clone())),
            certified_blocks: before.clone(),
            ..HotStuffVoteState::default()
        };
        let mut rounds = RoundState::<Certificate>::new([1; 20], 0);
        let out = state.process_certificate(&mut rounds, &Leader, new.clone());

        let replaced = v["replaced"] == "yes";
        assert_eq!(out.updated_highest_qc, replaced, "{id}");
        let kept = if replaced { &new } else { &old };
        assert_eq!(state.highest_certificate(), Some(kept), "{id}");

        let effects: Vec<&str> = v["effects"].split(';').collect();
        let advances: Vec<&&str> = effects.iter().filter(|e| e.starts_with("advance:")).collect();
        assert_eq!(advances.len(), 1, "{id}: exactly one advance call");
        // The emulated call passes the QC round and TC tag 0x8000000000000001 (absent).
        assert_eq!(*advances[0], format!("advance:{round}:0x8000000000000001"), "{id}");
        assert!(out.advance.advanced && out.advance.transition_kind.is_none(), "{id}");
        assert_eq!(rounds.round, round.saturating_add(1), "{id}");

        let logged = effects.iter().find_map(|e| e.strip_prefix("log:"));
        match (logged, &out.equivocation_alert) {
            (Some(prefix), Some(alert)) => {
                assert!(hex::encode(alert.existing_hash).starts_with(prefix), "{id}");
                assert_eq!(state.certified_blocks, before, "{id}");
            }
            (None, None) => {
                let mut after = before.clone();
                if effects.contains(&"upsert") {
                    after.insert(round, new.hash);
                }
                assert_eq!(state.certified_blocks, after, "{id}");
            }
            _ => panic!("{id}: alert disagrees with the emulated log call"),
        }
    }
}

mod hex {
    pub fn encode(bytes: [u8; 32]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }
}
