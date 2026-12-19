//! RE-012 #3911: compare `convert_peer_payloads` with the 26 runs of the #115
//! conversion 0x4fae2f0 under tools/x86_115.py.
//!
//! Vectors: research/work-items/RE-012-i3911-peer-response-conversion/vectors.tsv,
//! derived from artifacts/node/115/hl-node (SHA-256
//! a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301).
//! The cases below are the ones `verify.py` builds (`CASES`). As in the
//! replay, a payload's hash is the hash the case assigns to it, `h(n)` is 32
//! bytes of `n`, and a transaction's hash is the Keccak-256 of its bytes
//! unless the case overrides it. A transaction "with another reference" is
//! an `Arc` this test also holds (strong count 2 in the replay).
//! Every column except `drops` (the replay's scripted drop calls) is
//! compared.
use super::*;
use std::{path::PathBuf, sync::Weak};

const VECTORS: &str =
    "../../research/work-items/RE-012-i3911-peer-response-conversion/vectors.tsv";

fn h(n: u8) -> Hash {
    [n; 32]
}

#[derive(Debug)]
struct Payload {
    index: usize,
    variant: u8,
    link: Hash,
    round_a: u64,
    round: u64,
    hashes: Vec<Hash>,
}

impl LinkedPayload for Payload {
    fn tx_hashes(&self) -> &[Hash] {
        &self.hashes
    }
    fn link(&self) -> &Hash {
        &self.link
    }
    fn round(&self) -> u64 {
        if self.variant == b'a' {
            self.round_a
        } else {
            self.round
        }
    }
}

struct Tx(Vec<u8>);

impl AsRef<[u8]> for Tx {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

#[derive(Clone)]
struct Spec {
    hash: u8,
    link: u8,
    variant: u8,
    rounds: (Option<u64>, Option<u64>),
    round: u64,
    txs: Vec<Vec<u8>>,
    hashes: Option<Vec<Vec<u8>>>,
    shared: bool,
}

fn b(hash: u8, link: u8, round: u64) -> Spec {
    Spec {
        hash,
        link,
        variant: b'd',
        rounds: (None, None),
        round,
        txs: vec![],
        hashes: None,
        shared: true,
    }
}

impl Spec {
    fn v(mut self, variant: u8) -> Self {
        self.variant = variant;
        self
    }
    fn txs(mut self, txs: &[&[u8]]) -> Self {
        self.txs = txs.iter().map(|t| t.to_vec()).collect();
        self
    }
    fn hashes(mut self, of: &[&[u8]]) -> Self {
        self.hashes = Some(of.iter().map(|t| t.to_vec()).collect());
        self
    }
    /// Round at payload +0x50 and +0xa0 set separately (variant `a`).
    fn rounds(mut self, a: u64, other: u64) -> Self {
        self.rounds = (Some(a), Some(other));
        self
    }
    fn last_ref(mut self) -> Self {
        self.shared = false;
        self
    }
}

fn chain(n: usize) -> Vec<Option<Spec>> {
    (0..n)
        .map(|i| Some(b(1 + (i % 250) as u8, 1 + ((i + 1) % 250) as u8, 10)))
        .collect()
}

fn cases() -> Vec<(&'static str, Vec<Option<Spec>>, u8, u64)> {
    let max = u64::MAX;
    let two: &[&[u8]] = &[b"tx-one", &b"tx-two-".repeat(30)];
    vec![
        ("empty", vec![], 1, 0),
        ("one", vec![Some(b(1, 2, 0))], 1, 0),
        ("one_wrong_hash", vec![Some(b(2, 3, 0))], 1, 0),
        ("chain2", vec![Some(b(1, 2, 0)), Some(b(2, 3, 5))], 1, 5),
        ("chain2_variant_a", vec![Some(b(1, 2, 0).v(b'a')), Some(b(2, 3, 5).v(b'a'))], 1, 5),
        ("chain2_variant_b", vec![Some(b(1, 2, 0).v(b'b')), Some(b(2, 3, 5).v(b'b'))], 1, 5),
        ("chain2_broken", vec![Some(b(1, 2, 0)), Some(b(9, 3, 5))], 1, 5),
        (
            "chain3_broken_last",
            vec![Some(b(1, 2, 0)), Some(b(2, 3, 5)), Some(b(7, 4, 5))],
            1,
            5,
        ),
        ("round_equal_floor", vec![Some(b(1, 2, 0)), Some(b(2, 3, 5))], 1, 5),
        ("round_below_floor", vec![Some(b(1, 2, 0)), Some(b(2, 3, 4))], 1, 5),
        ("round_first_unchecked", vec![Some(b(1, 2, 0))], 1, 100),
        ("round_max_saturates", vec![Some(b(1, 2, 0)), Some(b(2, 3, max))], 1, max),
        ("round_max_below_max", vec![Some(b(1, 2, 0)), Some(b(2, 3, max))], 1, max - 1),
        (
            "variant_a_round_field",
            vec![Some(b(1, 2, 0).v(b'a')), Some(b(2, 3, 0).v(b'a').rounds(4, 9))],
            1,
            5,
        ),
        (
            "variant_a_round_field_ok",
            vec![Some(b(1, 2, 0).v(b'a')), Some(b(2, 3, 0).v(b'a').rounds(5, 0))],
            1,
            5,
        ),
        ("txs_ok", vec![Some(b(1, 2, 0).txs(two))], 1, 0),
        ("txs_empty_bytes", vec![Some(b(1, 2, 0).txs(&[b""]))], 1, 0),
        (
            "txs_wrong_second",
            vec![Some(b(1, 2, 0).txs(&[b"a", b"b"]).hashes(&[b"a", b"c"]))],
            1,
            0,
        ),
        (
            "txs_more_hashes",
            vec![Some(b(1, 2, 0).txs(&[b"a"]).hashes(&[b"a", b"b"]))],
            1,
            0,
        ),
        (
            "txs_more_txs",
            vec![Some(b(1, 2, 0).txs(&[b"a", b"b"]).hashes(&[b"a"]))],
            1,
            0,
        ),
        (
            "txs_last_ref",
            vec![Some(b(1, 2, 0).txs(&[b"a", b"b"]).hashes(&[b"a", b"c"]).last_ref())],
            1,
            0,
        ),
        (
            "chain_txs_second_bad",
            vec![
                Some(b(1, 2, 0).txs(&[b"x"])),
                Some(b(2, 3, 5).txs(&[b"y"]).hashes(&[b"z"])),
            ],
            1,
            5,
        ),
        ("none_first", vec![None, Some(b(1, 2, 0))], 1, 0),
        ("none_second", vec![Some(b(1, 2, 0)), None, Some(b(2, 3, 5))], 1, 5),
        ("len_300", chain(300), 1, 10),
        ("len_301", chain(301), 1, 10),
    ]
}

/// Run one case and render the replay's columns (all but `drops`).
fn run(name: &str, specs: &[Option<Spec>], want: u8, floor: u64) -> Vec<String> {
    let mut keep = vec![];
    let mut arcs: Vec<(usize, usize, Weak<Tx>)> = vec![];
    let mut entries = vec![];
    for (index, spec) in specs.iter().enumerate() {
        let Some(spec) = spec else {
            entries.push(None);
            continue;
        };
        let (round_a, round) = match spec.rounds {
            (Some(a), Some(r)) => (a, r),
            _ if spec.variant == b'a' => (spec.round, 0),
            _ => (0, spec.round),
        };
        let payload = Payload {
            index,
            variant: spec.variant,
            link: h(spec.link),
            round_a,
            round,
            hashes: spec
                .hashes
                .as_ref()
                .unwrap_or(&spec.txs)
                .iter()
                .map(|t| keccak256(t))
                .collect(),
        };
        let mut txs = vec![];
        for (k, bytes) in spec.txs.iter().enumerate() {
            let tx = Arc::new(Tx(bytes.clone()));
            arcs.push((index, k, Arc::downgrade(&tx)));
            if spec.shared {
                keep.push(tx.clone());
            }
            txs.push(tx);
        }
        entries.push(Some((payload, txs)));
    }
    let mut calls = 0;
    let out = convert_peer_payloads(entries, h(want), floor, |p: &Payload| {
        calls += 1;
        h(specs[p.index].as_ref().unwrap().hash)
    });
    let label = |tx: &Arc<Tx>| {
        let (i, k, _) = arcs
            .iter()
            .find(|(_, _, w)| w.as_ptr() == Arc::as_ptr(tx))
            .expect("known transaction");
        format!("arc{i}.{k}")
    };
    let strong = arcs
        .iter()
        .map(|(_, _, w)| w.strong_count().to_string())
        .collect::<Vec<_>>()
        .join(",");
    let row = match &out {
        None => vec![
            name.into(),
            "none".into(),
            String::new(),
            String::new(),
            String::new(),
            calls.to_string(),
            String::new(),
            strong,
        ],
        Some(items) => {
            for item in items {
                assert_eq!(item.hash, h(specs[item.payload.index].as_ref().unwrap().hash));
                assert!(item.txs.iter().all(|(hash, tx)| keccak256(&tx.0) == *hash));
            }
            let sources: Vec<String> =
                items.iter().map(|e| e.payload.index.to_string()).collect();
            let mut shown = sources.iter().take(6).cloned().collect::<Vec<_>>().join(",");
            if sources.len() > 6 {
                shown += &format!("..{}", sources.last().unwrap());
            }
            let pairs = items
                .iter()
                .take(3)
                .filter(|e| !e.txs.is_empty())
                .map(|e| e.txs.iter().map(|(_, tx)| label(tx)).collect::<Vec<_>>().join(","))
                .collect::<Vec<_>>()
                .join(";");
            vec![
                name.into(),
                "some".into(),
                items.len().to_string(),
                items.capacity().to_string(),
                shown,
                calls.to_string(),
                pairs,
                strong,
            ]
        }
    };
    drop(keep);
    row
}

#[test]
fn convert_peer_payloads_matches_the_115_conversion() {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(VECTORS);
    let text = std::fs::read_to_string(path).expect("vectors");
    let mut lines = text.lines();
    assert_eq!(
        lines.next(),
        Some("case\tout\tlen\tcap\tsources\thash_calls\ttx_pairs\tdrops\tarc_strong_after")
    );
    let cases = cases();
    let rows: Vec<Vec<&str>> = lines.map(|l| l.split('\t').collect()).collect();
    assert_eq!(rows.len(), cases.len());
    for ((name, specs, want, floor), row) in cases.iter().zip(&rows) {
        let mut expected: Vec<String> = row.iter().map(|s| s.to_string()).collect();
        expected.remove(7); // drops: scripted in the replay
        assert_eq!(run(name, specs, *want, *floor), expected, "case {name}");
    }
}

#[test]
fn keccak256_is_the_original_padding() {
    assert_eq!(
        keccak256(b""),
        [
            0xc5, 0xd2, 0x46, 0x01, 0x86, 0xf7, 0x23, 0x3c, 0x92, 0x7e, 0x7d, 0xb2, 0xdc, 0xc7,
            0x03, 0xc0, 0xe5, 0x00, 0xb6, 0x53, 0xca, 0x82, 0x27, 0x3b, 0x7b, 0xfa, 0xd8, 0x04,
            0x5d, 0x85, 0xa4, 0x70
        ]
    );
}
