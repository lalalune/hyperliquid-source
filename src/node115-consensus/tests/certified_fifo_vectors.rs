//! Replays the node #115 vectors of RE-008-node115-certified-fifo-emulation. Every
//! expected outcome comes from interpreting the target bytes of 0x2e1fe30, the FIFO
//! upsert 0x2cacdb0 and its map helpers (see that packet's verify.py); this file only
//! parses the retained TSV files.

use std::collections::{BTreeMap, VecDeque};

use node115_consensus::{
    HotStuffVoteState, QcSummary, RoundState,
    round_progression::PACKED_UNIX_EPOCH,
    voting::certified::{CERTIFIED_LIMIT, Fifo},
};

const FIFO: &str =
    include_str!("../../../research/work-items/RE-008-node115-certified-fifo-emulation/fifo.tsv");
const FACTS: &str =
    include_str!("../../../research/work-items/RE-008-node115-certified-fifo-emulation/facts.tsv");

fn words(parts: [u64; 4]) -> [u8; 32] {
    let mut out = [0u8; 32];
    for (chunk, word) in out.chunks_mut(8).zip(parts) {
        chunk.copy_from_slice(&word.to_le_bytes());
    }
    out
}

/// Payload stored for a key before the call.
fn stored(key: u64) -> [u8; 32] {
    words([key, key ^ 0xA5A5_A5A5_A5A5_A5A5, !key, 0x5EED])
}

/// The other payload for the same key.
fn other(key: u64) -> [u8; 32] {
    words([key, 0xC0FFEE, key, 0xFEED])
}

fn keys(list: &str) -> Vec<&str> {
    if list == "-" {
        vec![]
    } else {
        list.split(',').collect()
    }
}

/// `cap:head:k1,k2,...` -> keys, oldest first.
fn order(text: &str) -> VecDeque<u64> {
    let list = text.splitn(3, ':').nth(2).unwrap();
    keys(list).into_iter().map(|k| k.parse().unwrap()).collect()
}

/// `ring:cap:head:keys`, `tree:fN:keys` or `tree:hN:keys`; a `*` marks the other payload.
fn map(text: &str) -> BTreeMap<u64, [u8; 32]> {
    let list = if text.starts_with("ring:") {
        text.splitn(4, ':').nth(3).unwrap()
    } else {
        text.splitn(3, ':').nth(2).unwrap()
    };
    keys(list)
        .into_iter()
        .map(|k| match k.strip_suffix('*') {
            Some(k) => {
                let k = k.parse().unwrap();
                (k, other(k))
            }
            None => {
                let k = k.parse().unwrap();
                (k, stored(k))
            }
        })
        .collect()
}

#[test]
fn constructor_limit_matches_target() {
    let row = FACTS
        .lines()
        .find(|line| line.starts_with("ctor_fifo\trsp+0xb80\t"))
        .expect("certified FIFO initializer");
    let layout: Vec<&str> = row.split('\t').nth(3).unwrap().split(',').collect();
    assert_eq!(layout[6].parse::<u64>().unwrap(), CERTIFIED_LIMIT);
    assert_eq!(Fifo::default().limit, CERTIFIED_LIMIT);
    assert!(Fifo::default().order.is_empty());
    assert_eq!(HotStuffVoteState::default().certified_fifo, Fifo::default());
}

#[test]
fn constructor_times_match_target() {
    let fresh = RoundState::<u64>::new([0; 20], 0);
    for (kind, value) in [("ctor_clock", fresh.clock), ("ctor_min_vote", fresh.min_vote_time)] {
        let row = FACTS
            .lines()
            .find(|line| line.split('\t').next() == Some(kind))
            .unwrap_or_else(|| panic!("{kind} fact"));
        let parts: Vec<&str> = row.split('\t').nth(3).unwrap().split(':').collect();
        let date = i32::from_str_radix(parts[0].trim_start_matches("0x"), 16).unwrap();
        let time = (date, parts[1].parse().unwrap(), parts[2].parse().unwrap());
        assert_eq!(value, time, "{kind}");
    }
    // year << 13 | ordinal << 4 | flags: 1970, day 1.
    assert_eq!(PACKED_UNIX_EPOCH.0 >> 13, 1970);
    assert_eq!(PACKED_UNIX_EPOCH.0 >> 4 & 0x1ff, 1);
}

#[test]
fn certified_fifo_matches_emulated_upserts() {
    let mut lines = FIFO.lines();
    let header: Vec<&str> = lines.next().unwrap().split('\t').collect();
    let mut count = 0;
    for line in lines {
        let v: BTreeMap<&str, &str> = header.iter().copied().zip(line.split('\t')).collect();
        let id = v["id"];
        let key: u64 = v["key"].parse().unwrap();
        let payload = match v["payload"] {
            "v" => stored(key),
            "w" => other(key),
            p => panic!("{id}: payload {p}"),
        };
        let fifo = Fifo {
            order: order(v["order_in"]),
            limit: v["limit"].parse().unwrap(),
        };
        let before = map(v["map_in"]);
        let (rows, queue, logged) = match v["entry"] {
            "record" => {
                let mut state = HotStuffVoteState {
                    certified_blocks: before.clone(),
                    certified_fifo: fifo,
                    ..HotStuffVoteState::default()
                };
                let alert = state.record_qc_and_check_equivocation(QcSummary {
                    round: key,
                    block_hash: payload,
                });
                (state.certified_blocks, state.certified_fifo.order, alert.is_some())
            }
            "upsert" => {
                let mut fifo = fifo;
                let mut rows = before.clone();
                fifo.upsert(&mut rows, key, payload);
                (rows, fifo.order, false)
            }
            e => panic!("{id}: entry {e}"),
        };
        assert_eq!(logged, v["log"] == "log=1", "{id}: diagnostic");
        assert_eq!(rows, map(v["map_out"]), "{id}: map rows");
        assert_eq!(queue, order(v["order_out"]), "{id}: key queue");
        count += 1;
    }
    assert_eq!(count, 26);
}
