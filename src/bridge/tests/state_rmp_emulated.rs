//! The whole Bridge2 state against the interpreted #115 serializer `0x44d2370`
//! (`RE-011-i3917-bridge-state-rmp`).
//!
//! Each row of `oracle.tsv` is one run of `0x44d2370` through `tools/x86_115.py` on the target
//! bytes: a state whose tracker vote maps are empty (as deques or as B-trees) and whose other
//! members, the finished maps among them (deques, wrapped deques, B-trees of height 0 and 1), vary, the serializer's struct-map flag, and the MessagePack bytes #115 wrote.
//! The Rust encoder must give the same bytes for every row.

use std::collections::{BTreeMap, VecDeque};

use bridge::dvs::DvsValue;
use bridge::small_map::SmallMap;
use bridge::state_rmp::{encode_bridge2_msgpack, StateR};
use bridge::{
    Bridge2State, BridgeRequestKey, BridgeTime, DepositVotePayload, EthEventId, EthEventKey, FinishedDeposit,
    Node115BridgeEvent,
};
use global_constants::ChainName;

const ORACLE: &str = include_str!("../../../research/work-items/RE-011-i3917-bridge-state-rmp/oracle.tsv");

const EVENTS: [Node115BridgeEvent; 6] = [
    Node115BridgeEvent::Deposit,
    Node115BridgeEvent::InvalidatedWithdrawal,
    Node115BridgeEvent::RequestedWithdrawal,
    Node115BridgeEvent::FinalizedWithdrawal,
    Node115BridgeEvent::FinalizedValidatorSetUpdate,
    Node115BridgeEvent::RequestedValidatorSetUpdateEvent,
];

struct Row {
    name: String,
    named: bool,
    state: Bridge2State,
    msgpack: Vec<u8>,
}

fn hex(text: &str) -> Vec<u8> {
    (0..text.len()).step_by(2).map(|at| u8::from_str_radix(&text[at..at + 2], 16).unwrap()).collect()
}

fn time(cell: &str) -> Option<BridgeTime> {
    (cell != "-").then(|| {
        let (calendar, packed) = cell.split_once('=').unwrap();
        let c: Vec<i64> = calendar.split('/').map(|part| part.parse().unwrap()).collect();
        BridgeTime::new(u32::from_str_radix(packed, 16).unwrap() as i32, c[3] as u32, c[4] as u32)
    })
}

fn event(cell: &str) -> EthEventId {
    let e: Vec<&str> = cell.split('/').collect();
    EthEventId {
        block_number: e[0].parse().unwrap(),
        t: e[1].parse().unwrap(),
        event_type: EVENTS[e[2].parse::<usize>().unwrap()],
        log_index: e[3].parse().unwrap(),
        tx_hash: hex(e[4]).try_into().unwrap(),
    }
}

fn dvs_entry(cell: &str) -> ([u8; 20], DvsValue) {
    let f: Vec<&str> = cell.split('|').collect();
    (hex(f[0]).try_into().unwrap(), DvsValue { nv: f[1].parse().unwrap(), ne: f[2].parse().unwrap(), ms: time(f[3]) })
}

fn f64_bits(cell: &str) -> f64 {
    f64::from_bits(u64::from_str_radix(cell, 16).unwrap())
}

fn rows() -> Vec<Row> {
    ORACLE
        .lines()
        .filter(|line| !line.starts_with('#'))
        .map(|line| {
            let f: Vec<&str> = line.split('\t').collect();
            assert_eq!(f.len(), 17, "{line}");
            let mut s = Bridge2State::new(ChainName::Mainnet, [0; 20]);
            s.r = match f[3] {
                "b" => StateR::B,
                c => {
                    let p: Vec<u64> = c.split('/').skip(1).map(|part| part.parse().unwrap()).collect();
                    StateR::C { i: p[0], a: p[1] }
                }
            };
            for (slot, name) in s.tracker_names.iter_mut().zip(f[4].split(',')) {
                *slot = String::from_utf8(hex(name)).unwrap();
            }
            let (q, i) = f[5].split_once('/').unwrap();
            s.eth_id_to_deposit_votes.member_fraction = f64_bits(q);
            s.eth_id_to_deposit_votes.hsc_i = f64_bits(i);
            s.dvpd = f64_bits(f[6]);
            s.bal = f[7].parse().unwrap();
            s.last_pruned_deposit_block_number = f[8].parse().unwrap();
            s.lfd = time(f[9]);
            s.oaw = f[10] == "1";
            if f[11] != "-" {
                s.dvp = f[11]
                    .split(',')
                    .map(|cell| {
                        let (t, e) = cell.split_once('|').unwrap();
                        (time(t).unwrap(), event(e))
                    })
                    .collect();
            }
            let (form, entries) = f[12].split_once(':').unwrap();
            let entries: Vec<_> = if entries == "-" { Vec::new() } else { entries.split(',').map(dvs_entry).collect() };
            s.dvs = if form == "tree" {
                SmallMap::Tree(entries.into_iter().collect::<BTreeMap<_, _>>())
            } else {
                SmallMap::Flat(entries.into_iter().collect::<VecDeque<_>>())
            };
            if let Some((_, rows)) = f[13].split_once(':') {
                for cell in rows.split(',') {
                    let c: Vec<&str> = cell.split('|').collect();
                    let id = event(c[0]);
                    let deposit = FinishedDeposit {
                        payload: DepositVotePayload { user: hex(c[1]).try_into().unwrap(), usd: c[2].parse().unwrap() },
                        finalized_time: time(c[3]).unwrap(),
                    };
                    assert!(s.finished_deposits_data.insert(EthEventKey::from(&id), deposit).is_none());
                }
            }
            if let Some((_, rows)) = f[14].split_once(':') {
                for cell in rows.split(',') {
                    let c: Vec<&str> = cell.split('|').collect();
                    let key = BridgeRequestKey { address: hex(c[0]).try_into().unwrap(), word: c[1].parse().unwrap() };
                    assert!(s.finished_withdrawal_to_time.insert(key, time(c[2]).unwrap()).is_none());
                }
            }
            Row { name: f[0].to_string(), named: f[1] == "1", state: s, msgpack: hex(f[16]) }
        })
        .collect()
}

#[test]
fn every_row_matches_interpreted_115_bytes() {
    let rows = rows();
    assert_eq!(rows.len(), 174);
    for row in &rows {
        assert_eq!(encode_bridge2_msgpack(&row.state, row.named).unwrap(), row.msgpack, "{}", row.name);
    }
}

#[test]
fn every_member_is_varied_by_some_row() {
    let rows = rows();
    let base = Bridge2State::new(ChainName::Mainnet, [0; 20]);
    let varied = |pick: &dyn Fn(&Bridge2State, &Bridge2State) -> bool| rows.iter().any(|row| pick(&row.state, &base));
    assert!(varied(&|s, b| s.dvp != b.dvp));
    assert!(varied(&|s, b| s.dvpd.to_bits() != b.dvpd.to_bits()));
    assert!(varied(&|s, _| matches!(s.dvs, SmallMap::Tree(ref t) if t.len() > 11)));
    assert!(varied(&|s, b| s.lfd != b.lfd));
    assert!(varied(&|s, b| s.oaw != b.oaw));
    assert!(varied(&|s, b| s.r != b.r));
    assert!(varied(&|s, b| s.tracker_names[4] != b.tracker_names[4]));
    assert!(varied(&|s, _| s.eth_id_to_deposit_votes.hsc_i != 0.0));
    assert!(rows.iter().any(|row| row.state.dvpd.is_nan() && row.state.dvpd.to_bits() != f64::NAN.to_bits()));
    assert!(rows.iter().any(|row| row.state.finished_deposits_data.len() > 11 && row.name.contains("tree")));
    assert!(rows.iter().any(|row| row.state.finished_withdrawal_to_time.len() > 11 && row.name.contains("tree")));
    assert!(rows.iter().any(|row| row.name == "fd-wrapped") && rows.iter().any(|row| row.name == "fw-wrapped"));
}

#[test]
fn controls_are_told_apart_by_the_oracle() {
    let rows = rows();
    // The other serializer mode changes every row.
    assert!(rows.iter().all(|row| encode_bridge2_msgpack(&row.state, !row.named).unwrap() != row.msgpack));
    // dvpd keeps the 0xcb marker and all 64 bits even where an f32 would be exact (rmp's
    // `write_f32` narrowing is not used): read the nine bytes after the key in every named row.
    let exact = rows
        .iter()
        .filter(|row| row.named && f64::from(row.state.dvpd as f32).to_bits() == row.state.dvpd.to_bits())
        .filter(|row| {
            let at = row.msgpack.windows(5).position(|w| w == b"\xa4dvpd").unwrap() + 5;
            row.msgpack[at] == 0xcb && row.msgpack[at + 1..at + 9] == row.state.dvpd.to_bits().to_be_bytes()
        })
        .count();
    assert!(exact > 50, "{exact}");
    // Swapping the hsc pair changes every row where q and i differ.
    for row in rows.iter().filter(|row| {
        let v = &row.state.eth_id_to_deposit_votes;
        v.member_fraction.to_bits() != v.hsc_i.to_bits()
    }) {
        let mut s = row.state.clone();
        let v = &mut s.eth_id_to_deposit_votes;
        (v.member_fraction, v.hsc_i) = (v.hsc_i, v.member_fraction);
        assert_ne!(encode_bridge2_msgpack(&s, row.named).unwrap(), row.msgpack, "{}", row.name);
    }
}

#[test]
fn finished_rows_with_changed_values_differ() {
    for row in rows().iter().filter(|row| !row.state.finished_deposits_data.is_empty()) {
        // A changed usd must show in the bytes of every row that holds a finished deposit.
        let mut s = row.state.clone();
        for deposit in s.finished_deposits_data.values_mut() {
            deposit.payload.usd = deposit.payload.usd.wrapping_add(1);
        }
        assert_ne!(encode_bridge2_msgpack(&s, row.named).unwrap(), row.msgpack, "{}", row.name);
    }
}

#[test]
fn a_state_with_unmodelled_rows_is_refused() {
    let mut s = Bridge2State::new(ChainName::Mainnet, [0; 20]);
    assert!(encode_bridge2_msgpack(&s, true).is_some());
    s.validator_set_finalized_votes.insert(3, Default::default());
    assert_eq!(encode_bridge2_msgpack(&s, true), None);
}
