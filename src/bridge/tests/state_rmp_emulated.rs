//! The whole Bridge2 state against the interpreted #115 serializer `0x44d2370`
//! (`RE-011-i3917-bridge-state-rmp`).
//!
//! Each row of `oracle.tsv` is one run of `0x44d2370` through `tools/x86_115.py` on the target
//! bytes: a state whose tracker vote maps are empty (as deques or as B-trees) and whose other
//! members, the finished maps among them (deques, wrapped deques, B-trees of height 0 and 1), vary, the serializer's struct-map flag, and the MessagePack bytes #115 wrote.
//! The Rust encoder must give the same bytes for every row.
//!
//! The second table (`RE-011-i3917-bridge-withdrawal-signatures-rmp`) adds rows to the vote map of
//! `withdrawal_signatures` (deques, wrapped deques and B-trees of height 0 and 1 at each of its
//! three levels). Every row is compared at the level of the #115 rows; rows the crate can hold
//! (one vote per request, with signatures) are also built as crate state and encoded whole.
//!
//! The third table (`RE-011-i3917-bridge-withdrawal-finalized-votes-rmp`) does the same for the
//! vote map of `withdrawal_finalized_votes`, the fourth
//! (`RE-011-i3917-bridge-validator-set-vote-maps-rmp`) for the vote maps of
//! `validator_set_signatures` and `validator_set_finalized_votes` (u64 epochs), and the fifth
//! (`RE-011-i3917-bridge-deposit-votes-rmp`) for `eth_id_to_deposit_votes` (`EthEventId` keys,
//! `{user, usd}` votes, both `vks` validators and `hvs` deposit members), plus a combined
//! `all-five-trackers` state exercising all 15 fields and all 5 tracker vote maps together.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use bridge::deposit_votes::{DepositEntry, DepositVoters};
use bridge::dvs::DvsValue;
use bridge::small_map::SmallMap;
use bridge::state_rmp::{
    deposit_vote_rows, encode_bridge2_msgpack, encode_deposit_vote_map, encode_request_vote_map,
    encode_vote_map, encode_withdrawal_signature_map, validator_set_finalized_vote_rows,
    validator_set_signature_rows, withdrawal_finalized_vote_rows, withdrawal_signature_rows,
    DepositVoteState, DepositVoteValueState, FinalizedVoteState, StateR,
    ValidatorSetSignatureState, ValidatorSetVoteState, WithdrawalSignatureState, WithdrawalVote,
};
use bridge::{
    Bridge2State, BridgeRequest, BridgeRequestKey, BridgeTime, DepositElectorate, DepositOutcome,
    DepositVotePayload, DepositVoter, EpochVotes, EthEventId, EthEventKey, FinishedDeposit,
    Node115BridgeEvent, PendingWithdrawal, SignatureRound, ValidatorSetSnapshot, ValidatorStake,
};
use global_constants::ChainName;

const ORACLE: &str = include_str!("../../../research/work-items/RE-011-i3917-bridge-state-rmp/oracle.tsv");
const SIGNATURES: &str =
    include_str!("../../../research/work-items/RE-011-i3917-bridge-withdrawal-signatures-rmp/oracle.tsv");
const FINALIZED: &str =
    include_str!("../../../research/work-items/RE-011-i3917-bridge-withdrawal-finalized-votes-rmp/oracle.tsv");
const VALIDATOR_SET: &str =
    include_str!("../../../research/work-items/RE-011-i3917-bridge-validator-set-vote-maps-rmp/oracle.tsv");
const DEPOSIT_VOTES: &str =
    include_str!("../../../research/work-items/RE-011-i3917-bridge-deposit-votes-rmp/oracle.tsv");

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
fn a_state_with_invalid_rows_is_refused_and_all_five_trackers_encode() {
    let mut s = Bridge2State::new(ChainName::Mainnet, [0; 20]);
    assert!(encode_bridge2_msgpack(&s, true).is_some());
    // Deposit votes are now encoded row by row, including both validators and members.
    let id = rows().into_iter().find_map(|r| r.state.finished_deposits_data.keys().next().cloned()).unwrap();
    s.eth_id_to_deposit_votes.entries.insert(id, Default::default());
    assert!(encode_bridge2_msgpack(&s, true).is_some());
    // An EthEventKey with an unknown event tag (>= 6) in deposit votes is refused.
    let mut bad_id = id;
    bad_id.event_tag = 6;
    s.eth_id_to_deposit_votes.entries.insert(bad_id, Default::default());
    assert_eq!(encode_bridge2_msgpack(&s, true), None);
    // The validator-set vote maps are written.
    let mut s = Bridge2State::new(ChainName::Mainnet, [0; 20]);
    s.validator_set_finalized_votes.insert(3, Default::default());
    s.validator_set_signatures.insert(3, Default::default());
    assert!(encode_bridge2_msgpack(&s, true).is_some());
    // A signature row without its pending withdrawal, and the reverse, are refused too.
    let key = BridgeRequestKey { address: [7; 20], word: 9 };
    let mut s = Bridge2State::new(ChainName::Mainnet, [0; 20]);
    s.withdrawal_signatures.insert(key.clone(), BTreeMap::new());
    assert_eq!(encode_bridge2_msgpack(&s, true), None);
    s.withdrawal_signatures.clear();
    s.pending_withdrawals.insert(key.clone(), pending(&key, WithdrawalVote { destination: [1; 20], usd: 5 }, false));
    assert_eq!(encode_bridge2_msgpack(&s, true), None);
    // Finalized votes are written whether or not the withdrawal is pending.
    let mut s = Bridge2State::new(ChainName::Mainnet, [0; 20]);
    s.withdrawal_finalized_votes.entry(key).or_default().entry([3; 32]).or_default().insert([4; 32]);
    assert!(encode_bridge2_msgpack(&s, true).is_some());
}

/// The empty state's bytes with its empty map at the first difference from `msgpack` replaced by
/// `segment`.
fn spliced(empty: &[u8], msgpack: &[u8], segment: &[u8], name: &str) -> Vec<u8> {
    let at = empty.iter().zip(msgpack).position(|(a, b)| a != b).unwrap_or(empty.len());
    assert_eq!(empty[at], 0x90, "{name}");
    let mut expected = empty[..at].to_vec();
    expected.extend_from_slice(segment);
    expected.extend_from_slice(&empty[at + 1..]);
    expected
}

type FinalizedRows = Vec<(BridgeRequestKey, FinalizedVoteState)>;

fn finalized_rows() -> Vec<(String, bool, bool, FinalizedRows, Vec<u8>)> {
    FINALIZED
        .lines()
        .filter(|line| !line.starts_with('#'))
        .map(|line| {
            let f: Vec<&str> = line.split('\t').collect();
            assert_eq!(f.len(), 7, "{line}");
            let rows = if f[4] == "-" {
                Vec::new()
            } else {
                f[4].split(';')
                    .map(|cell| {
                        let c: Vec<&str> = cell.split('|').collect();
                        let request = BridgeRequestKey { address: hex(c[0]).try_into().unwrap(), word: c[1].parse().unwrap() };
                        let qst = c[2].strip_prefix("Q:").map(|h| hex(h).try_into().unwrap());
                        let vts = if c[4] == "-" {
                            Vec::new()
                        } else {
                            c[4].split('+')
                                .map(|v| {
                                    let p: Vec<&str> = v.split(':').collect();
                                    let voters = if p[2] == "-" {
                                        Vec::new()
                                    } else {
                                        p[2].split(',').map(|k| (hex(k).try_into().unwrap(), ())).collect()
                                    };
                                    (hex(p[0]).try_into().unwrap(), voters)
                                })
                                .collect()
                        };
                        (request, FinalizedVoteState { qst, vts })
                    })
                    .collect()
            };
            (f[0].to_string(), f[1] == "1", f[2] == "1", rows, hex(f[6]))
        })
        .collect()
}

#[test]
fn withdrawal_finalized_vote_rows_match_interpreted_115_bytes() {
    let base_rows = rows();
    let rows = finalized_rows();
    assert_eq!(rows.len(), 62);
    let mut whole = 0;
    for (name, named, full, votes, msgpack) in &rows {
        let base = if *full {
            base_rows.iter().find(|b| b.name == "full" && b.named == *named).unwrap().state.clone()
        } else {
            Bridge2State::new(ChainName::Mainnet, [0; 20])
        };
        let empty = encode_bridge2_msgpack(&base, *named).unwrap();
        if votes.is_empty() {
            assert_eq!(&empty, msgpack, "{name}");
            continue;
        }
        let mut segment = Vec::new();
        encode_request_vote_map(votes, *named, &mut segment).unwrap();
        assert_eq!(&spliced(&empty, msgpack, &segment, name), msgpack, "{name}");
        // Crate state: no quorum status, and every reported hash has a voter.
        if votes.iter().all(|(_, v)| v.qst.is_none() && v.vts.iter().all(|(_, voters)| !voters.is_empty())) {
            let mut state = base;
            for (request, v) in votes {
                let hashes = state.withdrawal_finalized_votes.entry(request.clone()).or_default();
                for (hash, voters) in &v.vts {
                    hashes.insert(*hash, voters.iter().map(|(k, ())| *k).collect());
                }
            }
            assert_eq!(&withdrawal_finalized_vote_rows(&state), votes, "{name}");
            assert_eq!(&encode_bridge2_msgpack(&state, *named).unwrap(), msgpack, "{name}");
            whole += 1;
        }
    }
    assert_eq!(whole, 54);
    // Controls: the other mode, a changed hash, a changed voter and a quorum status each show.
    for (name, named, _, votes, _) in rows.iter().filter(|r| r.3.iter().any(|(_, v)| !v.vts.is_empty())) {
        let encode = |rows: &FinalizedRows, named| {
            let mut out = Vec::new();
            encode_request_vote_map(rows, named, &mut out).unwrap();
            out
        };
        let reference = encode(votes, *named);
        assert_ne!(encode(votes, !*named), reference, "{name}");
        for change in 0..3 {
            let mut changed = votes.clone();
            for (_, v) in &mut changed {
                match change {
                    0 => v.vts.iter_mut().for_each(|(h, _)| h[0] ^= 1),
                    1 => v.vts.iter_mut().flat_map(|(_, k)| k.iter_mut()).for_each(|(k, ())| k[31] ^= 1),
                    _ => v.qst = Some(v.qst.map_or([9; 32], |mut q| { q[5] ^= 1; q })),
                }
            }
            assert_ne!(encode(&changed, *named), reference, "{name} change {change}");
        }
    }
}

type SignatureRows = Vec<(BridgeRequestKey, WithdrawalSignatureState)>;

struct SignatureRow {
    name: String,
    named: bool,
    full: bool,
    rows: SignatureRows,
    msgpack: Vec<u8>,
}

fn vote(cell: &str) -> WithdrawalVote {
    let (destination, usd) = cell.split_once(':').unwrap();
    WithdrawalVote { destination: hex(destination).try_into().unwrap(), usd: usd.parse().unwrap() }
}

fn signature_rows() -> Vec<SignatureRow> {
    SIGNATURES
        .lines()
        .filter(|line| !line.starts_with('#'))
        .map(|line| {
            let f: Vec<&str> = line.split('\t').collect();
            assert_eq!(f.len(), 7, "{line}");
            let rows = if f[4] == "-" {
                Vec::new()
            } else {
                f[4].split(';')
                    .map(|cell| {
                        let c: Vec<&str> = cell.split('|').collect();
                        let request = BridgeRequestKey { address: hex(c[0]).try_into().unwrap(), word: c[1].parse().unwrap() };
                        let qst = c[2].strip_prefix("Q:").map(vote);
                        let vts = if c[4] == "-" {
                            Vec::new()
                        } else {
                            c[4].split('+')
                                .map(|v| {
                                    let parts: Vec<&str> = v.splitn(4, ':').collect();
                                    let signatures = if parts[3] == "-" {
                                        Vec::new()
                                    } else {
                                        parts[3]
                                            .split(',')
                                            .map(|e| {
                                                let (k, sig) = e.split_once('/').unwrap();
                                                (hex(k).try_into().unwrap(), hex(sig).try_into().unwrap())
                                            })
                                            .collect()
                                    };
                                    (vote(&format!("{}:{}", parts[0], parts[1])), signatures)
                                })
                                .collect()
                        };
                        (request, WithdrawalSignatureState { qst, vts })
                    })
                    .collect()
            };
            SignatureRow { name: f[0].to_string(), named: f[1] == "1", full: f[2] == "1", rows, msgpack: hex(f[6]) }
        })
        .collect()
}

fn pending(request: &BridgeRequestKey, vote: WithdrawalVote, signed: bool) -> PendingWithdrawal {
    let req = BridgeRequest::RequestWithdrawal {
        user: request.address,
        destination: vote.destination,
        usd: vote.usd,
        nonce: request.word,
    };
    PendingWithdrawal {
        user: request.address,
        destination: vote.destination,
        usd: vote.usd,
        nonce: request.word,
        agent_payload: req.to_agent_payload(ChainName::Mainnet, &[0; 20]),
        signed,
    }
}

/// Crate state holding `rows`, if the crate can hold them: at most one vote per request, with
/// signatures, and a quorum vote equal to it.
fn crate_state(mut s: Bridge2State, rows: &SignatureRows) -> Option<Bridge2State> {
    for (request, row) in rows {
        let vote = match (&row.qst, row.vts.as_slice()) {
            (q, []) => q.unwrap_or(WithdrawalVote { destination: [0x42; 20], usd: 17 }),
            (q, [(v, sigs)]) if !sigs.is_empty() && q.is_none_or(|q| q == *v) => *v,
            _ => return None,
        };
        let signatures = row.vts.first().map(|(_, sigs)| sigs.iter().copied().collect()).unwrap_or_default();
        s.withdrawal_signatures.insert(request.clone(), signatures);
        s.pending_withdrawals.insert(request.clone(), pending(request, vote, row.qst.is_some()));
    }
    Some(s)
}

#[test]
fn withdrawal_signature_rows_match_interpreted_115_bytes() {
    let base_rows = rows();
    let rows = signature_rows();
    assert_eq!(rows.len(), 70);
    let mut whole = 0;
    for row in &rows {
        let base = if row.full {
            base_rows.iter().find(|b| b.name == "full" && b.named == row.named).unwrap().state.clone()
        } else {
            Bridge2State::new(ChainName::Mainnet, [0; 20])
        };
        // #115 rows: the empty-map byte of withdrawal_signatures is replaced by the encoded map.
        let empty = encode_bridge2_msgpack(&base, row.named).unwrap();
        let at = empty.iter().zip(&row.msgpack).position(|(a, b)| a != b).unwrap_or(empty.len());
        if row.rows.is_empty() {
            assert_eq!(empty, row.msgpack, "{}", row.name);
            continue;
        }
        assert_eq!(empty[at], 0x90, "{}", row.name);
        let mut expected = empty[..at].to_vec();
        encode_withdrawal_signature_map(&row.rows, row.named, &mut expected).unwrap();
        expected.extend_from_slice(&empty[at + 1..]);
        assert_eq!(expected, row.msgpack, "{}", row.name);
        // Crate state, where the crate can hold the rows.
        if let Some(state) = crate_state(base, &row.rows) {
            assert_eq!(withdrawal_signature_rows(&state).unwrap(), row.rows, "{}", row.name);
            assert_eq!(encode_bridge2_msgpack(&state, row.named).unwrap(), row.msgpack, "{}", row.name);
            whole += 1;
        }
    }
    assert_eq!(whole, 54);
    assert!(rows.iter().any(|r| r.full && !r.rows.is_empty()));
}

#[test]
fn withdrawal_signature_controls_are_told_apart() {
    let rows = signature_rows();
    let encode = |rows: &SignatureRows, named| {
        let mut out = Vec::new();
        encode_withdrawal_signature_map(rows, named, &mut out).unwrap();
        out
    };
    for row in rows.iter().filter(|r| r.rows.iter().any(|(_, s)| s.vts.iter().any(|(_, sigs)| !sigs.is_empty()))) {
        let reference = encode(&row.rows, row.named);
        assert_ne!(encode(&row.rows, !row.named), reference, "{}", row.name);
        // r and s swapped, v changed, a signer key changed: each shows in the bytes.
        for change in 0..3 {
            let mut changed = row.rows.clone();
            for (_, state) in &mut changed {
                for (_, sigs) in &mut state.vts {
                    for (k, sig) in sigs.iter_mut() {
                        match change {
                            0 => {
                                let (r, s) = sig.split_at_mut(32);
                                r.swap_with_slice(&mut s[..32]);
                            }
                            1 => sig[64] ^= 1,
                            _ => k[31] ^= 1,
                        }
                    }
                }
            }
            if change == 0 && changed == row.rows {
                continue;
            }
            assert_ne!(encode(&changed, row.named), reference, "{} change {change}", row.name);
        }
    }
    // A quorum vote and no quorum differ.
    let row = rows.iter().find(|r| r.name == "quorum-3" && r.named).unwrap();
    let mut changed = row.rows.clone();
    changed[0].1.qst = None;
    assert_ne!(encode(&changed, true), encode(&row.rows, true));
}

/// One row of the validator-set table: which map, the mode, the `full` base, the #115 rows and the
/// bytes. `values` of a row is `None` without a `vts` row.
struct ValidatorSetRow {
    name: String,
    signatures: bool,
    named: bool,
    full: bool,
    rows: Vec<(u64, bool, Option<Vec<([u8; 32], Option<[u8; 65]>)>>)>,
    msgpack: Vec<u8>,
}

fn validator_set_rows() -> Vec<ValidatorSetRow> {
    VALIDATOR_SET
        .lines()
        .filter(|line| !line.starts_with('#'))
        .map(|line| {
            let f: Vec<&str> = line.split('\t').collect();
            assert_eq!(f.len(), 7, "{line}");
            let signatures = f[0].starts_with("vss-");
            assert!(signatures || f[0].starts_with("vsf-"), "{line}");
            let rows = if f[4] == "-" {
                Vec::new()
            } else {
                f[4].split(';')
                    .map(|cell| {
                        let c: Vec<&str> = cell.split('|').collect();
                        let values = match c[4] {
                            "none" => None,
                            "-" => Some(Vec::new()),
                            list => Some(
                                list.split(',')
                                    .map(|v| match v.split_once('/') {
                                        Some((k, sig)) => (hex(k).try_into().unwrap(), Some(hex(sig).try_into().unwrap())),
                                        None => (hex(v).try_into().unwrap(), None),
                                    })
                                    .collect(),
                            ),
                        };
                        (c[0].parse().unwrap(), c[1] == "Q", values)
                    })
                    .collect()
            };
            ValidatorSetRow {
                name: f[0].to_string(),
                signatures,
                named: f[1] == "1",
                full: f[2] == "1",
                rows,
                msgpack: hex(f[6]),
            }
        })
        .collect()
}

type SignatureEpochs = Vec<(u64, ValidatorSetSignatureState)>;
type VoteEpochs = Vec<(u64, ValidatorSetVoteState)>;

fn signature_epochs(row: &ValidatorSetRow) -> SignatureEpochs {
    let vts = |values: &Option<Vec<([u8; 32], Option<[u8; 65]>)>>| match values {
        None => Vec::new(),
        Some(v) => vec![((), v.iter().map(|(k, s)| (*k, s.unwrap())).collect())],
    };
    row.rows
        .iter()
        .map(|(epoch, decided, values)| (*epoch, ValidatorSetSignatureState { qst: decided.then_some(()), vts: vts(values) }))
        .collect()
}

fn vote_epochs(row: &ValidatorSetRow) -> VoteEpochs {
    let vts = |values: &Option<Vec<([u8; 32], Option<[u8; 65]>)>>| match values {
        None => Vec::new(),
        Some(v) => vec![((), v.iter().map(|(k, s)| { assert!(s.is_none()); (*k, ()) }).collect())],
    };
    row.rows
        .iter()
        .map(|(epoch, decided, values)| (*epoch, ValidatorSetVoteState { qst: decided.then_some(()), vts: vts(values) }))
        .collect()
}

fn encode_epochs(row: &ValidatorSetRow, named: bool) -> Vec<u8> {
    let mut out = Vec::new();
    if row.signatures {
        encode_vote_map(&signature_epochs(row), named, &mut out).unwrap();
    } else {
        encode_vote_map(&vote_epochs(row), named, &mut out).unwrap();
    }
    out
}

#[test]
fn validator_set_vote_map_rows_match_interpreted_115_bytes() {
    let base_rows = rows();
    let rows = validator_set_rows();
    assert_eq!(rows.len(), 122);
    let mut whole = 0;
    for row in &rows {
        let name = &row.name;
        let base = if row.full {
            base_rows.iter().find(|b| b.name == "full" && b.named == row.named).unwrap().state.clone()
        } else {
            Bridge2State::new(ChainName::Mainnet, [0; 20])
        };
        let empty = encode_bridge2_msgpack(&base, row.named).unwrap();
        if row.rows.is_empty() {
            assert_eq!(empty, row.msgpack, "{name}");
            continue;
        }
        let segment = encode_epochs(row, row.named);
        assert_eq!(spliced(&empty, &row.msgpack, &segment, name), row.msgpack, "{name}");
        // Crate state: a vts row always has a value (signature or voter).
        if row.rows.iter().all(|(_, _, values)| values.as_ref().is_none_or(|v| !v.is_empty())) {
            let mut state = base;
            for (epoch, decided, values) in &row.rows {
                let values = values.clone().unwrap_or_default();
                if row.signatures {
                    let signatures = values.iter().map(|(k, s)| (*k, s.unwrap())).collect();
                    state.validator_set_signatures.insert(*epoch, SignatureRound { decided: *decided, signatures });
                } else {
                    let voters: BTreeSet<_> = values.iter().map(|(k, _)| *k).collect();
                    state.validator_set_finalized_votes.insert(*epoch, EpochVotes { decided: *decided, voters });
                }
            }
            if row.signatures {
                assert_eq!(validator_set_signature_rows(&state), signature_epochs(row), "{name}");
            } else {
                assert_eq!(validator_set_finalized_vote_rows(&state), vote_epochs(row), "{name}");
            }
            assert_eq!(encode_bridge2_msgpack(&state, row.named).unwrap(), row.msgpack, "{name}");
            whole += 1;
        }
    }
    assert_eq!(whole, 106);
}

#[test]
fn validator_set_vote_map_controls_are_told_apart() {
    for row in validator_set_rows().iter().filter(|r| r.rows.iter().any(|(_, _, v)| v.as_ref().is_some_and(|v| !v.is_empty()))) {
        let name = &row.name;
        let reference = encode_epochs(row, row.named);
        assert_ne!(encode_epochs(row, !row.named), reference, "{name}");
        for change in 0..4 {
            let mut changed = ValidatorSetRow { name: name.clone(), rows: row.rows.clone(), msgpack: Vec::new(), ..*row };
            for (epoch, decided, values) in &mut changed.rows {
                match change {
                    0 => *epoch ^= 1,
                    1 => *decided = !*decided,
                    2 => values.iter_mut().flatten().for_each(|(k, _)| k[31] ^= 1),
                    _ => *values = values.take().map_or(Some(Vec::new()), |_| None),
                }
            }
            assert_ne!(encode_epochs(&changed, row.named), reference, "{name} change {change}");
        }
        if row.signatures {
            let mut changed = ValidatorSetRow { name: name.clone(), rows: row.rows.clone(), msgpack: Vec::new(), ..*row };
            changed.rows.iter_mut().flat_map(|(_, _, v)| v.iter_mut().flatten()).for_each(|(_, s)| {
                s.as_mut().unwrap()[64] ^= 1
            });
            assert_ne!(encode_epochs(&changed, row.named), reference, "{name} signature");
        }
    }
}

type DepositVoteRows = Vec<(EthEventId, DepositVoteState)>;

struct DepositVoteRow {
    name: String,
    named: bool,
    base_mode: u8,
    rows: DepositVoteRows,
    msgpack: Vec<u8>,
}

fn dep_vote_payload(cell: &str) -> DepositVotePayload {
    let (user, usd) = cell.split_once(':').unwrap();
    DepositVotePayload { user: hex(user).try_into().unwrap(), usd: usd.parse().unwrap() }
}

fn deposit_vote_oracle_rows() -> Vec<DepositVoteRow> {
    DEPOSIT_VOTES
        .lines()
        .filter(|line| !line.starts_with('#'))
        .map(|line| {
            let f: Vec<&str> = line.split('\t').collect();
            assert_eq!(f.len(), 7, "{line}");
            let rows = if f[4] == "-" {
                Vec::new()
            } else {
                f[4].split(';')
                    .map(|cell| {
                        let c: Vec<&str> = cell.split('|').collect();
                        assert_eq!(c.len(), 4, "{cell}");
                        let ev = event(c[0]);
                        let qst = c[1].strip_prefix("Q:").map(dep_vote_payload);
                        let vts = if c[3] == "-" {
                            Vec::new()
                        } else {
                            c[3].split('+')
                                .map(|v| {
                                    let p: Vec<&str> = v.split(':').collect();
                                    assert_eq!(p.len(), 6, "{v}");
                                    let payload = DepositVotePayload {
                                        user: hex(p[0]).try_into().unwrap(),
                                        usd: p[1].parse().unwrap(),
                                    };
                                    let vks = if p[3] == "-" {
                                        Vec::new()
                                    } else {
                                        p[3].split(',').map(|k| hex(k).try_into().unwrap()).collect()
                                    };
                                    let hvs = if p[5] == "-" {
                                        Vec::new()
                                    } else {
                                        p[5].split(',').map(|a| hex(a).try_into().unwrap()).collect()
                                    };
                                    (payload, DepositVoteValueState { vks, hvs })
                                })
                                .collect()
                        };
                        (ev, DepositVoteState { qst, vts })
                    })
                    .collect()
            };
            DepositVoteRow {
                name: f[0].to_string(),
                named: f[1] == "1",
                base_mode: f[2].parse().unwrap(),
                rows,
                msgpack: hex(f[6]),
            }
        })
        .collect()
}

fn ws_user_of(n: usize) -> [u8; 20] {
    std::array::from_fn(|k| ((n * 29 + k * 7) ^ 0x3c) as u8)
}

fn ws_validator_of(n: usize) -> [u8; 32] {
    std::array::from_fn(|k| ((n * 53 + k * 17) ^ 0xc5) as u8)
}

fn ws_sig_of(n: usize) -> [u8; 65] {
    let mut out = [0u8; 65];
    for (k, slot) in out[..32].iter_mut().enumerate() {
        *slot = ((n * 31 + k * 3) ^ 0x77) as u8;
    }
    for (k, slot) in out[32..64].iter_mut().enumerate() {
        *slot = ((n * 11 + k * 19) ^ 0x19) as u8;
    }
    out[64] = (27 + n % 2) as u8;
    out
}

fn populate_other_four_trackers(state: &mut Bridge2State) {
    let sigs2: BTreeMap<[u8; 32], [u8; 65]> = (0..2).map(|j| (ws_validator_of(810 + j), ws_sig_of(810 + j))).collect();
    let vks2: BTreeSet<[u8; 32]> = sigs2.keys().copied().collect();
    let ws_key = BridgeRequestKey { address: ws_user_of(801), word: 77 };
    let ws_vote = WithdrawalVote { destination: ws_user_of(802), usd: 500_000 };
    state.pending_withdrawals.insert(ws_key.clone(), pending(&ws_key, ws_vote, true));
    state.withdrawal_signatures.insert(ws_key, sigs2.clone());
    let wf_key = BridgeRequestKey { address: ws_user_of(803), word: 88 };
    state.withdrawal_finalized_votes.entry(wf_key).or_default().insert(ws_validator_of(804), vks2.clone());
    state.validator_set_signatures.insert(64, SignatureRound { decided: true, signatures: sigs2 });
    state.validator_set_finalized_votes.insert(65, EpochVotes { decided: false, voters: vks2 });
}

#[test]
fn deposit_vote_rows_match_interpreted_115_bytes() {
    let base_rows = rows();
    let oracle_rows = deposit_vote_oracle_rows();
    assert_eq!(oracle_rows.len(), 92);
    let mut whole = 0;
    let mut all_five = 0;
    for row in &oracle_rows {
        let mut base = if row.base_mode >= 1 {
            base_rows.iter().find(|b| b.name == "full" && b.named == row.named).unwrap().state.clone()
        } else {
            Bridge2State::new(ChainName::Mainnet, [0; 20])
        };
        if row.base_mode == 2 {
            populate_other_four_trackers(&mut base);
        }
        let empty = encode_bridge2_msgpack(&base, row.named).unwrap();
        if row.rows.is_empty() {
            assert_eq!(empty, row.msgpack, "{}", row.name);
        } else {
            let mut segment = Vec::new();
            encode_deposit_vote_map(&row.rows, row.named, &mut segment).unwrap();
            assert_eq!(spliced(&empty, &row.msgpack, &segment, &row.name), row.msgpack, "{}", row.name);
        }
        // Build the full crate state (DepositTracker represents every #115 row here faithfully).
        let mut state = base;
        for (ev, dep) in &row.rows {
            let mut votes = BTreeMap::new();
            for (payload, voters) in &dep.vts {
                let entry = DepositVoters {
                    validators: voters.vks.iter().copied().collect(),
                    members: voters.hvs.iter().copied().collect(),
                };
                assert!(votes.insert(payload.clone(), entry).is_none(), "{}", row.name);
            }
            let entry = DepositEntry { decided: dep.qst.clone(), votes };
            assert!(state.eth_id_to_deposit_votes.entries.insert(EthEventKey::from(ev), entry).is_none());
        }
        assert_eq!(deposit_vote_rows(&state).unwrap(), row.rows, "{}", row.name);
        assert_eq!(encode_bridge2_msgpack(&state, row.named).unwrap(), row.msgpack, "{}", row.name);
        whole += 1;
        if row.base_mode == 2 {
            all_five += 1;
        }
    }
    assert_eq!(whole, oracle_rows.len());
    assert_eq!(all_five, 2);
}

#[test]
fn deposit_vote_map_controls_are_told_apart() {
    let encode = |rows: &DepositVoteRows, named| {
        let mut out = Vec::new();
        encode_deposit_vote_map(rows, named, &mut out).unwrap();
        out
    };
    let oracle_rows = deposit_vote_oracle_rows();
    let active: Vec<_> = oracle_rows
        .iter()
        .filter(|r| r.rows.iter().any(|(_, d)| d.vts.iter().any(|(_, v)| !v.vks.is_empty() && !v.hvs.is_empty())))
        .collect();
    assert!(!active.is_empty());
    for row in active {
        let reference = encode(&row.rows, row.named);
        assert_ne!(encode(&row.rows, !row.named), reference, "{}", row.name);
        for change in 0..7 {
            let mut changed = row.rows.clone();
            for (ev, dep) in &mut changed {
                match change {
                    0 => ev.block_number = ev.block_number.wrapping_add(1),
                    1 => dep.qst = Some(dep.qst.clone().map_or(DepositVotePayload { user: [9; 20], usd: 1 }, |mut q| {
                        q.usd = q.usd.wrapping_add(1);
                        q
                    })),
                    2 => dep.vts.iter_mut().for_each(|(p, _)| p.user[0] ^= 1),
                    3 => dep.vts.iter_mut().for_each(|(p, _)| p.usd = p.usd.wrapping_add(1)),
                    4 => dep.vts.iter_mut().for_each(|(_, v)| v.vks.iter_mut().for_each(|k| k[31] ^= 1)),
                    5 => dep.vts.iter_mut().for_each(|(_, v)| v.hvs.iter_mut().for_each(|a| a[19] ^= 1)),
                    _ => dep.vts.iter_mut().for_each(|(_, v)| v.hvs.clear()),
                }
            }
            assert_ne!(encode(&changed, row.named), reference, "{} change {change}", row.name);
        }
    }
}

#[test]
fn live_deposit_votes_with_validators_and_members_encode_end_to_end() {
    let mut state = Bridge2State::new(ChainName::Mainnet, [0x2d; 20]);
    state.eth_id_to_deposit_votes.member_fraction = 0.5;
    let valset = ValidatorSetSnapshot {
        epoch: 1,
        validators: vec![
            ValidatorStake { key: [0x11; 32], hot_address: [0x11; 20], cold_address: [0xa1; 20], power: 100 },
            ValidatorStake { key: [0x22; 32], hot_address: [0x22; 20], cold_address: [0xa2; 20], power: 100 },
            ValidatorStake { key: [0x33; 32], hot_address: [0x33; 20], cold_address: [0xa3; 20], power: 100 },
        ],
    };
    let members: BTreeSet<[u8; 20]> = [[0xb1; 20], [0xb2; 20]].into_iter().collect();
    let electorate = DepositElectorate { validators: &valset, members: &members };
    let ev = EthEventId {
        block_number: 1_000,
        t: 1_700_000_000,
        event_type: Node115BridgeEvent::Deposit,
        log_index: 2,
        tx_hash: [0x55; 32],
    };
    let payload = DepositVotePayload { user: [0x44; 20], usd: 5_000_000 };
    let now = BridgeTime::new(0x001e_d4e1, 100, 0);
    for hot in [[0x11; 20], [0x22; 20], [0x33; 20]] {
        assert_eq!(
            state.vote_eth_deposit(DepositVoter::Validator(hot), &ev, &payload, now, electorate).unwrap(),
            DepositOutcome::Recorded
        );
    }
    assert_eq!(
        state.vote_eth_deposit(DepositVoter::Member([0xb1; 20]), &ev, &payload, now, electorate).unwrap(),
        DepositOutcome::Recorded
    );
    let pending_named = encode_bridge2_msgpack(&state, true).unwrap();
    let pending_compact = encode_bridge2_msgpack(&state, false).unwrap();
    assert_ne!(pending_named, pending_compact);
    assert_eq!(deposit_vote_rows(&state).unwrap()[0].1.qst, None);
    assert_eq!(deposit_vote_rows(&state).unwrap()[0].1.vts[0].1.hvs, vec![[0xb1; 20]]);

    // Second member completes strict > 0.5 member quorum -> deposit finishes and qst becomes Q.
    assert_eq!(
        state.vote_eth_deposit(DepositVoter::Member([0xb2; 20]), &ev, &payload, now, electorate).unwrap(),
        DepositOutcome::Finished { credited: true }
    );
    let decided_named = encode_bridge2_msgpack(&state, true).unwrap();
    let decided_compact = encode_bridge2_msgpack(&state, false).unwrap();
    assert_ne!(decided_named, pending_named);
    assert_ne!(decided_compact, pending_compact);
    assert_eq!(deposit_vote_rows(&state).unwrap()[0].1.qst, Some(payload));
    assert_eq!(deposit_vote_rows(&state).unwrap()[0].1.vts[0].1.hvs, vec![[0xb1; 20], [0xb2; 20]]);
}
