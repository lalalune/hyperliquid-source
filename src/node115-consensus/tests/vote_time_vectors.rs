//! Replays the node #115 vectors of RE-008-node115-vote-time-emulation against
//! `HotStuffVoteState::try_vote`. The expected exits, the last voted round and earliest vote
//! time left at state+0xae8 and state+0xb90, the drift compared at 0x2e0849c and the vote
//! fields come from interpreting the target bytes of 0x2e07a00 (see that packet's
//! verify.py); this file parses the retained TSV. Vectors with a `chain` link the candidate
//! to ancestors by parent hash, as the emulated pending ring holds them, and `fill` adds the
//! ring's filler blocks; with a `prefix` every key shares 31 bytes and differs in byte 31
//! only. `txs` and `parent_txs` are the transaction hashes of the candidate and its nearest
//! ancestor, `first` and `second` the batch maps 0x2e1f740 searches; the replay runs
//! `try_vote_with_requests` over a `BatchStore` of them and requires the emulated requests
//! (reason and whole hash) in order. The pending ring's layout (`ring`) has no model
//! counterpart (a batch ring's layout is rebuilt, see `batch_map`); of `order` only the
//! missed batch (`t0:`) is read.

use std::cell::RefCell;
use std::collections::{BTreeMap, VecDeque};

use node115_consensus::nested_certificate::sigmap::SigMap;
use node115_consensus::round_progression::{
    PACKED_UNIX_EPOCH, PackedDateTime, packed_duration_since, packed_from_unix_nanos,
};
use node115_consensus::voting::VoteMembership;
use node115_consensus::voting::batch_lookup::{BatchMap, BatchStore};
use node115_consensus::voting::request::VoteRequests;
use node115_consensus::{
    Address, BlockJustification, BlockProposerProvider, Certificate, ConsensusBlock,
    HotStuffVoteState, OutboundMessageKind, PendingBlockHeader, RoundState, TryVoteOutcome,
};

const VOTE: &str =
    include_str!("../../../research/work-items/RE-008-node115-vote-time-emulation/vote.tsv");
const ADVANCE: &str =
    include_str!("../../../research/work-items/RE-008-node115-advance-round-emulation/advance.tsv");

const SELF: Address = [
    0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38, 0x39, 0x3a, 0x3b, 0x3c, 0x3d, 0x3e, 0x3f, 0x40,
    0x41, 0x42, 0x43, 0x44,
];
const OTHER: Address = [
    0x61, 0x62, 0x63, 0x64, 0x65, 0x66, 0x67, 0x68, 0x69, 0x6a, 0x6b, 0x6c, 0x6d, 0x6e, 0x6f, 0x70,
    0x71, 0x72, 0x73, 0x74,
];
/// The packet's hashing stub returns 32 bytes of `0xb0 | tag`; the block hash uses tag 0.
const BLOCK_HASH: [u8; 32] = [0xb0; 32];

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

/// A `date:second:nanosecond` cell, the date in hex as stored.
fn time(cell: &str) -> PackedDateTime {
    let parts: Vec<&str> = cell.split(':').collect();
    let [date, secs, frac] = parts[..] else {
        panic!("time {cell}")
    };
    let date = u32::from_str_radix(date.trim_start_matches("0x"), 16).unwrap();
    (date as i32, secs.parse().unwrap(), frac.parse().unwrap())
}

/// Nanoseconds after 1970-01-01 00:00:00 of a valid packed time outside a leap second, when
/// a `u64` holds them (for the conversion check only; the vote path reads packed times).
fn unix_nanos(t: PackedDateTime) -> Option<u64> {
    if t.1 >= 86_400 || t.2 >= 1_000_000_000 {
        return None;
    }
    u64::try_from(packed_duration_since(t, PACKED_UNIX_EPOCH)).ok()
}

/// The f64 of 0x1567ba0: whole seconds and the remainder with the same sign (`0x1567bb9`),
/// seconds + nanoseconds / 1e9 (.rodata 0x458d50), the sign cleared with the mask 0x450180.
fn target_seconds(since: i128) -> f64 {
    let secs = (since / 1_000_000_000) as i64;
    let nanos = (since % 1_000_000_000) as i32;
    (secs as f64 + f64::from(nanos) / 1e9).abs()
}

struct Stakes<'a> {
    snapshot: bool,
    member: bool,
    calls: &'a RefCell<Vec<String>>,
}

impl VoteMembership for Stakes<'_> {
    fn membership(&self, round: u64, address: &Address) -> Option<bool> {
        assert_eq!(*address, SELF);
        self.calls.borrow_mut().push(format!("stake:{round}"));
        self.snapshot.then_some(self.member)
    }
}

struct Leaders<'a> {
    answer: &'a str,
    calls: &'a RefCell<Vec<String>>,
}

impl BlockProposerProvider for Leaders<'_> {
    type Error = ();
    fn proposer_for_block(&self, round: u64, set_round: u64) -> Result<Address, ()> {
        self.calls
            .borrow_mut()
            .push(format!("proposer:{round}:{set_round}"));
        match self.answer {
            "self" => Ok(SELF),
            "other" => Ok(OTHER),
            "error" => Err(()),
            other => panic!("proposer {other}"),
        }
    }
}

fn exit_of(outcome: &TryVoteOutcome<()>) -> &'static str {
    match outcome {
        TryVoteOutcome::VotePacingNotElapsed => "pacing",
        // The target tests the last voted round, then the committed round; both return
        // before any call or write.
        TryVoteOutcome::AlreadyVotedOrCommitted => "voted|committed",
        TryVoteOutcome::NoBlockForCurrentRound => "no_block",
        TryVoteOutcome::MissingTxBatch(_) => "batch_missing",
        TryVoteOutcome::MissingParentBlock(_) => "parent_missing",
        TryVoteOutcome::NonIncreasingTimestamp => "time_order",
        TryVoteOutcome::IncompleteAncestorChain(hash) if *hash == [0; 32] => "ancestors",
        TryVoteOutcome::MissingStakeSet { .. } => "stake",
        TryVoteOutcome::NotInActiveStakeSet => "member",
        TryVoteOutcome::AlreadyTimedOutInRound => "timed_out",
        TryVoteOutcome::BlockTooFarInFuture { .. } | TryVoteOutcome::BlockTooFarInPast { .. } => {
            "drift"
        }
        TryVoteOutcome::NextLeaderLookupFailed(()) => "proposer",
        TryVoteOutcome::VoteEmitted { .. } => "vote",
        other => panic!("unexpected outcome {other:?}"),
    }
}

/// A block with QC rounds `round:f38:f40`, the parent hash in its QC, the packed time and its
/// transaction hashes. Every block hashes to `BLOCK_HASH`, as the packet's hashing stub makes
/// it; the map keys link the blocks.
fn header(
    qc: &str,
    parent: [u8; 32],
    time: PackedDateTime,
    txs: Vec<[u8; 32]>,
) -> PendingBlockHeader {
    let rounds: Vec<u64> = qc.split(':').map(|r| r.parse().unwrap()).collect();
    let [f30, f38, f40] = rounds[..] else {
        panic!("qc {qc}")
    };
    let block = ConsensusBlock {
        proposer: OTHER,
        tx_hashes: txs,
        justification: BlockJustification::Qc(Certificate {
            sigs: SigMap::empty_ring(),
            pair: [0; 2],
            f30,
            f38,
            f40,
            hash: parent,
        }),
    };
    PendingBlockHeader::from_block(&block, BLOCK_HASH, time)
}

/// Key bytes of a `txs` cell as hashes under the vector's prefix.
fn hashes(cell: &str, prefix: &str) -> Vec<[u8; 32]> {
    if cell == "-" {
        return vec![];
    }
    cell.split(',')
        .map(|b| key(prefix, u8::from_str_radix(b, 16).unwrap()))
        .collect()
}

/// A batch map of 0x2e1f740 from a `first` or `second` cell (`form:key bytes`, or
/// `ring@capacity/head:key bytes` for a ring with its own layout); a map the emulation did not
/// write is never read and stands as an empty ring. A ring with a layout is wrapped the same
/// way (head advanced by `pop_front`), so the model's search sees the target's front and back
/// slices.
fn batch_map<T: Default>(cell: &str, prefix: &str) -> BatchMap<T> {
    let (form, keys) = cell.split_once(':').unwrap_or(("ring", "-"));
    let mut rows: Vec<([u8; 32], T)> = hashes(keys, prefix)
        .into_iter()
        .map(|k| (k, T::default()))
        .collect();
    rows.sort_by(|a, b| a.0.cmp(&b.0));
    match form.split_once('@').map_or((form, None), |(f, l)| (f, Some(l))) {
        ("ring", None) => BatchMap::Ring(rows.into()),
        ("ring", Some(layout)) => {
            let (cap, head) = layout.split_once('/').expect("capacity/head");
            let (cap, head): (usize, usize) = (cap.parse().unwrap(), head.parse().unwrap());
            let len = rows.len();
            let mut ring = VecDeque::with_capacity(cap);
            for _ in 0..head {
                ring.push_back(([0; 32], T::default()));
            }
            for _ in 0..head {
                ring.pop_front();
            }
            for row in rows {
                ring.push_back(row);
            }
            assert_eq!(ring.capacity(), cap, "batch ring capacity");
            assert_eq!(ring.as_slices().0.len(), len.min(cap - head), "batch ring front slice");
            BatchMap::Ring(ring)
        }
        ("tree", None) => BatchMap::Tree(rows.into_iter().collect()),
        other => panic!("batch map form {other:?}"),
    }
}

/// The 32-byte key of a key byte: 32 copies of it, or after a `prefix` byte repeated 31 times.
fn key(prefix: &str, byte: u8) -> [u8; 32] {
    if prefix == "-" {
        return [byte; 32];
    }
    let mut key = [u8::from_str_radix(prefix, 16).unwrap(); 32];
    key[31] = byte;
    key
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// The blocks of a `chain` or `fill` cell, in order: (32-byte key, `qc` and time unless absent).
fn chain<'a>(cell: &'a str, prefix: &str) -> Vec<([u8; 32], Option<(&'a str, PackedDateTime)>)> {
    if cell == "-" {
        return vec![];
    }
    cell.split(',')
        .map(|ancestor| {
            let parts: Vec<&str> = ancestor.split('/').collect();
            let key = key(prefix, u8::from_str_radix(parts[0], 16).unwrap());
            match parts[1..] {
                ["absent"] => (key, None),
                [qc, t] => (key, Some((qc, time(t)))),
                _ => panic!("ancestor {ancestor}"),
            }
        })
        .collect()
}

#[test]
fn try_vote_matches_emulated_target() {
    let vectors = table(VOTE);
    assert_eq!(vectors.len(), 89);
    for v in &vectors {
        let id = v["id"];
        let (clock, block_time) = (time(v["clock"]), time(v["time"]));
        let mut before = RoundState::<u64>::new(SELF, v["cur"].parse().unwrap());
        before.last_voted_round = v["voted"].parse().unwrap();
        before.min_vote_time = time(v["min"]);
        before.clock = clock;
        before.vote_pacing_enabled = v["pacing"] == "1";
        before.timed_out_this_round = v["timed_out"] == "1";
        let expected_min = match v["min_out"] {
            "=" => before.min_vote_time,
            cell => time(cell),
        };

        // The drift the target compared, from the model's duration (0x162a290).
        if v["drift"] != "-" {
            let since = packed_duration_since(block_time, clock);
            let drift: f64 = v["drift"].parse().unwrap();
            assert_eq!(
                target_seconds(since).to_bits(),
                drift.to_bits(),
                "{id}: drift"
            );
            assert_eq!(drift > 3.5, v["exit"] == "drift", "{id}: drift decision");
            assert_eq!(
                drift > 3.5,
                since.unsigned_abs() > 3_500_000_000,
                "{id}: in nanoseconds"
            );
        }

        // The packed block time of block +0x110 as stored, V38's +262142-12-31 included.
        let ancestors = chain(v["chain"], v["prefix"]);
        let link = |i: usize| ancestors.get(i).map_or([0; 32], |a| a.0);
        let block = header(v["qc"], link(0), block_time, hashes(v["txs"], v["prefix"]));
        let mut state = HotStuffVoteState {
            committed_round: v["committed"].parse().unwrap(),
            zero_hash_round: v["zero"].parse().unwrap(),
            ..Default::default()
        };
        state.pending_blocks.insert(block.block_hash, block.clone());
        for (i, (key, stored)) in ancestors.iter().enumerate() {
            if let Some((qc, t)) = stored {
                // Only the nearest ancestor carries transactions (`parent_txs`).
                let txs = if i == 0 {
                    hashes(v["parent_txs"], v["prefix"])
                } else {
                    vec![]
                };
                let parent = header(qc, link(i + 1), *t, txs);
                assert!(
                    state.pending_blocks.insert(*key, parent).is_none(),
                    "{id}: key"
                );
            }
        }
        // Fillers: QC round 1 and a zero parent hash, so never a candidate or an ancestor.
        for (key, stored) in chain(v["fill"], v["prefix"]) {
            let (qc, t) = stored.expect("stored filler");
            let filler = header(qc, [0; 32], t, vec![]);
            assert!(
                state.pending_blocks.insert(key, filler).is_none(),
                "{id}: filler key"
            );
        }
        let calls = RefCell::new(vec![]);
        let stakes = Stakes {
            snapshot: v["stake"] == "ok",
            member: v["member"] == "1",
            calls: &calls,
        };
        let leaders = Leaders {
            answer: v["proposer"],
            calls: &calls,
        };
        // The batch maps 0x2e1f740 searches (state+0x280, then state+0x2a0), and a request
        // sink that, like the emulated 0x2e20050, records the hash and reason and returns no
        // message.
        let store = BatchStore {
            prefix: [0; 57],
            primary: batch_map(v["first"], v["prefix"]),
            fallback: batch_map(v["second"], v["prefix"]),
        };
        let asked = RefCell::new(Vec::<String>::new());
        let mut actions = vec![];
        let requests = VoteRequests {
            decide: |hash: [u8; 32], reason: u8| -> Option<u64> {
                asked
                    .borrow_mut()
                    .push(format!("request:{reason}:{}", hex(&hash)));
                None
            },
            actions: &mut actions,
        };
        let mut rounds = before.clone();
        let outcome =
            state.try_vote_with_requests(&mut rounds, &stakes, &leaders, &store, |b| b, requests);
        assert!(actions.is_empty(), "{id}: request actions");
        let expected_requests: Vec<&str> = v["effects"]
            .split(';')
            .filter(|e| e.starts_with("request:"))
            .collect();
        assert_eq!(
            asked
                .borrow()
                .iter()
                .map(String::as_str)
                .collect::<Vec<_>>(),
            expected_requests,
            "{id}: requests"
        );

        let exit = exit_of(&outcome);
        assert!(
            exit.split('|').any(|e| e == v["exit"]),
            "{id}: {outcome:?} vs {}",
            v["exit"]
        );
        if let TryVoteOutcome::MissingParentBlock(hash) = outcome {
            // The emulated request at 0x2e082a4 names the whole missing hash with reason 4.
            let asked = format!("request:4:{}", hex(&hash));
            assert!(v["effects"].split(';').any(|e| e == asked), "{id}: request");
            assert_eq!(hash, link(0), "{id}: missing parent");
        }
        if let TryVoteOutcome::MissingTxBatch(hash) = outcome {
            // The last batch check of `order` found nothing (t0) for this hash.
            let missed = v["order"]
                .split(',')
                .filter_map(|e| e.strip_prefix("t0:"))
                .last()
                .expect("a missing batch");
            let byte = u8::from_str_radix(missed, 16).unwrap();
            assert_eq!(hash, key(v["prefix"], byte), "{id}: missing batch");
        }
        if let TryVoteOutcome::BlockTooFarInPast { drift_nanos }
        | TryVoteOutcome::BlockTooFarInFuture { drift_nanos } = outcome
        {
            let since = packed_duration_since(block_time, clock);
            let exact = since.unsigned_abs().min(u128::from(u64::MAX));
            assert_eq!(
                u128::from(drift_nanos),
                exact,
                "{id}: saturated drift_nanos"
            );
            let past = matches!(outcome, TryVoteOutcome::BlockTooFarInPast { .. });
            assert_eq!(past, block_time < clock, "{id}: direction");
        }

        // Only +0xae8, +0xb90 and the queue at +0x3c0 change: a vote message (length +0x3d0
        // goes from 0 to 1 in the emulation) joins the outbound queue.
        let mut after = before.clone();
        if v["voted_out"] != "=" {
            after.last_voted_round = v["voted_out"].parse().unwrap();
        }
        after.min_vote_time = expected_min;
        if v["message"] != "-" {
            after.outbound.push(OutboundMessageKind::Vote);
        }
        assert_eq!(rounds, after, "{id}: round state");

        let expected_calls: Vec<&str> = v["effects"]
            .split(';')
            .filter(|e| e.starts_with("stake:") || e.starts_with("proposer:"))
            .collect();
        assert_eq!(
            calls.borrow().as_slice(),
            expected_calls.as_slice(),
            "{id}: calls"
        );

        match (v["message"], &outcome) {
            ("-", TryVoteOutcome::VoteEmitted { .. }) => panic!("{id}: unexpected vote"),
            ("-", _) => {}
            (
                message,
                TryVoteOutcome::VoteEmitted {
                    block_round,
                    block_hash,
                    next_leader_round,
                    recipient,
                    new_min_vote_time,
                },
            ) => {
                let recipient = match *recipient {
                    SELF => "self",
                    OTHER => "other",
                    _ => panic!("{id}: recipient"),
                };
                let model = format!(
                    "vote:{block_round}:{}:{}:{:02x}:self:{recipient}",
                    block.parent_round, block.validator_set_round, block_hash[0]
                );
                assert_eq!(model, message, "{id}: vote");
                assert_eq!(
                    *new_min_vote_time, rounds.min_vote_time,
                    "{id}: reported time"
                );
                let asked = format!("proposer:{next_leader_round}:{}", block.validator_set_round);
                assert_eq!(
                    expected_calls.last(),
                    Some(&asked.as_str()),
                    "{id}: leader round"
                );
            }
            (message, other) => panic!("{id}: {other:?} instead of {message}"),
        }
    }
}

/// The f64 comparison at 0x2e0849c and the integer one in the model agree on every
/// duration within 1,000 nanoseconds of either boundary and far from it.
#[test]
fn seconds_comparison_equals_nanosecond_comparison() {
    let edges = [3_500_000_000i128, -3_500_000_000];
    for edge in edges {
        for since in edge - 1_000..=edge + 1_000 {
            assert_eq!(
                target_seconds(since) > 3.5,
                since.unsigned_abs() > 3_500_000_000
            );
        }
    }
    for since in [0, 1, -1, i128::from(i64::MAX), i128::from(i64::MIN) + 1] {
        assert_eq!(
            target_seconds(since) > 3.5,
            since.unsigned_abs() > 3_500_000_000
        );
    }
}

/// `packed_from_unix_nanos` reproduces the dates and flags the target's day addition
/// 0x16290d0 produced across the year ends 2027, 2029, 2031, 2099 and 2399 (advance packet
/// vectors A45..A49), and every date in the vote vectors that a `u64` time holds.
#[test]
fn unix_conversion_matches_target_dates() {
    let mut checked = 0;
    for v in table(ADVANCE) {
        let hex = v["min_vote"];
        if !(["A45", "A46", "A47", "A48", "A49"].contains(&v["id"])) {
            continue;
        }
        let byte = |i: usize| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap();
        let word =
            |at: usize| u32::from_le_bytes([byte(at), byte(at + 1), byte(at + 2), byte(at + 3)]);
        let packed = (word(0) as i32, word(4), word(8));
        let nanos = unix_nanos(packed).expect("year below 2554");
        assert_eq!(packed_from_unix_nanos(nanos), packed, "{}", v["id"]);
        checked += 1;
    }
    for v in table(VOTE) {
        for column in ["min", "clock", "time", "min_out"] {
            if v[column] == "=" {
                continue;
            }
            let packed = time(v[column]);
            if let Some(nanos) = unix_nanos(packed) {
                assert_eq!(
                    packed_from_unix_nanos(nanos),
                    packed,
                    "{} {column}",
                    v["id"]
                );
                checked += 1;
            }
        }
    }
    assert!(checked > 100, "{checked}");
}
