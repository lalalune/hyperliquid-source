//! Replays the node #115 multi-step traces of RE-008-node115-consensus-multistep-trace
//! through one `HotStuffVoteState` and one `RoundState` per trace. Every expected value
//! comes from interpreting the target bytes of 0x2e08750, 0x2e1fe30, 0x2cacdb0 (with its
//! map helpers), 0x2e19920, 0x2e154e0, the vote 0x2e07a00, block registration 0x2e1da10 and
//! the commit 0x2e157c0 (with their helpers; trace G with TC-justified blocks, trace H with
//! transactions) on one persistent state (see that packet's verify.py); this file only
//! parses the retained trace.tsv. After every step the model
//! state is compared with the emulated state, so a divergence at one step is reported there
//! even when later steps would hide it.

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};

use node115_consensus::nested_certificate::sigmap::SigMap;
use node115_consensus::round_progression::{CertifiedMark, PackedDateTime, packed_duration_since};
use node115_consensus::voting::add_tx::{AddTxOutcome, DecodedTx, TxAction, keccak256};
use node115_consensus::voting::commit_step::{CommitOutcome, CommitReport};
use node115_consensus::voting::register::RegisterBlockResult;
use node115_consensus::voting::{AncestorChainOutcome, BatchMeta, StoredQc, VoteMembership, vote_data};
use node115_consensus::{
    Address, AdvanceRoundReport, AdvanceTransitionKind, BlockJustification, BlockProposerProvider,
    BuiltTimeoutCertificate, Certificate, ConsensusBlock, HotStuffVoteState, OutboundMessageKind,
    PendingBlockHeader, ProposerProvider, QcSummary, RoundState, TryVoteOutcome,
    VerifiableTimeoutCertificate, advance_round,
};

const TRACE: &str =
    include_str!("../../../research/work-items/RE-008-node115-consensus-multistep-trace/trace.tsv");

const SELF: Address = [
    0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38, 0x39, 0x3a, 0x3b, 0x3c, 0x3d, 0x3e, 0x3f, 0x40,
    0x41, 0x42, 0x43, 0x44,
];
const OTHER: Address = [0x61; 20];
/// The `Utc::now` stub of verify.py (`on_utc`): 2026-12-16, second 777, nanosecond 0.
const NOW: PackedDateTime = ((2026 << 13) | (350 << 4) | 0o12, 777, 0);

/// The stub schedule of verify.py: this node leads every third round.
#[derive(Default)]
struct Schedule {
    asked: RefCell<Vec<u64>>,
}

impl ProposerProvider for Schedule {
    fn proposer_for_round(&self, round: u64) -> Option<Address> {
        self.asked.borrow_mut().push(round);
        Some(if round % 3 == 0 { SELF } else { OTHER })
    }
}

/// The vote path's stubs in verify.py: every stake set exists and holds this node; the
/// next leader follows the same schedule as `Schedule`. Both log their calls.
struct VoteStubs {
    calls: RefCell<Vec<String>>,
}

impl VoteMembership for VoteStubs {
    fn membership(&self, round: u64, address: &Address) -> Option<bool> {
        assert_eq!(*address, SELF);
        let mut calls = self.calls.borrow_mut();
        calls.push(format!("stake:{round}"));
        calls.push("member".to_string());
        Some(true)
    }
}

impl BlockProposerProvider for VoteStubs {
    type Error = ();
    fn proposer_for_block(&self, round: u64, set_round: u64) -> Result<Address, ()> {
        self.calls
            .borrow_mut()
            .push(format!("proposer:{round}:{set_round}"));
        Ok(if round % 3 == 0 { SELF } else { OTHER })
    }
}

fn exit_of(outcome: &TryVoteOutcome<()>) -> &'static str {
    match outcome {
        TryVoteOutcome::VotePacingNotElapsed => "pacing",
        TryVoteOutcome::AlreadyVotedOrCommitted => "voted",
        TryVoteOutcome::NoBlockForCurrentRound => "no_block",
        TryVoteOutcome::MissingParentBlock(_) => "parent_missing",
        TryVoteOutcome::NonIncreasingTimestamp => "time_order",
        TryVoteOutcome::AlreadyTimedOutInRound => "timed_out",
        TryVoteOutcome::BlockTooFarInFuture { .. } | TryVoteOutcome::BlockTooFarInPast { .. } => {
            "drift"
        }
        TryVoteOutcome::VoteEmitted { .. } => "vote",
        TryVoteOutcome::MissingTxBatch(_) => "tx_missing",
        TryVoteOutcome::DuplicateBroadcasterNonce { .. }
        | TryVoteOutcome::UnexpectedBroadcaster { .. }
        | TryVoteOutcome::BatchInUncommittedAncestor(_)
        | TryVoteOutcome::BatchExcludedByState(_)
        | TryVoteOutcome::BlockPayloadTooLarge { .. } => "batch_refused",
        other => panic!("unexpected outcome {other:?}"),
    }
}

/// The f64 of 0x1567ba0 (as in vote_time_vectors.rs): whole seconds and the remainder with
/// the same sign, seconds + nanoseconds / 1e9, the sign cleared.
fn target_seconds(since: i128) -> f64 {
    let secs = (since / 1_000_000_000) as i64;
    let nanos = (since % 1_000_000_000) as i32;
    (secs as f64 + f64::from(nanos) / 1e9).abs()
}

fn packed(text: &[&str]) -> PackedDateTime {
    let date = u32::from_str_radix(text[0].trim_start_matches("0x"), 16).unwrap() as i32;
    (date, text[1].parse().unwrap(), text[2].parse().unwrap())
}

/// A QC of verify.py's `put_qc`: (round q, f38 q - 1, f40 0) certifying `hash`.
fn qc_of(q: u64, hash: [u8; 32]) -> Certificate {
    Certificate {
        sigs: SigMap::empty_ring(),
        pair: [0; 2],
        f30: q,
        f38: q.max(1) - 1,
        f40: 0,
        hash,
    }
}

/// A block of the `block` and `register` steps, projected by the model's own
/// `PendingBlockHeader::from_block`. `just` is the QC round q (its QC certifies the parent, zero
/// for genesis), or (trace G) `tc<r>/<qh>/<high parent>[/<extra>]`: a TC for round r whose high QC
/// (round qh) certifies the high parent, and an optional extra QC (round extra) certifying the
/// parent.
fn block_header(
    label: &str,
    just: &str,
    parent: [u8; 32],
    time: PackedDateTime,
    tx_hashes: Vec<[u8; 32]>,
    labels: &mut BTreeMap<[u8; 32], String>,
    blocks: &mut BTreeMap<[u8; 32], ConsensusBlock>,
) -> PendingBlockHeader {
    let justification = match just.strip_prefix("tc") {
        None => BlockJustification::Qc(qc_of(num(just), parent)),
        Some(tc) => {
            let parts: Vec<&str> = tc.split('/').collect();
            labels.insert(h(parts[2]), parts[2].to_string());
            let high_qc = qc_of(num(parts[1]), h(parts[2]));
            let extra_qc = parts.get(3).map(|extra| qc_of(num(extra), parent));
            if extra_qc.is_none() {
                assert_eq!(
                    h(parts[2]),
                    parent,
                    "{label}: a TC block's parent is its high QC's"
                );
            }
            BlockJustification::Tc {
                tc: VerifiableTimeoutCertificate {
                    high_qc,
                    round: num(parts[0]),
                    signatures: vec![],
                },
                extra_qc,
            }
        }
    };
    let block = ConsensusBlock {
        proposer: OTHER,
        tx_hashes,
        justification,
    };
    let header = PendingBlockHeader::from_block(&block, h(label), time);
    blocks.insert(h(label), block);
    header
}

/// Stub effects of one 0x2e07a00 run, in the order verify.py records them, from the model's
/// outcome, its logged stake/proposer calls and its pending map. The walk part follows the
/// candidate (the first pending block of the round by key) through found parents: one block
/// hash per block, then the request (reason 4) for a missing parent. The drift is the f64
/// rebuilt from the model's duration; verify.py appends it and the queued vote last, with the
/// vote's rounds from the model's `vote_data` (0x59608b0) of the candidate block.
fn vote_effects(
    vote: &HotStuffVoteState,
    rounds: &RoundState,
    outcome: &TryVoteOutcome<()>,
    calls: &[String],
    labels: &BTreeMap<[u8; 32], String>,
    blocks: &BTreeMap<[u8; 32], ConsensusBlock>,
) -> Vec<String> {
    let exit = exit_of(outcome);
    if matches!(exit, "pacing" | "voted" | "no_block") {
        assert!(calls.is_empty());
        return vec![];
    }
    let candidate = vote
        .pending_blocks
        .values()
        .find(|b| b.block_round == rounds.round)
        .unwrap();
    let mut out = Vec::new();
    let mut child = candidate;
    loop {
        out.push("hash:0".to_string());
        // The batch loop 0x2e07d80 before each parent lookup: a hash in neither map requests the
        // stub digest with reason 3 (trace H).
        if let TryVoteOutcome::MissingTxBatch(tx) = outcome {
            if child.tx_hashes.contains(tx) {
                out.push("request:3:b0b0b0b0b0b0b0b0".to_string());
                return out;
            }
        }
        if child.parent_hash == [0; 32] {
            break;
        }
        match vote.pending_blocks.get(&child.parent_hash) {
            None => {
                out.push(format!("request:4:{}", labels[&child.parent_hash]));
                break;
            }
            Some(parent) if child.time <= parent.time => break,
            Some(parent) => child = parent,
        }
        if child.block_round <= vote.committed_round {
            break;
        }
    }
    if matches!(exit, "time_order" | "parent_missing") {
        assert!(calls.is_empty());
        return out;
    }
    if exit == "batch_refused" {
        // The second batch loop: the dropped ConsensusError (tags 38 and 39), then the ancestor
        // set's drop.
        assert!(calls.is_empty());
        match outcome {
            TryVoteOutcome::UnexpectedBroadcaster { .. } => out.push("drop_error:38".to_string()),
            TryVoteOutcome::DuplicateBroadcasterNonce { .. } => out.push("drop_error:39".to_string()),
            _ => {}
        }
        out.push("drop_set".to_string());
        return out;
    }
    out.push("drop_set".to_string());
    out.push("hash:0".to_string());
    out.extend(calls[..2].iter().cloned());
    let drift = format!(
        "drift:{}",
        target_seconds(packed_duration_since(candidate.time, rounds.clock))
    );
    match outcome {
        TryVoteOutcome::AlreadyTimedOutInRound => {
            out.push("lazy".to_string());
            out.push("drop_justification".to_string());
        }
        TryVoteOutcome::BlockTooFarInFuture { .. } | TryVoteOutcome::BlockTooFarInPast { .. } => {
            out.push("drop_justification".to_string());
            out.push(drift);
        }
        TryVoteOutcome::VoteEmitted {
            block_round,
            block_hash,
            next_leader_round,
            recipient,
            ..
        } => {
            assert_eq!(*block_hash, candidate.block_hash);
            assert_eq!(*next_leader_round, candidate.parent_round + 2);
            out.push("hash:1".to_string());
            out.push("sign_vote".to_string());
            out.push(calls[2].clone());
            out.push("drop_justification".to_string());
            out.push(drift);
            let data = vote_data(&blocks[&candidate.block_hash], SELF);
            assert_eq!(data.block_round, *block_round);
            assert_eq!(data.validator_set_round, candidate.validator_set_round);
            out.push(format!(
                "vote:{}:{}:{}:b0:{}",
                data.block_round,
                data.certificate_round,
                data.validator_set_round,
                if *recipient == SELF { "self" } else { "other" }
            ));
        }
        other => panic!("{other:?}"),
    }
    out
}

/// verify.py `h`: the stand-in block hash of a label.
fn h(label: &str) -> [u8; 32] {
    let raw = label.as_bytes();
    std::array::from_fn(|i| ((i * 0x1d) as u8) ^ raw[i % raw.len()])
}

fn hex32(text: &str) -> [u8; 32] {
    std::array::from_fn(|i| u8::from_str_radix(&text[2 * i..2 * i + 2], 16).unwrap())
}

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

fn num(text: &str) -> u64 {
    text.parse().unwrap()
}

fn construct(limit: u64) -> (HotStuffVoteState, RoundState) {
    let mut vote = HotStuffVoteState::default();
    vote.certified_fifo.limit = limit;
    // verify.py's state: byte +0x338 and qword +0x330 are zero, so the fast path compares with 0.
    vote.broadcaster_fast_path = Some(0);
    vote.highest_qc = Some(StoredQc::Summary(QcSummary {
        round: 0,
        block_hash: h("g0"),
    }));
    let mut rounds = RoundState::new(SELF, 1);
    rounds.vote_pacing_enabled = true;
    rounds.certified_mark_seed = CertifiedMark::Other;
    rounds.shared_certified_mark = CertifiedMark::Unset;
    (vote, rounds)
}

fn kind_tag(kind: OutboundMessageKind, labels: &BTreeMap<[u8; 32], String>) -> String {
    match kind {
        OutboundMessageKind::Vote => "1".to_string(),
        OutboundMessageKind::LocalTimeout => "2".to_string(),
        OutboundMessageKind::LastTimeoutCertificate => "3".to_string(),
        OutboundMessageKind::CommittedBlock(hash) => format!("0={}", labels[&hash]),
        OutboundMessageKind::BlockRequest { .. } => unreachable!("only the event handler asks"),
    }
}

/// Stub effects of one 0x2e157c0 run before its vote, in the order verify.py records them,
/// from the model's report: requests (reason 0 for a missing certified block or parent, 2 for a
/// missing ancestor after the lazy static read), the parent hash, the gauges and records, the
/// pruning pass (one set drop, one justification drop per removed block, the record when any
/// was removed), the jailed and stake queries of the old and new committed rounds, and the two
/// interval histograms per committed block.
fn commit_effects(
    report: &CommitReport<()>,
    committed_after: u64,
    labels: &BTreeMap<[u8; 32], String>,
    sent: &BTreeSet<[u8; 32]>,
) -> Vec<String> {
    // 0x2e210f0: the uncarried second-map batches, then the drop of its carried set; nothing
    // when the second map is empty. The second map holds the only reference to its batch Arcs
    // (add_tx inserts into the first map only), so each drop releases its Arc even when add_tx
    // sent a batch of the same hash (I28).
    let retain_second = |out: &mut Vec<String>, dropped: &Option<Vec<[u8; 32]>>| {
        if let Some(dropped) = dropped {
            for hash in dropped {
                out.push(format!("drop_batch:{}", labels[hash]));
            }
            out.push("drop_set".to_string());
        }
    };
    let prune = |out: &mut Vec<String>| {
        out.push("drop_set".to_string());
        out.extend(
            report
                .pruned
                .iter()
                .map(|_| "drop_justification".to_string()),
        );
        if !report.pruned.is_empty() {
            out.push("liner:dropping_blocks".to_string());
        }
        retain_second(out, &report.second_map_dropped);
    };
    let mut out = Vec::new();
    match &report.outcome {
        CommitOutcome::ZeroHighestQc
        | CommitOutcome::GenesisParent
        | CommitOutcome::NotConsecutive
        | CommitOutcome::SkipsCommittedRound => {}
        CommitOutcome::MissingCertifiedBlock(hash) | CommitOutcome::MissingParent(hash) => {
            out.push(format!("request:0:{}", labels[hash]));
        }
        CommitOutcome::NotAboveCommitted { pruned } => {
            out.push("hash:0".to_string());
            if *pruned {
                prune(&mut out);
            }
        }
        CommitOutcome::MissingCommittedBatch { collected, .. } => {
            out.push("hash:0".to_string());
            out.push("request:1:b0b0b0b0b0b0b0b0".to_string());
            for hash in collected {
                out.push(format!("drop_committed:{}", labels[hash]));
                out.push("drop_committed_txs".to_string());
            }
        }
        CommitOutcome::MissingAncestor { missing, collected } => {
            out.push("hash:0".to_string());
            out.push("lazy".to_string());
            out.push(format!("request:2:{}", labels[missing]));
            for hash in collected {
                out.push(format!("drop_committed:{}", labels[hash]));
                out.push("drop_committed_txs".to_string());
            }
        }
        CommitOutcome::Committed(blocks) => {
            out.push("hash:0".to_string());
            out.push(format!("gauge:0:{}", blocks.len()));
            out.push(format!("gauge:1:{}", report.tx_count));
            out.push(format!("gauge:2:{}", report.tx_bytes));
            out.push("liner:committed".to_string());
            out.push("liner:committed_block_sizes".to_string());
            for age in &report.tx_ages {
                out.push(format!("hist:21:{age:?}"));
            }
            if let Some(dropped) = &report.tx_loop_second_map_dropped {
                retain_second(&mut out, dropped);
            }
            if !report.expired.is_empty() {
                // A batch add_tx admitted (trace I) keeps the reference its channel message holds,
                // so expiry releases one reference and no Arc::drop_slow runs.
                for hash in report.expired.iter().filter(|hash| !sent.contains(*hash)) {
                    out.push(format!("drop_batch:{}", labels[hash]));
                }
                out.push("liner:dropping_txs".to_string());
                out.push(format!("gauge:3:{}", report.expired.len()));
            }
            prune(&mut out);
            assert!(report.previous_committed_round < committed_after);
            for round in [report.previous_committed_round, committed_after] {
                out.push(format!("jailed:{round}"));
            }
            for round in [report.previous_committed_round, committed_after] {
                out.push(format!("stake:{round}"));
            }
            for (block, now) in &report.intervals {
                out.push(format!("hist:19:{block:?}"));
                out.push(format!("hist:20:{now:?}"));
            }
        }
    }
    out
}

/// Native effects of one round advance, in the order 0x2e19920 emits them, from the model's
/// report and proposer queries; the history word is the highest QC's +0x40 (1000 + round).
fn advance_effects(
    report: &AdvanceRoundReport,
    asked: &[u64],
    history: u64,
    has_tc: bool,
) -> Vec<String> {
    let mut out = Vec::new();
    if !report.advanced {
        if has_tc {
            out.push("drop_tc".to_string());
        }
        assert!(asked.is_empty(), "stale advance asked {asked:?}");
        return out;
    }
    let mut queries = asked.iter();
    if has_tc {
        for _ in 0..2 {
            out.push(format!("proposer:{}:{history}", queries.next().unwrap()));
        }
        let kind = match report.transition_kind.unwrap() {
            AdvanceTransitionKind::SameRoundUnvoted => 0,
            AdvanceTransitionKind::SameRoundVoted => 1,
            AdvanceTransitionKind::SkippedRound => 2,
        };
        out.push(format!(
            "event:1:{kind}:{}:{}",
            report.previous_round, report.new_round
        ));
    } else {
        assert!(report.transition_kind.is_none());
        out.push(format!(
            "event:0:-:{}:{}",
            report.previous_round, report.new_round
        ));
    }
    out.push(format!("counter:{}", report.metric_code.unwrap() as u32));
    out.push("drop_timeouts".to_string());
    assert!(report.primary_timer_reset);
    out.push("timer:primary".to_string());
    out.push(format!("proposer:{}:{history}", queries.next().unwrap()));
    if report.leader_timer_reset {
        out.push("timer:leader".to_string());
    }
    assert!(queries.next().is_none());
    out
}

/// The result column and stub effects of one 0x2e1da10 run, in the order verify.py records
/// them, from the model's report. A refused block's QC is dropped; a stored one is sent. The
/// ancestor walk drops its set once more on either error exit, and an ancestor that is not
/// pending at all also reaches the Once of the lazy static at 0x64f01c0.
fn register_effects(
    vote: &HotStuffVoteState,
    label: &str,
    result: &RegisterBlockResult,
    ancestors: Option<&AncestorChainOutcome>,
    unknown_tx_hashes: &[[u8; 32]],
    labels: &BTreeMap<[u8; 32], String>,
) -> (String, Vec<String>) {
    let mut out = Vec::new();
    let al = match result {
        RegisterBlockResult::Stale {
            round,
            committed_round,
        } => format!("stale:{round}:{committed_round}"),
        RegisterBlockResult::NotNew => "not_new".to_string(),
        RegisterBlockResult::RoundConflict { existing } => {
            out.push(format!("hash_string:{}", labels[existing]));
            out.push(format!("hash_string:{label}"));
            "conflict".to_string()
        }
        RegisterBlockResult::Registered { displaced } => {
            if let Some(existing) = displaced {
                out.push(format!("hash_string:{}", labels[existing]));
                out.push("liner:evicting_displaced_block".to_string());
                out.push("drop_justification".to_string());
            }
            match ancestors.unwrap() {
                AncestorChainOutcome::Complete { .. } => {}
                AncestorChainOutcome::MissingBlock(hash) => {
                    if !vote.pending_blocks.contains_key(hash) {
                        out.push("lazy_once".to_string());
                    }
                    out.push("drop_set".to_string());
                }
            }
            out.push("drop_set".to_string());
            if !unknown_tx_hashes.is_empty() {
                out.push("liner:store_block_unknown_tx_hashes".to_string());
            }
            out.push(format!("send:{label}"));
            out.push("liner:register_block".to_string());
            return (format!("ok:{}", displaced.is_some() as u8), out);
        }
    };
    out.push("drop_justification".to_string());
    out.push("liner:register_block".to_string());
    (al, out)
}

fn highest(vote: &HotStuffVoteState) -> QcSummary {
    vote.highest_qc.as_ref().unwrap().summary()
}

#[test]
fn multistep_traces_match_node115() {
    check_trace(TRACE, 412);
}

#[test]
fn restricted_admission_and_commit_reclassification() {
    let trace = include_str!("../../../research/work-items/RE-008-i3926-pair23-A-mempool/trace.tsv");
    check_trace(trace, 23);
}

fn check_trace(trace: &str, count: usize) {
    let rows = table(trace);
    assert_eq!(rows.len(), count);
    let mut state: Option<(HotStuffVoteState, RoundState)> = None;
    let mut labels: BTreeMap<[u8; 32], String> = BTreeMap::new();
    // Trace I: the Keccak-256 key of each transaction add_tx saw, and those it sent on its channel.
    let mut tx_keys: BTreeMap<String, [u8; 32]> = BTreeMap::new();
    let mut sent: BTreeSet<[u8; 32]> = BTreeSet::new();
    let mut blocks: BTreeMap<[u8; 32], ConsensusBlock> = BTreeMap::new();
    let mut checked = 0;
    for row in &rows {
        let id = row["id"];
        let step = row["step"];
        let effects: Vec<&str> = match row["effects"] {
            "-" => vec![],
            // Frees come from the map's representation change (ring -> tree), which the
            // model's BTreeMap does not have; so do the `form:` records of trace J.
            text => text
                .split(';')
                .filter(|e| !e.starts_with("free:") && !e.starts_with("form:"))
                .collect(),
        };
        let mut expected_effects: Vec<String> = Vec::new();
        if step == "construct" {
            state = Some(construct(num(row["input"].strip_prefix("limit=").unwrap())));
            labels.insert(h("g0"), "g0".to_string());
        }
        let (vote, rounds) = state.as_mut().unwrap();
        let schedule = Schedule::default();
        match step {
            "construct" => {}
            "qc" => {
                let mut parts = row["input"].split(':');
                let round = num(parts.next().unwrap());
                let label = parts.next().unwrap();
                assert_eq!(hex32(parts.next().unwrap()), h(label), "{id}: hash");
                let before = highest(vote);
                let outcome = vote.process_qc(
                    rounds,
                    &schedule,
                    QcSummary {
                        round,
                        block_hash: h(label),
                    },
                );
                assert_eq!(
                    row["al"],
                    if outcome.advance.advanced { "1" } else { "0" },
                    "{id}: al"
                );
                assert_eq!(
                    row["replaced"] == "yes",
                    outcome.updated_highest_qc,
                    "{id}: replaced"
                );
                if let Some(alert) = outcome.equivocation_alert {
                    let existing = row["certified"]
                        .split_once(':')
                        .unwrap()
                        .1
                        .split(',')
                        .find_map(|pair| pair.strip_prefix(&format!("{round}=")))
                        .unwrap();
                    assert_eq!(alert.round, round, "{id}");
                    assert_eq!(alert.conflicting_hash, h(label), "{id}");
                    assert_eq!(alert.existing_hash, h(existing), "{id}");
                    expected_effects.push(format!("conflict:{round}:{label}:{existing}"));
                }
                // The rejected or replaced QC's (empty) signature map is dropped.
                expected_effects.push("drop_sigs".to_string());
                let history = 1000
                    + if outcome.updated_highest_qc {
                        round
                    } else {
                        before.round
                    };
                expected_effects.extend(advance_effects(
                    &outcome.advance,
                    &schedule.asked.borrow(),
                    history,
                    false,
                ));
            }
            "tc" => {
                let round = num(row["input"]);
                let tc = BuiltTimeoutCertificate {
                    round,
                    high_qc_round: highest(vote).round,
                    high_qc: 0,
                    signers: vec![],
                };
                let report = advance_round(rounds, round, Some(tc), &schedule);
                assert_eq!(
                    row["al"],
                    if report.advanced { "1" } else { "0" },
                    "{id}: al"
                );
                expected_effects.extend(advance_effects(
                    &report,
                    &schedule.asked.borrow(),
                    1000 + highest(vote).round,
                    true,
                ));
            }
            "timeout" => {
                let had_tc = rounds.last_tc.as_ref().map(|tc| tc.round);
                rounds.broadcast_local_timeout();
                // 0x2786260 signs (round, highest QC); the TC clone follows when one is held.
                let qc = highest(vote);
                expected_effects.push(format!(
                    "sign:{}:{}:{}:{}",
                    rounds.round,
                    qc.round,
                    label_of(row, &qc.block_hash),
                    1000 + qc.round
                ));
                if let Some(round) = had_tc {
                    expected_effects.push(format!("clone_tc:{round}"));
                }
            }
            "clock" => {
                let mut parts = row["input"].split(':');
                let date = i32::from_str_radix(parts.next().unwrap().trim_start_matches("0x"), 16)
                    .unwrap();
                let secs: u32 = parts.next().unwrap().parse().unwrap();
                let nanos: u32 = parts.next().unwrap().parse().unwrap();
                rounds.clock = (date, secs, nanos);
            }
            "block" | "register" => {
                let parts: Vec<&str> = row["input"].split(':').collect();
                let parent = match parts[2] {
                    "zero" => [0; 32],
                    label => {
                        labels.insert(h(label), label.to_string());
                        h(label)
                    }
                };
                labels.insert(h(parts[0]), parts[0].to_string());
                let txs: Vec<[u8; 32]> = match parts.get(6).and_then(|p| p.strip_prefix("tx=")) {
                    None => vec![],
                    Some(list) => list
                        .split(',')
                        .map(|tx| {
                            let key = tx_keys.get(tx).copied().unwrap_or_else(|| h(tx));
                            labels.insert(key, tx.to_string());
                            key
                        })
                        .collect(),
                };
                let header = block_header(
                    parts[0],
                    parts[1],
                    parent,
                    packed(&parts[3..]),
                    txs,
                    &mut labels,
                    &mut blocks,
                );
                if step == "block" {
                    vote.pending_blocks.insert(header.block_hash, header);
                } else {
                    let report = vote.register_block(header);
                    let (al, effects) = register_effects(
                        vote,
                        parts[0],
                        &report.result,
                        report.ancestors.as_ref(),
                        &report.unknown_tx_hashes,
                        &labels,
                    );
                    assert_eq!(row["al"], al, "{id}: register result");
                    expected_effects = effects;
                }
            }
            "committed" => vote.committed_round = num(row["input"]),
            "restricted" => {
                vote.restricted_broadcasters.insert(broadcaster(row["input"]));
                vote.broadcaster_fast_path = None;
            }
            "allow" => {
                for name in row["input"].split(',') {
                    vote.allowed_broadcasters.insert(broadcaster(name));
                }
            }
            "batch" | "txbatch" => {
                // `first|second:label/size/aux/nonce/broadcaster[/arrival date:secs:nanos],...`;
                // a repeated label replaces the batch. A `txbatch` (trace I) is keyed by the
                // Keccak-256 of the transaction bytes, as add_tx keys.
                let (which, list) = row["input"].split_once(':').unwrap();
                for cell in list.split(',') {
                    let f: Vec<&str> = cell.split('/').collect();
                    let hash = if step == "txbatch" {
                        let key = keccak256(&tx_bytes(f[0], num(f[1]) as usize));
                        tx_keys.insert(f[0].to_string(), key);
                        key
                    } else {
                        h(f[0])
                    };
                    labels.insert(hash, f[0].to_string());
                    // The harness builds a fresh backing Arc (strong count 1), also for a hash
                    // add_tx once sent on its channel (trace J re-adds the committed n9).
                    sent.remove(&hash);
                    vote.local_tx_sizes.remove(&hash);
                    vote.fallback_tx_sizes.remove(&hash);
                    let arrival = f.get(5).map(|t| packed(&t.split(':').collect::<Vec<_>>()));
                    assert_eq!(arrival.is_some(), which == "first", "{id}: arrival");
                    match which {
                        "first" => vote.local_tx_sizes.insert(hash, num(f[1])),
                        _ => vote.fallback_tx_sizes.insert(hash, num(f[1])),
                    };
                    vote.batch_meta.insert(
                        hash,
                        BatchMeta {
                            nonce: num(f[3]),
                            broadcaster: broadcaster(f[4]),
                            arrival,
                            // The aux word +0x40 is the weight 0x2e215f0 stores (trace I).
                            weight: num(f[2]),
                            fast_path: None,
                            secondary_eligible: false,
                        },
                    );
                }
            }
            "commit" => {
                // 0x2e157c0, then the vote it calls, then the proposal attempt 0x2e13ea0, which
                // in these rounds (this node does not lead them) only asks for the proposer.
                assert_ne!(
                    rounds.round % 3,
                    0,
                    "{id}: commit in a round this node leads"
                );
                let stubs = VoteStubs {
                    calls: RefCell::new(vec![]),
                };
                let before = rounds.clone();
                let report = vote.commit_and_vote(rounds, &stubs, &stubs, NOW);
                assert_eq!(row["al"], exit_of(&report.vote), "{id}: vote exit");
                expected_effects = commit_effects(&report, vote.committed_round, &labels, &sent);
                let voted = vote_effects(
                    vote,
                    &before,
                    &report.vote,
                    &stubs.calls.borrow(),
                    &labels,
                    &blocks,
                );
                let tail = voted
                    .iter()
                    .position(|e| e.starts_with("drift:"))
                    .unwrap_or(voted.len());
                expected_effects.extend(voted[..tail].iter().cloned());
                expected_effects.push(format!(
                    "proposer:{}:{}",
                    rounds.round,
                    1000 + highest(vote).round
                ));
                expected_effects.extend(voted[tail..].iter().cloned());
            }
            "addtx" => {
                let f: Vec<&str> = row["input"].split('/').collect();
                let label = f[0];
                let bytes = tx_bytes(label, num(f[1]) as usize);
                let key = keccak256(&bytes);
                labels.insert(key, label.to_string());
                tx_keys.insert(label.to_string(), key);
                let decoded = (f[2] != "undecodable").then(|| DecodedTx {
                    nonce: num(f[2]),
                    broadcaster: broadcaster(f[3]),
                    actions: actions(f[4]),
                });
                assert_ne!(rounds.round % 3, 0, "{id}: add_tx in a round this node leads");
                let stubs = VoteStubs {
                    calls: RefCell::new(vec![]),
                };
                let before = rounds.clone();
                let report = vote.add_tx(
                    rounds,
                    &bytes,
                    |input| {
                        assert_eq!(input, &bytes[..]);
                        decoded
                    },
                    &stubs,
                    &stubs,
                    NOW,
                );
                assert_eq!(report.outcome.tx_hash(), key, "{id}: hash");
                assert_eq!(row["al"], exit_of(&report.commit.vote), "{id}: vote exit");
                // add_tx's own effects: the decoder, the Arc it releases (refused) or sends
                // (accepted), the event-log record and, for error 36, the Once at 0x64f01c0.
                let outcome = &report.outcome;
                if outcome.decoded() {
                    let ok = !matches!(outcome, AddTxOutcome::NotSignedAction { .. });
                    expected_effects.push(format!("decode:{label}:{}", if ok { "ok" } else { "err" }));
                    if !ok {
                        expected_effects.push("drop_decode_error".to_string());
                    }
                }
                match outcome.error_tag() {
                    None => {
                        sent.insert(key);
                        expected_effects.push(format!("send_tx:{label}"));
                        expected_effects.push("liner:add_tx_ok".to_string());
                        expected_effects.push(format!("add_tx:ok:{label}"));
                    }
                    Some(tag) => {
                        expected_effects.push(format!("drop_batch:{label}"));
                        expected_effects.push("liner:add_tx_err".to_string());
                        let extra = match outcome {
                            AddTxOutcome::UnexpectedBroadcaster { broadcaster: who, .. } => {
                                format!(":{}", if *who == broadcaster("p") { "p" } else { "q" })
                            }
                            AddTxOutcome::DuplicateBroadcasterNonce { existing, .. } => {
                                format!(":{}", labels[existing])
                            }
                            _ => String::new(),
                        };
                        expected_effects.push(format!("add_tx:err:{tag}:{label}{extra}"));
                        if tag == 36 {
                            expected_effects.push("lazy_once".to_string());
                        }
                    }
                }
                // Then the commit 0x2e157c0 with its vote and proposal attempt, as a commit step.
                expected_effects.extend(commit_effects(&report.commit, vote.committed_round, &labels, &sent));
                let voted = vote_effects(
                    vote,
                    &before,
                    &report.commit.vote,
                    &stubs.calls.borrow(),
                    &labels,
                    &blocks,
                );
                let tail = voted
                    .iter()
                    .position(|e| e.starts_with("drift:"))
                    .unwrap_or(voted.len());
                expected_effects.extend(voted[..tail].iter().cloned());
                expected_effects.push(format!(
                    "proposer:{}:{}",
                    rounds.round,
                    1000 + highest(vote).round
                ));
                expected_effects.extend(voted[tail..].iter().cloned());
                if matches!(outcome, AddTxOutcome::Accepted { .. }) {
                    // The harness's view of the stored element: arrival, nonce, broadcaster, weight.
                    let meta = vote.batch_meta[&key];
                    let (date, secs, nanos) = meta.arrival.unwrap();
                    expected_effects.push(format!(
                        "inserted:{label}:{date:#x}:{secs}:{nanos}:{}:{}:{}",
                        meta.nonce,
                        if meta.broadcaster == broadcaster("p") { "p" } else { "q" },
                        meta.weight
                    ));
                }
            }
            "vote" => {
                let stubs = VoteStubs {
                    calls: RefCell::new(vec![]),
                };
                let before = rounds.clone();
                let outcome = vote.try_vote(rounds, &stubs, &stubs);
                assert_eq!(row["al"], exit_of(&outcome), "{id}: vote exit");
                expected_effects = vote_effects(
                    vote,
                    &before,
                    &outcome,
                    &stubs.calls.borrow(),
                    &labels,
                    &blocks,
                );
            }
            other => panic!("{id}: step {other}"),
        }
        // The drift is compared by its f64 bits.
        let (drift, rest): (Vec<&str>, Vec<&str>) = effects
            .iter()
            .copied()
            .partition(|e| e.starts_with("drift:"));
        let (expected_drift, expected_rest): (Vec<&str>, Vec<&str>) = expected_effects
            .iter()
            .map(String::as_str)
            .partition(|e| e.starts_with("drift:"));
        assert_eq!(rest, expected_rest, "{id}: effects");
        assert_eq!(drift.len(), expected_drift.len(), "{id}: drift");
        for (got, want) in drift.iter().zip(expected_drift) {
            let got: f64 = got[6..].parse().unwrap();
            let want: f64 = want[6..].parse().unwrap();
            assert_eq!(got.to_bits(), want.to_bits(), "{id}: drift");
        }
        let position = |list: &[&str]| list.iter().position(|e| e.starts_with("drift:"));
        let expected_refs: Vec<&str> = expected_effects.iter().map(String::as_str).collect();
        assert_eq!(
            position(&effects),
            position(&expected_refs),
            "{id}: drift position"
        );

        // Whole-state comparison after the step.
        assert_eq!(num(row["round"]), rounds.round, "{id}: round");
        assert_eq!(num(row["voted"]), rounds.last_voted_round, "{id}: voted");
        let mut hq = row["highest"].split(':');
        let qc = highest(vote);
        assert_eq!(num(hq.next().unwrap()), qc.round, "{id}: highest round");
        assert_eq!(h(hq.next().unwrap()), qc.block_hash, "{id}: highest hash");
        assert_eq!(
            num(hq.next().unwrap()),
            1000 + qc.round,
            "{id}: highest history word"
        );
        let order: Vec<u64> = match row["fifo"] {
            "-" => vec![],
            text => text.split(',').map(num).collect(),
        };
        assert_eq!(
            order,
            Vec::from(vote.certified_fifo.order.clone()),
            "{id}: fifo order"
        );
        let certified: BTreeMap<u64, [u8; 32]> = match row["certified"].split_once(':').unwrap().1 {
            "-" => BTreeMap::new(),
            text => text
                .split(',')
                .map(|pair| {
                    let (key, label) = pair.split_once('=').unwrap();
                    (num(key), h(label))
                })
                .collect(),
        };
        assert_eq!(certified, vote.certified_blocks, "{id}: certified map");
        let flags = format!(
            "{}:{}",
            rounds.timed_out_this_round as u8, rounds.secondary_timeout_flag as u8
        );
        assert_eq!(row["flags"], flags, "{id}: flags");
        assert_eq!(num(row["counter"]), rounds.timeout_counter, "{id}: counter");
        let last_tc = match &rounds.last_tc {
            None => "none".to_string(),
            Some(tc) => format!("round={}", tc.round),
        };
        assert_eq!(row["last_tc"], last_tc, "{id}: last TC");
        let timers = format!(
            "{}:{}",
            rounds.primary_timer_enabled as u8, rounds.leader_timer_enabled as u8
        );
        assert_eq!(row["timers"], timers, "{id}: timer flags");
        let mv: PackedDateTime = rounds.min_vote_time;
        assert_eq!(
            row["min_vote"],
            format!("{:#x}:{}:{}", mv.0, mv.1, mv.2),
            "{id}: min vote time"
        );
        let cell = match rounds.shared_certified_mark {
            CertifiedMark::Unset => "2:0".to_string(),
            CertifiedMark::Round(round) => format!("1:{round}"),
            CertifiedMark::Other => panic!("{id}: tag-0 cell never expected"),
        };
        assert_eq!(row["cell"], cell, "{id}: shared mark");
        let outbound: Vec<String> = rounds
            .outbound
            .iter()
            .map(|kind| kind_tag(*kind, &labels))
            .collect();
        let expected_outbound = if row["outbound"] == "-" {
            String::new()
        } else {
            row["outbound"].to_string()
        };
        assert_eq!(
            expected_outbound,
            outbound.join(","),
            "{id}: outbound queue"
        );
        let pending: Vec<String> = vote
            .pending_blocks
            .values()
            .map(|b| format!("{}/{}", labels[&b.block_hash], b.block_round))
            .collect();
        let form = row["pending"].split_once(':').unwrap();
        let expected_pending = if form.1 == "-" {
            String::new()
        } else {
            form.1.to_string()
        };
        assert_eq!(expected_pending, pending.join(","), "{id}: pending map");
        assert_eq!(
            num(row["committed"]),
            vote.committed_round,
            "{id}: committed round"
        );
        assert_eq!(row["batches"], batch_view(vote, &labels, &sent), "{id}: batch state");
        checked += 1;
    }
    assert_eq!(checked, count);
}

/// verify.py `tx_bytes`: the label, then '/' up to the size.
fn tx_bytes(label: &str, size: usize) -> Vec<u8> {
    let mut bytes = label.as_bytes().to_vec();
    assert!(size >= bytes.len());
    bytes.resize(size, b'/');
    bytes
}

/// The actions of an `addtx` row: `-`, or `kind[xN]` items (kind 0x88 carries a list of N
/// elements; the other kinds no fields; every +0x38 word is zero).
fn actions(text: &str) -> Vec<TxAction> {
    if text == "-" {
        return vec![];
    }
    text.split(',')
        .map(|item| {
            let item = item.strip_prefix("0x").unwrap();
            let (kind, count) = item.split_once('x').unwrap_or((item, "0"));
            TxAction {
                kind: u64::from_str_radix(kind, 16).unwrap(),
                subtype: 0,
                list_len: num(count),
                word_38: 0,
            }
        })
        .collect()
}

/// verify.py `BROADCASTERS`.
fn broadcaster(name: &str) -> Address {
    match name {
        "p" => [0x70; 20],
        "q" => [0x71; 20],
        other => panic!("broadcaster {other}"),
    }
}

/// The `batches` column of verify.py from the model: both maps in key order (every backing
/// Arc's strong count is 1, or 2 for a batch add_tx sent on its undrained channel), the committed
/// hashes in insertion order and the (broadcaster, nonce) map in key order.
fn batch_view(
    vote: &HotStuffVoteState,
    labels: &BTreeMap<[u8; 32], String>,
    sent: &BTreeSet<[u8; 32]>,
) -> String {
    let mut parts = Vec::new();
    for (which, map) in [("first", &vote.local_tx_sizes), ("second", &vote.fallback_tx_sizes)] {
        if !map.is_empty() {
            let cells: Vec<String> = map
                .keys()
                .map(|k| format!("{}/{}", labels[k], 1 + sent.contains(k) as u8))
                .collect();
            parts.push(format!("{which}:{}", cells.join(",")));
        }
    }
    assert_eq!(
        vote.committed_order.iter().copied().collect::<std::collections::BTreeSet<_>>(),
        vote.excluded_batches
    );
    if !vote.committed_order.is_empty() {
        let cells: Vec<&str> = vote.committed_order.iter().map(|k| labels[k].as_str()).collect();
        parts.push(format!("committed:{}", cells.join(",")));
    }
    if !vote.committed_nonces.is_empty() {
        let cells: Vec<String> = vote
            .committed_nonces
            .iter()
            .map(|((who, nonce), hash)| {
                let name = if *who == broadcaster("p") { "p" } else { "q" };
                format!("{name}/{nonce}={}", labels[hash])
            })
            .collect();
        parts.push(format!("nonces:{}", cells.join(",")));
    }
    if parts.is_empty() { "-".to_string() } else { parts.join("|") }
}

/// Label of a hash among the labels a row names (highest QC or certified rows).
fn label_of(row: &BTreeMap<&str, &str>, hash: &[u8; 32]) -> String {
    let hq = row["highest"].split(':').nth(1).unwrap();
    if &h(hq) == hash {
        return hq.to_string();
    }
    panic!("{}: unknown highest QC hash", row["id"]);
}
