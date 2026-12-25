//! Replays the event trace of node #115's own handler `0x2e098e0`
//! (`research/work-items/RE-008-node115-consensus-event-trace/trace.tsv`) on one
//! [`ConsensusMachine`] per trace: the same blocks, votes, timeouts, timeout certificates and
//! timer events, then every reaction and every retained field after each event. The second trace
//! (`RE-008-node115-consensus-sync-event-trace`) adds transactions, block requests and replies.
//! The last one (`RE-008-node115-consensus-four-node-run`) has four machines that get each other's
//! messages.
use node115_consensus::{
    Address, AdmissionPrimitives, AdvanceRoundReport, BlockAdmissionError, BlockJustification,
    BlockProposerProvider, Certificate, ConsensusBlock, Context, HotStuffVoteState,
    OutboundMessageKind, ProcessQcOutcome, ProposerProvider, RoundState, SignedTimeoutInput,
    TcSignatureEntry, TimeoutAdmissionError, TryVoteOutcome, VerifiableTimeoutCertificate,
    VoteSigningPayload,
    admission::vote::{SignedVote, VoteAdmissionError},
    certificate_caller::{Block, Parent, TimeoutRow, Timestamp, serialize_variant_zero},
    event_loop::Outgoing,
    nested_certificate::{
        history::Rounds,
        sigmap::{SigMap, SigRow, Signature},
        signer::{SignaturePrimitives, VoteFrame},
        stake::{StakeMap, StakeSet},
    },
    round_progression::{CertifiedMark, PackedDateTime, packed_from_unix_nanos},
    voting::{
        BatchMeta, ProposalStep, StoredQc, TimeoutHandlerError, TimeoutHandlerOutcome,
        UnsignedProposal,
        add_tx::{AddTxOutcome, DecodedTx, MAX_TX_BYTES, TxAction, keccak256},
        commit_step::CommitOutcome,
        event::{
            BlockRefusal, ConsensusEvent, ConsensusMachine, EventContext, EventOutcome,
            EventReport, ReplyItem,
        },
        execution_state::{BroadcasterPolicy, ExecutionState, HeartbeatStep, ValidatorHistory},
        register::RegisterBlockResult,
        request::state::RequestBook,
        vote_data,
    },
};
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};

/// Votes, blocks, timeouts, certificates and timers.
const TRACE: &str =
    include_str!("../../../research/work-items/RE-008-node115-consensus-event-trace/trace.tsv");
/// Adds transactions, block requests and replies, and six columns.
const SYNC_TRACE: &str = include_str!(
    "../../../research/work-items/RE-008-node115-consensus-sync-event-trace/trace.tsv"
);
/// Adds execution states, and six columns more.
const VALIDATOR_TRACE: &str = include_str!(
    "../../../research/work-items/RE-008-node115-consensus-validator-history-trace/trace.tsv"
);
/// Four nodes that get each other's messages. A trace is named `network@node`.
const NETWORK_TRACE: &str =
    include_str!("../../../research/work-items/RE-008-node115-consensus-four-node-run/trace.tsv");
const PAIR: [u64; 2] = [0x73, 0];
/// 2026-12-16 00:00:00 UTC, the day of every trace clock.
const DAY: u64 = 20_803 * 86_400;

/// Signers 0 to 3 are the validators, 5 has no stake. This node is signer 0 unless the trace names
/// another one.
fn key(i: usize) -> Address {
    match i {
        0 => std::array::from_fn(|n| 0x31 + n as u8),
        _ => [0x60 + i as u8; 20],
    }
}

fn index(address: &Address) -> usize {
    (0..6).find(|&i| key(i) == *address).unwrap()
}

/// Names its signer; no key is involved. A forged one names nobody.
fn signature(i: usize) -> Signature {
    let mut sig = [0x55; 65];
    sig[..2].copy_from_slice(&[i as u8, 0]);
    sig
}
const FORGED: usize = 9;

/// verify.py's stand-in block hash of a label.
fn h(label: &str) -> [u8; 32] {
    if label == "-" {
        return [0; 32];
    }
    let raw = label.as_bytes();
    std::array::from_fn(|i| ((i * 0x1d) as u8) ^ raw[i % raw.len()])
}

fn broadcaster(who: char) -> Address {
    [who as u8; 20]
}

/// `p5`, `p5x`, `p5w`: see `tx_meaning` in the packet's verify.py.
fn tx_bytes(label: &str) -> Vec<u8> {
    let digits = label[1..].trim_end_matches(|c: char| c.is_ascii_lowercase() || c == 'L');
    let size = if label.ends_with('L') {
        MAX_TX_BYTES as usize + 1
    } else {
        100 + num(digits) as usize
    };
    let mut bytes = label.as_bytes().to_vec();
    bytes.resize(size, b'/');
    bytes
}

/// A long transaction is never hashed, so the trace gives it a stand-in hash.
fn tx_hash(label: &str) -> [u8; 32] {
    if label.ends_with('L') {
        h(label)
    } else {
        keccak256(&tx_bytes(label))
    }
}

/// The stand-in for the transaction decoder.
fn decode(bytes: &[u8]) -> Option<DecodedTx> {
    let label = std::str::from_utf8(bytes).unwrap().trim_end_matches('/');
    let (digits, suffix) = match label.char_indices().last().unwrap() {
        (at, suffix) if suffix.is_ascii_alphabetic() => (&label[1..at], suffix),
        _ => (&label[1..], ' '),
    };
    let (kind, list_len) = match suffix {
        'w' => (0x88, 3),
        'd' => (0xdc, 0),
        _ => (0x86, 0),
    };
    (suffix != 'x').then(|| DecodedTx {
        nonce: num(digits),
        broadcaster: broadcaster(label.chars().next().unwrap()),
        actions: vec![TxAction {
            kind,
            subtype: 0,
            list_len,
            word_38: 0,
        }],
    })
}

fn addresses(ids: &str) -> BTreeSet<Address> {
    ids.chars()
        .map(|c| key(num(&c.to_string()) as usize))
        .collect()
}

/// `signers[/validators]`: a signer has stake 25, after `^` 100.
fn stake_set(text: &str) -> StakeSet {
    let (who, active) = text.split_once('/').unwrap_or((text, ""));
    let (mut stakes, mut weight) = (BTreeMap::new(), 25);
    for c in who.chars() {
        if c == '^' {
            weight = 100;
        } else {
            stakes.insert(key(num(&c.to_string()) as usize), weight);
            weight = 25;
        }
    }
    let validators = if active.is_empty() {
        stakes.keys().copied().collect()
    } else {
        addresses(active)
    };
    StakeSet {
        stakes: StakeMap::tree(stakes),
        validator_count: validators.len() as u64,
        validators,
    }
}

/// `round:cell,..` or `-`.
fn rows<T>(text: &str, build: impl Fn(&str) -> T) -> Vec<(u64, T)> {
    let rows = text.split(',').filter(|row| *row != "-");
    rows.map(|row| row.split_once(':').unwrap())
        .map(|(round, cell)| (num(round), build(cell)))
        .collect()
}

fn letters(text: &str) -> BTreeSet<Address> {
    text.chars()
        .filter(|c| *c != '-')
        .map(broadcaster)
        .collect()
}

/// The harness side: block names, stakes, proposers and signatures.
struct Harness {
    /// The signer that this node is.
    me: usize,
    names: BTreeMap<[u8; 32], String>,
    hashes: RefCell<BTreeMap<Vec<u8>, [u8; 32]>>,
    blocks: BTreeMap<[u8; 32], ConsensusBlock>,
    checked: RefCell<String>,
    /// Hash and content name of each block and transaction of the current event.
    bodies: BTreeMap<[u8; 32], String>,
    /// In the last trace the proposer comes from the node's own histories. Else it is round modulo 4.
    histories: Option<ValidatorHistory>,
}

impl SignaturePrimitives for Harness {
    fn digest(&self, _: u64, _: &VoteFrame) -> [u8; 32] {
        [0; 32]
    }
    fn recover(&self, signature: &Signature, _: &[u8; 32]) -> Option<Address> {
        let i = usize::from(signature[0]);
        let mut checked = self.checked.borrow_mut();
        if i == FORGED {
            checked.push('!');
            return None;
        }
        checked.push_str(&i.to_string());
        Some(key(i))
    }
}
impl AdmissionPrimitives for Harness {
    fn digest_payload(&self, variant: u64, payload: &[u8]) -> [u8; 32] {
        match variant {
            0 => self.hashes.borrow()[payload],
            _ => [0; 32],
        }
    }
}
impl ProposerProvider for Harness {
    fn proposer_for_round(&self, _: u64) -> Option<Address> {
        panic!("a question without the round of the histories");
    }
    fn proposer_from_histories(&self, round: u64, history_round: u64) -> Option<Address> {
        self.proposer(round, history_round)
    }
}
impl BlockProposerProvider for Harness {
    type Error = ();
    fn proposer_for_block(&self, round: u64, history_round: u64) -> Result<Address, ()> {
        self.proposer(round, history_round).ok_or(())
    }
}

fn num(text: &str) -> u64 {
    text.parse().unwrap()
}

/// `second of the day:nanosecond` in nanoseconds since 1970.
fn nanos(text: &str) -> u64 {
    let (secs, nanos) = text.split_once(':').unwrap();
    (DAY + num(secs)) * 1_000_000_000 + num(nanos)
}

fn join(cells: impl IntoIterator<Item = String>, separator: &str) -> String {
    let text = cells.into_iter().collect::<Vec<_>>().join(separator);
    if text.is_empty() { "-".into() } else { text }
}

impl Harness {
    fn new(me: usize) -> Self {
        Self {
            me,
            names: BTreeMap::from([([0; 32], "-".to_string())]),
            hashes: RefCell::default(),
            blocks: BTreeMap::new(),
            checked: RefCell::default(),
            bodies: BTreeMap::new(),
            histories: None,
        }
    }

    fn proposer(&self, round: u64, history_round: u64) -> Option<Address> {
        match &self.histories {
            Some(histories) => histories.proposer(&[], round, history_round).ok(),
            None => Some(key((round % 4) as usize)),
        }
    }

    fn hash(&mut self, name: &str) -> [u8; 32] {
        self.names.insert(h(name), name.to_string());
        h(name)
    }

    /// `round/parent/set/block/signers[!forged signer]`.
    fn qc(&mut self, text: &str) -> Certificate {
        let parts: Vec<&str> = text.split('/').collect();
        let (signers, forged) = parts[4].split_once('!').unwrap_or((parts[4], ""));
        let rows: Vec<SigRow> = signers
            .chars()
            .map(|c| {
                let i = c.to_digit(10).unwrap() as usize;
                let forged = forged.contains(c);
                SigRow {
                    key: key(i),
                    sig: signature(if forged { FORGED } else { i }),
                }
            })
            .collect();
        let mut rows = rows;
        rows.sort_by_key(|row| row.key);
        let len = rows.len();
        Certificate {
            sigs: SigMap::ring(rows, 0, len).unwrap(),
            pair: PAIR,
            f30: num(parts[0]),
            f38: num(parts[1]),
            f40: num(parts[2]),
            hash: self.hash(parts[3]),
        }
    }

    fn tc(&mut self, round: &str, high: &str, rows: &str) -> VerifiableTimeoutCertificate {
        let mut signatures: Vec<TcSignatureEntry> = rows
            .split(',')
            .map(|row| {
                let (i, round) = row.trim_start_matches('!').split_once('=').unwrap();
                let i = num(i) as usize;
                TcSignatureEntry {
                    signer: key(i),
                    high_qc_round: num(round),
                    signature: signature(if row.starts_with('!') { FORGED } else { i }),
                }
            })
            .collect();
        signatures.sort_by_key(|row| row.signer);
        VerifiableTimeoutCertificate {
            high_qc: self.qc(high),
            round: num(round),
            signatures,
        }
    }

    fn tx(&mut self, label: &str) -> [u8; 32] {
        self.names.insert(tx_hash(label), label.to_string());
        tx_hash(label)
    }

    /// `block [with tx ..] [as name]`; a transaction `p1:p2` is p2 in a row that says p1.
    fn reply_item(&mut self, text: &str) -> ReplyItem {
        let (text, other) = text.split_once(" as ").unwrap_or((text, ""));
        let (text, given) = text.split_once(" with ").unwrap_or((text, ""));
        let ConsensusEvent::Block { block, signature } = self.event(&format!("block {text}"))
        else {
            unreachable!()
        };
        let name = text.split([' ', '+']).next().unwrap();
        let transactions = given.split_whitespace().map(|row| {
            let (label, body) = row.split_once(':').unwrap_or((row, row));
            let hash = self.tx(label);
            self.bodies.insert(hash, body.to_string());
            (hash, tx_bytes(body))
        });
        let transactions = transactions.collect();
        let block_hash = self.hash(if other.is_empty() { name } else { other });
        self.bodies.insert(block_hash, name.to_string());
        ReplyItem {
            block,
            signature,
            block_hash,
            transactions,
        }
    }

    fn event(&mut self, text: &str) -> ConsensusEvent {
        if let Some(text) = text.strip_prefix("reply ") {
            let mut rows = text.split(" | ");
            let (until, after) = rows.next().unwrap().split_once(' ').unwrap();
            return ConsensusEvent::BlockReply {
                until_hash: self.hash(until),
                after_round: num(after),
                items: rows.map(|row| self.reply_item(row)).collect(),
            };
        }
        let args: Vec<&str> = text.split(' ').collect();
        let signer = |by: &str| {
            let i = num(by.trim_end_matches('!')) as usize;
            (
                key(i),
                signature(if by.ends_with('!') { FORGED } else { i }),
            )
        };
        match args[0] {
            "timer" => match args[1] {
                "primary" => ConsensusEvent::PrimaryTimer,
                "leader" => ConsensusEvent::LeaderTimer,
                "vote" => ConsensusEvent::VoteTimer,
                other => panic!("{other}"),
            },
            "vote" => {
                let (voter, signature) = signer(args[1]);
                let item: Vec<&str> = args[2].split('/').collect();
                ConsensusEvent::Vote(SignedVote {
                    vote: VoteSigningPayload {
                        voter,
                        hardfork_version: PAIR[0],
                        hardfork_round: PAIR[1] + args.get(3).map_or(0, |pair| num(pair)),
                        round: num(item[0]),
                        parent_round: num(item[1]),
                        validator_set_round: num(item[2]),
                        block_hash: self.hash(item[3]),
                    },
                    signature,
                })
            }
            "timeout" => {
                let (signer, signature) = signer(args[1]);
                ConsensusEvent::Timeout(SignedTimeoutInput {
                    hardfork_pair: PAIR,
                    timeout_round: num(args[2]),
                    signer,
                    signature,
                    high_qc: self.qc(args[3]),
                })
            }
            "tx" | "own_tx" => {
                self.tx(args[1]);
                ConsensusEvent::Transaction(tx_bytes(args[1]))
            }
            "execution" => ConsensusEvent::ExecutionState(ExecutionState {
                round: num(args[1]),
                jailed: rows(args[2], addresses),
                stakes: rows(args[3], stake_set),
                broadcasters: BroadcasterPolicy {
                    allowed: letters(args[4]),
                    restricted: letters(args[5]),
                    fast_path: (args[6] != "-").then(|| num(args[6])),
                },
            }),
            "failed" => ConsensusEvent::RequestFailed(self.hash(args[1])),
            "tc_message" => ConsensusEvent::TimeoutCertificate(self.tc(args[1], args[2], args[3])),
            "block" => {
                let (address, signature) = signer(args[2]);
                let time = nanos(args[3]);
                let parent = if args.len() == 5 {
                    Parent::Simple(self.qc(args[4]))
                } else {
                    let tc = self.tc(args[4], args[5], args[6]);
                    Parent::Composite {
                        primary: tc.high_qc,
                        round: tc.round,
                        timeout_rows: tc
                            .signatures
                            .into_iter()
                            .map(|row| TimeoutRow {
                                key: row.signer,
                                value: row.high_qc_round,
                                signature: row.signature,
                            })
                            .collect(),
                        optional: (args[7] != "-").then(|| self.qc(args[7])),
                    }
                };
                let mut names = args[1].split('+');
                let name = names.next().unwrap();
                let block = Block {
                    address,
                    hashes: names.map(|label| self.tx(label)).collect(),
                    timestamp: Timestamp {
                        seconds: (time / 1_000_000_000) as i64,
                        nanos: (time % 1_000_000_000) as u32,
                    },
                    parent,
                };
                let hash = self.hash(name);
                self.bodies.insert(hash, name.to_string());
                let message = serialize_variant_zero(&block);
                self.hashes.borrow_mut().insert(message[1..].to_vec(), hash);
                self.blocks.insert(hash, ConsensusBlock::from(&block));
                ConsensusEvent::Block { block, signature }
            }
            other => panic!("{other}"),
        }
    }

    fn show_qc(&self, qc: &Certificate) -> String {
        assert_eq!(qc.pair, PAIR);
        let mut signers = String::new();
        for (address, sig) in qc.sigs.entries() {
            assert_eq!(*sig, signature(index(address)));
            signers += &index(address).to_string();
        }
        let name = &self.names[&qc.hash];
        format!("{}/{}/{}/{name}/{signers}", qc.f30, qc.f38, qc.f40)
    }

    fn show_tc(&self, tc: &VerifiableTimeoutCertificate) -> String {
        let rows = tc.signatures.iter().map(|row| {
            assert_eq!(row.signature, signature(index(&row.signer)));
            format!("{}={}", index(&row.signer), row.high_qc_round)
        });
        format!(
            "{} {} {}",
            tc.round,
            self.show_qc(&tc.high_qc),
            join(rows, ",")
        )
    }

    fn show_block(&self, proposal: &UnsignedProposal) -> String {
        let (block, time) = (&proposal.block, proposal.time);
        assert_eq!(block.proposer, key(self.me));
        let names = block.tx_hashes.iter().map(|tx| self.names[tx].as_str());
        let head = ["block"]
            .into_iter()
            .chain(names)
            .collect::<Vec<_>>()
            .join("+");
        let just = match &block.justification {
            BlockJustification::Qc(qc) => self.show_qc(qc),
            BlockJustification::Tc { tc, extra_qc } => format!(
                "{} {}",
                self.show_tc(tc),
                extra_qc.as_ref().map_or("-".into(), |qc| self.show_qc(qc))
            ),
        };
        format!("{head} {}:{} {just}", time.1, time.2)
    }

    /// The columns `error` to `messages`, and the messages that the event loop drops (`filtered`).
    /// `before` is the machine before the event.
    fn show_report(
        &self,
        report: &EventReport<()>,
        before: &ConsensusMachine,
        after: &ConsensusMachine,
        primary_timer: bool,
        sync: bool,
        filtered: bool,
    ) -> ([String; 6], String) {
        let mut requests = Vec::new();
        let mut request = |reason: u32, hash: &[u8; 32]| {
            requests.push(format!("{reason}:{}", self.names[hash]));
        };
        let commit = report.commit.as_ref();
        match commit.map(|commit| &commit.outcome) {
            Some(
                CommitOutcome::MissingCertifiedBlock(hash) | CommitOutcome::MissingParent(hash),
            ) => {
                request(0, hash);
            }
            Some(CommitOutcome::MissingAncestor { missing, .. }) => request(2, missing),
            _ => {}
        }
        let vote = report.vote.as_ref().or(commit.map(|commit| &commit.vote));
        if let Some(
            TryVoteOutcome::MissingParentBlock(hash)
            | TryVoteOutcome::IncompleteAncestorChain(hash),
        ) = vote
        {
            // 0x2e20b00 stops at the genesis hash or below the committed round without a request.
            if *hash != [0; 32] && !after.votes.pending_blocks.contains_key(hash) {
                request(4, hash);
            }
        }
        if let ProposalStep::RequestAncestor { hash, argument } = &report.proposal {
            request(*argument, hash);
        }

        let mut conflicts = Vec::new();
        if let EventOutcome::BlockReply(reply) = &report.outcome {
            for alert in reply.blocks.iter().filter_map(|row| row.1) {
                let [new, old] = [alert.conflicting_hash, alert.existing_hash];
                conflicts.push(format!(
                    "{}:{}:{}",
                    alert.round, self.names[&new], self.names[&old]
                ));
            }
        }
        let mut timers = Vec::new();
        if primary_timer {
            timers.push("primary".to_string());
        }
        let mut advance = |report: &AdvanceRoundReport| {
            for (reset, name) in [
                (report.primary_timer_reset, "primary"),
                (report.leader_timer_reset, "leader"),
            ] {
                if reset {
                    timers.push(name.to_string());
                }
            }
        };
        let mut processed = |qc: &ProcessQcOutcome, tc: Option<&AdvanceRoundReport>| {
            conflicts.extend(qc.equivocation_alert.map(|alert| {
                let [new, old] = [alert.conflicting_hash, alert.existing_hash];
                format!("{}:{}:{}", alert.round, self.names[&new], self.names[&old])
            }));
            advance(&qc.advance);
            tc.into_iter().for_each(&mut advance);
        };
        match &report.outcome {
            EventOutcome::Block(Ok((qc, _))) | EventOutcome::Vote(Ok(Some(qc))) => {
                processed(qc, None)
            }
            EventOutcome::Timeout {
                carried_qc,
                handled,
            } => {
                if let Some(Ok(qc)) = carried_qc {
                    processed(qc, None);
                }
                match handled {
                    Ok(TimeoutHandlerOutcome::QcAdvanced(qc)) => processed(qc, None),
                    Ok(TimeoutHandlerOutcome::Checked { qc, check }) => {
                        processed(qc, check.advance_report.as_ref());
                    }
                    _ => {}
                }
            }
            EventOutcome::TimeoutCertificate(Ok(Some((qc, tc)))) => processed(qc, Some(tc)),
            _ => {}
        }

        // Messages precede the round advance of the same event.
        let high_qc = self.show_qc(after.votes.highest_certificate().unwrap());
        let sent = |message: Outgoing<'_>| {
            !filtered || message.is_sent(&after.validators.stakes, &key(self.me))
        };
        let outbound = after
            .rounds
            .outbound
            .iter()
            .filter(|kind| sync || !matches!(kind, OutboundMessageKind::BlockRequest { .. }));
        let messages = outbound.map(|kind| match kind {
            OutboundMessageKind::Vote => {
                let Some(TryVoteOutcome::VoteEmitted {
                    block_round,
                    block_hash,
                    recipient,
                    ..
                }) = vote
                else {
                    panic!("{vote:?}");
                };
                let data = vote_data(&self.blocks[block_hash], key(self.me));
                assert_eq!(data.block_round, *block_round);
                let name = &self.names[block_hash];
                let (parent, set) = (data.certificate_round, data.validator_set_round);
                let to = index(recipient);
                let text = format!("vote {block_round}/{parent}/{set}/{name} to {to}");
                (text, sent(Outgoing::Vote(set)))
            }
            OutboundMessageKind::LocalTimeout => {
                let text = format!("timeout {} {high_qc}", before.rounds.round);
                let qc = after.votes.highest_certificate().unwrap();
                (text, sent(Outgoing::HighQc(qc)))
            }
            OutboundMessageKind::LastTimeoutCertificate => {
                let tc = before.rounds.last_tc.clone().unwrap().into();
                let text = format!("tc {}", self.show_tc(&tc));
                (text, sent(Outgoing::HighQc(&tc.high_qc)))
            }
            OutboundMessageKind::BlockRequest {
                until_hash,
                after_round,
            } => {
                let text = format!("request {} after {after_round}", self.names[until_hash]);
                (text, sent(Outgoing::Unchecked))
            }
            OutboundMessageKind::CommittedBlock(hash) => {
                let text = format!("committed {}", self.names[hash]);
                (text, sent(Outgoing::Unchecked))
            }
        });
        let own = report
            .block
            .iter()
            .map(|own| (self.show_block(own), sent(Outgoing::Block(&own.block))));
        let (messages, dropped): (Vec<_>, Vec<_>) = messages.chain(own).partition(|row| row.1);
        let text = |rows: Vec<(String, bool)>| join(rows.into_iter().map(|row| row.0), "; ");
        let checked = self.checked.take();
        let columns = [
            // The event's own error, then the one the vote dropped.
            join(
                tag(&report.outcome)
                    .into_iter()
                    .chain(match vote {
                        Some(TryVoteOutcome::UnexpectedBroadcaster { .. }) => Some(0x26),
                        Some(TryVoteOutcome::DuplicateBroadcasterNonce { .. }) => Some(0x27),
                        _ => None,
                    })
                    .map(|tag| format!("{tag:#x}")),
                ",",
            ),
            if checked.is_empty() {
                "-".into()
            } else {
                checked
            },
            join(requests, ","),
            join(conflicts, ","),
            join(timers, ","),
            text(messages),
        ];
        (columns, text(dropped))
    }

    /// The columns the second trace adds. `sent` are the bodies passed on to the block and
    /// transaction store.
    fn show_sync(&self, report: &EventReport<()>, machine: &ConsensusMachine) -> [String; 7] {
        let (mut alerts, mut sent) = (Vec::new(), Vec::new());
        let ids = |set: &BTreeSet<Address>| -> String {
            set.iter()
                .map(|address| index(address).to_string())
                .collect()
        };
        if let Some(commit) = report
            .commit
            .as_ref()
            .filter(|commit| !commit.joined.is_empty())
        {
            alerts.push(format!("joined:{}", ids(&commit.joined)));
        }
        match &report.outcome {
            EventOutcome::Block(Ok((_, stored))) => {
                if let RegisterBlockResult::Registered { .. } = stored.result {
                    sent.push(self.bodies.values().next().unwrap().clone());
                }
            }
            EventOutcome::Transaction(AddTxOutcome::Accepted { tx_hash }) => {
                sent.push(self.names[tx_hash].clone());
            }
            EventOutcome::BlockReply(reply) => {
                sent.extend(reply.stored.iter().map(|hash| {
                    let (name, body) = (&self.names[hash], &self.bodies[hash]);
                    if name == body {
                        name.clone()
                    } else {
                        format!("{name}({body})")
                    }
                }));
                for (raised, name) in [(reply.partial, "partial"), (reply.large, "large")] {
                    alerts.extend(raised.then(|| name.to_string()));
                }
            }
            EventOutcome::ExecutionState(report) => match report.heartbeat {
                HeartbeatStep::FarBehind => alerts.push("behind".into()),
                HeartbeatStep::Due => alerts.push("heartbeat".into()),
                HeartbeatStep::SameTen | HeartbeatStep::NotStaked => {}
            },
            _ => {}
        }
        let votes = &machine.votes;
        let stamp = |time: PackedDateTime| format!("{}:{}", time.1, time.2);
        let batch = |hash: &[u8; 32]| -> (&String, &BatchMeta) {
            (&self.names[hash], &votes.batch_meta[hash])
        };
        let first = votes.local_tx_sizes.keys().map(|hash| {
            let (name, meta) = batch(hash);
            format!("{name}@{}*{}", stamp(meta.arrival.unwrap()), meta.weight)
        });
        let second = votes.fallback_tx_sizes.keys().map(|hash| {
            let (name, meta) = batch(hash);
            format!("{name}*{}", meta.weight)
        });
        let committed = votes
            .committed_order
            .iter()
            .map(|hash| self.names[hash].clone());
        let nonces = votes
            .committed_nonces
            .iter()
            .map(|((who, nonce), hash)| format!("{}/{nonce}={}", who[0] as char, self.names[hash]));
        [
            join(alerts, ","),
            join(sent, ","),
            join(first, ","),
            join(second, ","),
            join(committed, ","),
            join(nonces, ","),
            self.show_book(&machine.requests),
        ]
    }

    /// `block/after/reasons/requested/completed/state`.
    fn show_book(&self, book: &RequestBook) -> String {
        let mut rows: Vec<String> = book
            .iter()
            .map(|(hash, row)| {
                let reasons: String = row.reasons.iter().map(u8::to_string).collect();
                let at = row.requested_at;
                let previous = row
                    .previous
                    .map_or("-".into(), |time| format!("{}:{}", time.1, time.2));
                let state = if row.pending { "pending" } else { "done" };
                let name = &self.names[hash];
                format!(
                    "{name}/{}/{reasons}/{}:{}/{previous}/{state}",
                    row.word, at.1, at.2
                )
            })
            .collect();
        rows.sort();
        join(rows, ",")
    }

    /// The columns `round` to `votes`.
    fn show_state(&self, machine: &ConsensusMachine) -> [String; 15] {
        let ConsensusMachine {
            votes,
            rounds,
            last_proposed_round,
            ..
        } = machine;
        let tc = rounds.last_tc.clone();
        let flags = [rounds.timed_out_this_round, rounds.secondary_timeout_flag].map(u8::from);
        let min = rounds.min_vote_time;
        let mut pending: Vec<String> = votes
            .pending_blocks
            .keys()
            .map(|hash| self.names[hash].clone())
            .collect();
        pending.sort();
        let who = |rows: &BTreeMap<Address, Signature>| -> String {
            rows.keys()
                .map(|address| index(address).to_string())
                .collect()
        };
        let tracked = votes.vote_tracker.rounds.iter().map(|(round, row)| {
            let items: BTreeSet<String> = row
                .items
                .iter()
                .map(|(item, votes)| {
                    format!(
                        "{}/{}/{}[{}|{}]",
                        item.parent_round,
                        item.validator_set_round,
                        self.names[&item.block_hash],
                        who(&votes.stakers),
                        who(&votes.validators)
                    )
                })
                .collect();
            let decided = if row.decided.is_some() { '=' } else { '?' };
            format!("{round}{decided}{}", join(items, " "))
        });
        [
            rounds.round.to_string(),
            rounds.last_voted_round.to_string(),
            last_proposed_round.to_string(),
            votes.committed_round.to_string(),
            self.show_qc(votes.highest_certificate().unwrap()),
            tc.map_or("-".into(), |tc| self.show_tc(&tc.into())),
            join(
                rounds
                    .timeouts
                    .iter()
                    .map(|row| format!("{}={}", index(&row.signer), row.high_qc_round)),
                ",",
            ),
            rounds.timeout_counter.to_string(),
            format!("{}{}", flags[0], flags[1]),
            format!("{}:{}", min.1, min.2),
            join(pending, ","),
            join(
                votes
                    .certified_blocks
                    .iter()
                    .map(|(round, hash)| format!("{round}={}", self.names[hash])),
                ",",
            ),
            join(
                votes
                    .signer_rounds
                    .iter()
                    .map(|(address, round)| format!("{}={round}", index(address))),
                ",",
            ),
            join(
                votes.qc_times.order.iter().map(|round| {
                    let time = votes.qc_times.rows[round];
                    format!("{round}={}:{}", time.1, time.2)
                }),
                ",",
            ),
            format!(
                "{} {}",
                votes
                    .vote_tracker
                    .floor
                    .map_or("-".into(), |floor| floor.to_string()),
                join(tracked, ";")
            ),
        ]
    }
}

/// The columns the third trace adds.
fn show_validators(machine: &ConsensusMachine) -> [String; 6] {
    let ids = |set: &BTreeSet<Address>| -> String {
        set.iter()
            .map(|address| index(address).to_string())
            .collect()
    };
    let names = |set: &BTreeSet<Address>| -> String {
        join(
            set.iter().map(|address| (address[0] as char).to_string()),
            "",
        )
    };
    let (votes, history) = (&machine.votes, &machine.validators);
    let Rounds::Tree(stakes) = &history.stakes.rounds else {
        panic!("the machine keeps its rows in a tree");
    };
    let stakes = stakes.iter().map(|(round, row)| {
        let StakeMap::Tree(rows) = &row.stakes else {
            panic!("stake rows in a tree");
        };
        let who: String = rows
            .iter()
            .map(|(address, stake)| {
                format!("{}{}", if *stake == 100 { "^" } else { "" }, index(address))
            })
            .collect();
        let active = ids(&row.validators);
        if active == who.replace('^', "") {
            format!("{round}:{who}")
        } else {
            format!("{round}:{who}/{active}")
        }
    });
    [
        machine
            .last_heartbeat
            .map_or("-".into(), |round| round.to_string()),
        history.stakes.execution.to_string(),
        machine
            .last_execution_round
            .map_or("-".into(), |round| round.to_string()),
        join(stakes, ","),
        join(
            history
                .jailed
                .iter()
                .map(|(round, who)| format!("{round}:{}", ids(who))),
            ",",
        ),
        format!(
            "{} {} {}",
            names(&votes.allowed_broadcasters),
            names(&votes.restricted_broadcasters),
            votes
                .broadcaster_fast_path
                .map_or("-".into(), |word| word.to_string())
        ),
    ]
}

/// The target's ConsensusError tag of a refused event.
fn tag(outcome: &EventOutcome<()>) -> Option<u8> {
    let stored = |result: &RegisterBlockResult| match result {
        RegisterBlockResult::Registered { .. } => None,
        RegisterBlockResult::Stale { .. } => Some(3),
        RegisterBlockResult::NotNew => Some(4),
        RegisterBlockResult::RoundConflict { .. } => Some(0x10),
    };
    match outcome {
        EventOutcome::Block(Ok((_, report))) => stored(&report.result),
        EventOutcome::Block(Err(BlockRefusal::Early(result))) => stored(result),
        EventOutcome::Block(Err(BlockRefusal::Admission(error))) => match error {
            BlockAdmissionError::MissingStakeSet { .. } => Some(0x28),
            BlockAdmissionError::InvalidSigner => Some(1),
            BlockAdmissionError::BlockRulesRejected(rule) => rule.tag(),
        },
        EventOutcome::Vote(Err(error)) => Some(match error {
            VoteAdmissionError::MissingStakeSet { .. } => 0x28,
            VoteAdmissionError::InvalidSigner => 1,
            VoteAdmissionError::HardforkMismatch { .. } => 0,
            VoteAdmissionError::OutOfOrder { .. } => 0x2d,
        }),
        EventOutcome::Timeout {
            carried_qc: Some(Err(output)),
            ..
        } => output.tag(),
        EventOutcome::Timeout {
            handled: Err(TimeoutHandlerError::Admission(error)),
            ..
        } => match error {
            TimeoutAdmissionError::MissingStakeSet { .. } => Some(0x28),
            TimeoutAdmissionError::InvalidSigner => Some(1),
            TimeoutAdmissionError::HardforkMismatch { .. } => Some(0),
            TimeoutAdmissionError::RoundOrderInvalid { .. } => Some(0xa),
            TimeoutAdmissionError::NestedCertificateRejected(output) => output.tag(),
        },
        EventOutcome::TimeoutCertificate(Err(error)) => error.tag(),
        _ => None,
    }
}

/// The state verify.py starts from: round 1, the genesis QC, vote pacing on.
fn start(harness: &mut Harness) -> ConsensusMachine {
    let mut votes = HotStuffVoteState::default();
    votes.certified_fifo.limit = 100_000;
    votes.vote_tracker.count_fraction = 0.6;
    votes.highest_qc = Some(StoredQc::Full(harness.qc("0/0/0/-/")));
    let mut rounds = RoundState::new(key(harness.me), 1);
    rounds.vote_pacing_enabled = true;
    rounds.certified_mark_seed = CertifiedMark::Other;
    ConsensusMachine {
        votes,
        rounds,
        last_proposed_round: 0,
        requests: RequestBook::new(),
        last_sweep: None,
        validators: ValidatorHistory::new(
            BTreeMap::from([(0, stake_set("0123"))]),
            BTreeMap::from([(0, BTreeSet::new())]),
            0,
        ),
        last_heartbeat: None,
        last_execution_round: None,
    }
}

#[test]
fn target_event_trace_matches() {
    assert_eq!(replay(TRACE), 949);
}

#[test]
fn target_sync_event_trace_matches() {
    assert_eq!(replay(SYNC_TRACE), 1009);
}

#[test]
fn target_validator_history_trace_matches() {
    assert_eq!(replay(VALIDATOR_TRACE), 1567);
}

#[test]
fn target_four_node_run_matches() {
    assert_eq!(replay(NETWORK_TRACE), 6436);
}

/// The message, as its sender's `messages` column shows it, that arrives as this event at node `me`.
/// `None` for the events that no node sends: timers, transactions, replies and execution states.
fn sent_as(event: &str, me: usize) -> Option<(Option<usize>, String)> {
    let (kind, rest) = event.split_once(' ').unwrap();
    let signed = || {
        let (by, rest) = rest.split_once(' ').unwrap();
        (Some(num(by) as usize), rest)
    };
    match kind {
        "vote" => {
            let (by, item) = signed();
            Some((by, format!("vote {item} to {me}")))
        }
        "timeout" => {
            let (by, rest) = signed();
            Some((by, format!("timeout {rest}")))
        }
        "tc_message" => Some((None, format!("tc {rest}"))),
        "block" => {
            let mut parts = rest.splitn(3, ' ');
            let (head, by, rest) = (parts.next()?, parts.next()?, parts.next()?);
            let txs = head
                .split_once('+')
                .map_or(String::new(), |(_, txs)| format!("+{txs}"));
            Some((Some(num(by) as usize), format!("block{txs} {rest}")))
        }
        _ => None,
    }
}

/// Every message a node of a network gets must be one that a machine sent before, except what
/// verify.py makes: the certificate for round 2300 and the second blocks of validator 3 (`p3x`).
fn assert_was_sent(
    sent: &BTreeSet<(String, usize, String)>,
    network: &str,
    me: usize,
    event: &str,
) {
    let made = event.starts_with("tc_message 2300 ")
        || event.starts_with("block ") && event.split([' ', '+']).nth(1).unwrap().ends_with('x');
    let Some((from, message)) = sent_as(event, me).filter(|_| !made) else {
        return;
    };
    let by = |i: usize| sent.contains(&(network.to_string(), i, message.clone()));
    assert!(
        from.map_or_else(|| (0..4).any(by), by),
        "{network}@{me}: nobody sent {event}"
    );
}

fn replay(trace_file: &str) -> usize {
    let mut lines = trace_file.lines();
    let header: Vec<&str> = lines.next().unwrap().split('\t').collect();
    // The first trace names each call to the request book instead of running it.
    let (sync, histories) = match header.len() {
        24 => (false, false),
        30 => (true, false),
        width => (true, width >= 36),
    };
    // What a tick of the vote timer shows if it does nothing. The other columns keep their values.
    let reactions = |name: &str| header[3..9].contains(&name) || matches!(name, "sent" | "dropped");
    let mut last: BTreeMap<&str, Vec<String>> = BTreeMap::new();
    let context = Context {
        pair: PAIR,
        quorum_fraction_bits: 0.6_f64.to_bits(),
    };
    let now: PackedDateTime = packed_from_unix_nanos((DAY + 777) * 1_000_000_000);
    let mut nodes: BTreeMap<&str, (Harness, ConsensusMachine)> = BTreeMap::new();
    let (mut sent, mut events) = (BTreeSet::new(), 0);
    for line in lines {
        let row: Vec<&str> = line.split('\t').collect();
        let trace = row[0];
        let node = trace
            .split_once('@')
            .map(|(network, i)| (network, num(i) as usize));
        let (harness, machine) = nodes.entry(trace).or_insert_with(|| {
            let mut harness = Harness::new(node.map_or(0, |(_, i)| i));
            let mut machine = start(&mut harness);
            if sync {
                machine.votes.allowed_broadcasters = ['p', 'r'].map(broadcaster).into();
            }
            (harness, machine)
        });
        if let Some((network, me)) = node {
            assert_was_sent(&sent, network, me, row[2]);
        }
        harness.bodies.clear();
        let event = harness.event(row[2]);
        let before = machine.clone();
        machine.rounds.outbound.clear();
        harness.histories = node.map(|_| machine.validators.clone());
        let env = EventContext {
            context: &context,
            primitives: &*harness,
            proposers: &*harness,
            now,
            decode,
        };
        let clock = packed_from_unix_nanos(nanos(row[1]));
        let primary = matches!(event, ConsensusEvent::PrimaryTimer);
        let report = machine.handle_event(clock, event, &env);
        let (mut shown, dropped) =
            harness.show_report(&report, &before, machine, primary, sync, node.is_some());
        let mut added = harness.show_sync(&report, machine).into_iter();
        if sync {
            shown[2] = added.next().unwrap();
        }
        if let Some((network, me)) = node {
            let messages = shown[5].split("; ");
            sent.extend(messages.map(|text| (network.to_string(), me, text.to_string())));
        }
        let shown = shown
            .into_iter()
            .chain(harness.show_state(machine))
            .chain(added)
            .chain(
                histories
                    .then(|| show_validators(machine))
                    .into_iter()
                    .flatten(),
            )
            .chain(node.map(|_| dropped));
        let want: Vec<String> = if row[3] == "=" {
            let names = header[3..].iter().zip(last[trace].iter());
            names
                .map(|(name, old)| if reactions(name) { "-" } else { old }.to_string())
                .collect()
        } else {
            row[3..].iter().map(|cell| cell.to_string()).collect()
        };
        assert_eq!(want.len(), header.len() - 3);
        last.insert(trace, want.clone());
        for ((name, want), got) in header[3..].iter().zip(&want).zip(shown) {
            // The target names a forged row's signer; a failed recovery cannot.
            let want = if *name == "checked" {
                hide_forged(want)
            } else {
                want.to_string()
            };
            assert_eq!(
                got, want,
                "event {events} {trace} {} {}: {name}",
                row[1], row[2]
            );
        }
        events += 1;
    }
    events
}

fn hide_forged(checked: &str) -> String {
    let chars: Vec<char> = checked.chars().collect();
    chars
        .iter()
        .enumerate()
        .filter(|(i, _)| chars.get(i + 1) != Some(&'!'))
        .map(|(_, c)| *c)
        .collect()
}
