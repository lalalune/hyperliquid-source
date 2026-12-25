//! One event of the consensus state machine, as node #115's handler `0x2e098e0` processes it
//! (RE-008-node115-consensus-event-trace).
//!
//! | event | arm | order |
//! | --- | --- | --- |
//! | signed block | `0x2e0b351` | stale, known and same-round checks; signature and block rules; the linking QC; storage; then in every case the commit, the vote and a proposal attempt (`0x2e157c0`) |
//! | vote | `0x2e0b61c` | staleness, signature, collection; a completed QC, and a proposal attempt when it advances the round |
//! | timeout | `0x2e0b20f` | for another round, only a high QC newer than the retained one counts: verified without the sender's signature and processed, which may make the round current; for the current round: signature, high QC, collection, amplification, TC, proposal attempt |
//! | timeout certificate | `0x2e0b6c1` | dropped below the current round; verification, its high QC, the round advance, a proposal attempt |
//! | timers | `0x2e099fa`, `0x2e09adb`, `0x2e099e0` | local timeout; proposal without transactions allowed; vote |
//! | transaction | `0x2e0a48e`, `0x2e0a6f8` | admission (`0x2e1a120`), then in every case the commit, the vote and a proposal attempt |
//! | block reply | `0x2e0a4a7` | the filter `0x2705af0`; per block its QC, storage and its transactions; then the commit, the vote and a proposal attempt |
//! | failed request | `0x2e0a681` | only the row in the request book |
//! | execution state | `0x2e09c52` | the validator histories, the broadcaster policy, a due heartbeat ([`super::execution_state`]) |
//!
//! The commit, the vote and the proposal ask for blocks they miss (`0x2e20050`). Every message,
//! accepted or not, ends with the sweep of the request book; timers and execution states do not.
//! Transactions, replies and requests are from RE-008-node115-consensus-sync-event-trace,
//! execution states from RE-008-node115-consensus-validator-history-trace.
//!
//! Block requests from peers, heartbeats and the handler's metrics are outside this module.

use super::add_tx::{AddTxOutcome, DecodedTx};
use super::commit_step::CommitReport;
use super::execution_state::{ExecutionReport, ExecutionState, ValidatorHistory};
use super::proposal_order::{ProposalBatch, ProposalOrderKey};
use super::register::{RegisterBlockReport, RegisterBlockResult};
use super::request::state::{RequestBook, RequestTime, complete};
use super::request::{PruneReport, prune_if_due, request_block};
use super::{
    HotStuffVoteState, PendingBlockHeader, ProcessQcOutcome, ProposalStep, QcEquivocationAlert,
    QcSummary, TimeoutHandlerError, TimeoutHandlerOutcome, TryVoteOutcome, UnsignedProposal,
    proposal_parent,
};
use crate::admission::vote::{SignedVote, VoteAdmissionError};
use crate::admission::{
    AdmissionPrimitives, BlockAdmissionError, DIGEST_VARIANT_BLOCK, SignedTimeoutInput,
    verify_signed_block,
};
use crate::block_rules::{BlockProposerProvider, BlockRuleError, ConsensusBlock};
use crate::certificate_caller::{Block, serialize_variant_zero};
use crate::nested_certificate::{
    Certificate, Context, Output as DecisionOutput, TAG_CONTINUE, Verdict, decide_nested,
    history::StakeHistory, sigmap::Signature,
};
use crate::round_progression::{
    AdvanceRoundReport, BuiltTimeoutCertificate, PackedDateTime, ProposerProvider, RoundState,
    advance_round, packed_from_unix_nanos,
};
use crate::tc_verify::{TcVerifyError, VerifiableTimeoutCertificate, verify_timeout_certificate};

#[derive(Clone, Debug)]
pub enum ConsensusEvent {
    Block {
        block: Block,
        signature: Signature,
    },
    Vote(SignedVote),
    Timeout(SignedTimeoutInput),
    TimeoutCertificate(VerifiableTimeoutCertificate),
    /// Table index 2: the round's timeout.
    PrimaryTimer,
    /// Table index 3: this node leads and may now propose an empty block.
    LeaderTimer,
    /// Table index 4: the earliest vote time has come.
    VoteTimer,
    /// The bytes of a transaction, from a peer or from this node.
    Transaction(Vec<u8>),
    /// A peer's answer to the request for `until_hash` (word `after_round`).
    BlockReply {
        until_hash: [u8; 32],
        after_round: u64,
        items: Vec<ReplyItem>,
    },
    /// The request for this block ended without an answer.
    RequestFailed([u8; 32]),
    /// Table index 1: validators, broadcasters and the round of the execution layer.
    ExecutionState(ExecutionState),
}

/// One 0x1b0-byte row of a block reply. The handler hashes neither the block nor the
/// transactions: it uses the hashes in the row. Who fills them in is not established.
#[derive(Clone, Debug)]
pub struct ReplyItem {
    pub block: Block,
    pub signature: Signature,
    pub block_hash: [u8; 32],
    pub transactions: Vec<([u8; 32], Vec<u8>)>,
}

/// What the handler reads besides its state.
#[derive(Debug)]
pub struct EventContext<'a, A, P> {
    pub context: &'a Context,
    pub primitives: &'a A,
    pub proposers: &'a P,
    /// `Utc::now` for the commit's interval histograms.
    pub now: PackedDateTime,
    /// The transaction decoder `0x36abb10` (`None`: failure).
    pub decode: fn(&[u8]) -> Option<DecodedTx>,
}

/// The same with the validators from the machine's own histories.
struct Env<'a, A, P> {
    validators: &'a ValidatorHistory,
    stakes: &'a StakeHistory,
    context: &'a Context,
    primitives: &'a A,
    proposers: &'a P,
    now: PackedDateTime,
    decode: fn(&[u8]) -> Option<DecodedTx>,
}

/// Why a block was not stored. The commit, the vote and the proposal attempt follow regardless.
#[derive(Debug, Eq, PartialEq)]
pub enum BlockRefusal<E> {
    /// Before the signature check (`0x2e0b4cd..0x2e0b550`, `0x2e0ec39..0x2e0edbb`): a block below
    /// the committed round, a stored block, or a second block of a round without a QC for it.
    Early(RegisterBlockResult),
    Admission(BlockAdmissionError<BlockRuleError<E>>),
}

#[derive(Debug, Eq, PartialEq)]
pub enum EventOutcome<E> {
    Block(Result<(ProcessQcOutcome, RegisterBlockReport), BlockRefusal<E>>),
    Vote(Result<Option<ProcessQcOutcome>, VoteAdmissionError>),
    Timeout {
        /// The newer high QC of a timeout for another round (`0x2e0c034..0x2e0f134`).
        carried_qc: Option<Result<ProcessQcOutcome, DecisionOutput<Verdict>>>,
        /// `Ignored` also covers a timeout whose round is not current (`0x2e0b311`, `0x2e0f13d`).
        handled: Result<TimeoutHandlerOutcome, TimeoutHandlerError>,
    },
    /// `None`: below the current round, dropped without verification.
    TimeoutCertificate(Result<Option<(ProcessQcOutcome, AdvanceRoundReport)>, TcVerifyError>),
    Timer,
    Transaction(AddTxOutcome),
    BlockReply(ReplyReport),
    /// Whether the book had the request.
    RequestFailed(bool),
    ExecutionState(ExecutionReport),
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ReplyReport {
    /// "Received partial BlocksAndTxs response" (`0x2e0c2de`): the lowest round certified by a
    /// kept block is above the requested one, or no row was kept.
    pub partial: bool,
    /// "Received large BlocksAndTxs response" (`0x2e0c4da`): 200 kept rows or more.
    pub large: bool,
    /// Each new block that passed the filter, with the conflict its QC revealed.
    pub blocks: Vec<([u8; 32], Option<QcEquivocationAlert>, RegisterBlockResult)>,
    /// Hashes of the blocks and transactions that were stored and sent on, in order.
    pub stored: Vec<[u8; 32]>,
}

#[derive(Debug)]
pub struct EventReport<E> {
    pub outcome: EventOutcome<E>,
    /// Block, transaction and reply events: the commit and the vote after it.
    pub commit: Option<CommitReport<E>>,
    /// The vote timer's vote.
    pub vote: Option<TryVoteOutcome<E>>,
    pub proposal: ProposalStep<E>,
    /// This node's new block, to be signed and broadcast.
    pub block: Option<UnsignedProposal>,
    /// The sweep of the request book, when it was due.
    pub swept: Option<PruneReport>,
}

/// The state the handler owns: votes and blocks, the round, and the last proposed round
/// (state `+0xaf0`), the open block requests (`+0x2e0`) and their last sweep (`+0x3b0`), the
/// validators (`+0x788`) and the last round of the execution layer that made a heartbeat due
/// (`+0x58`).
#[derive(Clone, Debug)]
pub struct ConsensusMachine {
    pub votes: HotStuffVoteState,
    pub rounds: RoundState<Certificate>,
    pub last_proposed_round: u64,
    pub requests: RequestBook,
    pub last_sweep: Option<RequestTime>,
    pub validators: ValidatorHistory,
    pub last_heartbeat: Option<u64>,
    /// The round of the last execution state, which the target keeps whole at `+0x8d8`.
    pub last_execution_round: Option<u64>,
}

impl ConsensusMachine {
    /// Process one event at `clock`, which the handler stores in its state first (`+0xb9c`).
    /// Outbound messages other than a proposal are appended to `rounds.outbound`.
    pub fn handle_event<A, P>(
        &mut self,
        clock: PackedDateTime,
        event: ConsensusEvent,
        env: &EventContext<'_, A, P>,
    ) -> EventReport<P::Error>
    where
        A: AdmissionPrimitives,
        P: ProposerProvider + BlockProposerProvider,
    {
        self.rounds.clock = clock;
        let (votes, rounds) = (&mut self.votes, &mut self.rounds);
        let book = &mut self.requests;
        let event = match event {
            ConsensusEvent::ExecutionState(state) => {
                let report = votes.receive_execution_state(
                    &mut self.validators,
                    &mut self.last_heartbeat,
                    &rounds.self_address,
                    &state,
                );
                self.last_execution_round = Some(state.round);
                return EventReport {
                    outcome: EventOutcome::ExecutionState(report),
                    commit: None,
                    vote: None,
                    proposal: ProposalStep::NotScheduled,
                    block: None,
                    swept: None,
                };
            }
            event => event,
        };
        let env = &Env {
            validators: &self.validators,
            stakes: &self.validators.stakes,
            context: env.context,
            primitives: env.primitives,
            proposers: env.proposers,
            now: env.now,
            decode: env.decode,
        };
        let is_leader_timer = matches!(event, ConsensusEvent::LeaderTimer);
        let is_timer = is_leader_timer
            || matches!(
                event,
                ConsensusEvent::PrimaryTimer | ConsensusEvent::VoteTimer
            );
        let mut commit = None;
        let mut vote = None;
        let (outcome, propose) = match event {
            ConsensusEvent::Block { block, signature } => {
                let receipt = votes.receive_signed_block(rounds, &block, &signature, env);
                commit = Some(votes.commit_with_requests(rounds, env, book));
                (EventOutcome::Block(receipt), true)
            }
            ConsensusEvent::Transaction(bytes) => {
                let admitted = votes.admit_tx(clock, &bytes, env.decode);
                commit = Some(votes.commit_with_requests(rounds, env, book));
                (EventOutcome::Transaction(admitted), true)
            }
            ConsensusEvent::BlockReply {
                until_hash,
                after_round,
                items,
            } => {
                let reply =
                    votes.receive_block_reply(book, clock, until_hash, after_round, items, env);
                commit = Some(votes.commit_with_requests(rounds, env, book));
                (EventOutcome::BlockReply(reply), true)
            }
            ConsensusEvent::ExecutionState(_) => unreachable!("handled above"),
            ConsensusEvent::RequestFailed(hash) => {
                let known = complete(book, hash, clock).is_some();
                (EventOutcome::RequestFailed(known), false)
            }
            ConsensusEvent::Vote(signed) => {
                let result = votes.handle_signed_vote(
                    rounds,
                    signed,
                    env.context,
                    env.stakes,
                    env.primitives,
                    env.proposers,
                );
                let advanced = matches!(&result, Ok(Some(qc)) if qc.advance.advanced);
                (EventOutcome::Vote(result), advanced)
            }
            ConsensusEvent::Timeout(input) => {
                let carried_qc = votes.receive_carried_qc(rounds, &input, env);
                let handled = if input.timeout_round == rounds.round {
                    votes.handle_signed_timeout(
                        rounds,
                        input,
                        env.context,
                        env.stakes,
                        env.primitives,
                        env.proposers,
                    )
                } else {
                    Ok(TimeoutHandlerOutcome::Ignored)
                };
                let propose = matches!(&handled, Ok(TimeoutHandlerOutcome::Checked { check, .. })
                    if check.should_try_propose);
                (
                    EventOutcome::Timeout {
                        carried_qc,
                        handled,
                    },
                    propose,
                )
            }
            ConsensusEvent::TimeoutCertificate(tc) => {
                let result = votes.receive_timeout_certificate(rounds, tc, env);
                let advanced = matches!(&result, Ok(Some((_, advance))) if advance.advanced);
                (EventOutcome::TimeoutCertificate(result), advanced)
            }
            ConsensusEvent::PrimaryTimer => {
                rounds.on_primary_timer_expiry(clock);
                (EventOutcome::Timer, false)
            }
            ConsensusEvent::LeaderTimer => (EventOutcome::Timer, false),
            ConsensusEvent::VoteTimer => {
                vote = Some(votes.try_vote_with(
                    rounds,
                    env.stakes,
                    env.proposers,
                    |rounds, committed, hash, reason| {
                        request_block(book, rounds, committed, hash, reason);
                    },
                ));
                (EventOutcome::Timer, false)
            }
        };
        let (proposal, block) = if is_leader_timer {
            let rows = votes.proposal_rows();
            votes.handle_leader_timer_expiry(
                rounds,
                clock,
                env.context,
                env.stakes,
                env.proposers,
                &mut self.last_proposed_round,
                rows,
            )
        } else if propose {
            let rows = votes.proposal_rows();
            votes.attempt_proposal(
                rounds,
                env.context,
                env.stakes,
                env.proposers,
                &mut self.last_proposed_round,
                rows,
            )
        } else {
            (ProposalStep::NotScheduled, None)
        };
        if let ProposalStep::RequestAncestor { hash, argument } = &proposal {
            request_block(book, rounds, votes.committed_round, *hash, *argument as u8);
        }
        let swept = if is_timer {
            None
        } else {
            prune_if_due(book, &mut self.last_sweep, clock)
        };
        EventReport {
            outcome,
            commit,
            vote,
            proposal,
            block,
            swept,
        }
    }
}

impl HotStuffVoteState {
    fn commit_with_requests<A, P>(
        &mut self,
        rounds: &mut RoundState<Certificate>,
        env: &Env<'_, A, P>,
        book: &mut RequestBook,
    ) -> CommitReport<P::Error>
    where
        P: BlockProposerProvider,
    {
        let request = |rounds: &mut _, committed, hash, reason| {
            request_block(book, rounds, committed, hash, reason);
        };
        let joined = |old, new| env.validators.joined(old, new);
        self.commit_and_vote_with(rounds, env.stakes, env.proposers, env.now, joined, request)
    }

    /// The first batch map in key order, as the proposal reads it (`0x2e145ed`).
    fn proposal_rows(&self) -> Vec<ProposalBatch> {
        let row = |(hash, size): (&[u8; 32], &u64)| {
            let meta = &self.batch_meta[hash];
            let (date, seconds, nanos) = meta.arrival.expect("first-map batch arrival");
            ProposalBatch {
                size: *size,
                auxiliary: meta.weight,
                hash: *hash,
                key: ProposalOrderKey(date, seconds, nanos),
            }
        };
        self.local_tx_sizes.iter().map(row).collect()
    }

    /// The reply arm up to the commit at `0x2e0ddaf`.
    fn receive_block_reply<A, P>(
        &mut self,
        book: &mut RequestBook,
        clock: PackedDateTime,
        until_hash: [u8; 32],
        after_round: u64,
        items: Vec<ReplyItem>,
        env: &Env<'_, A, P>,
    ) -> ReplyReport
    where
        A: AdmissionPrimitives,
        P: ProposerProvider + BlockProposerProvider,
    {
        // 0x2705af0 judges every row before any is stored. A known block loses its body but keeps
        // its transactions; a block below the committed round or a refused one loses both.
        let mut kept = Vec::new();
        for item in items {
            let view = ConsensusBlock::from(&item.block);
            let known = self.pending_blocks.contains_key(&item.block_hash);
            if known
                || view.block_round() >= self.committed_round
                    && verify_signed_block(
                        &item.block,
                        &item.signature,
                        env.context,
                        env.stakes,
                        env.primitives,
                        env.proposers,
                    )
                    .is_ok()
            {
                let link = proposal_parent(&view).1.clone();
                kept.push((known, view, link, item));
            }
        }
        // 0x294acb0 reads a known block's certificate from the pending map, not from the row.
        let lowest = kept.iter().map(|row| row.2.f30).min();
        let mut report = ReplyReport {
            partial: lowest.is_none_or(|round| round > after_round),
            large: kept.len() >= 200,
            ..ReplyReport::default()
        };
        if kept.is_empty() {
            complete(book, until_hash, clock); // 0x2e0b157
        } else {
            book.remove(&until_hash);
        }
        for (known, view, link, item) in kept {
            let hash = item.block_hash;
            if !known {
                // 0x2e1fe30 only: the reply neither raises the highest QC nor the round.
                let alert = self.record_qc_and_check_equivocation(QcSummary {
                    round: link.f30,
                    block_hash: link.hash,
                });
                let time = &item.block.timestamp;
                let nanos = time.seconds as u64 * 1_000_000_000 + u64::from(time.nanos);
                let header =
                    PendingBlockHeader::from_block(&view, hash, packed_from_unix_nanos(nanos));
                let stored = self.register_block(header).result;
                if matches!(stored, RegisterBlockResult::Registered { .. }) {
                    report.stored.push(hash);
                }
                report.blocks.push((hash, alert, stored));
            }
            let live = |block: &PendingBlockHeader| block.block_round > self.committed_round;
            if self.pending_blocks.get(&hash).is_some_and(live) {
                for (tx_hash, bytes) in &item.transactions {
                    if self.store_supplied_tx(*tx_hash, bytes, env.decode) {
                        report.stored.push(*tx_hash);
                    }
                }
            }
        }
        report
    }

    /// The block arm up to the commit at `0x2e0b612`.
    fn receive_signed_block<A, P>(
        &mut self,
        rounds: &mut RoundState<Certificate>,
        block: &Block,
        signature: &Signature,
        env: &Env<'_, A, P>,
    ) -> Result<(ProcessQcOutcome, RegisterBlockReport), BlockRefusal<P::Error>>
    where
        A: AdmissionPrimitives,
        P: ProposerProvider + BlockProposerProvider,
    {
        let message = serialize_variant_zero(block);
        let hash = env
            .primitives
            .digest_payload(DIGEST_VARIANT_BLOCK, &message[1..]);
        let view = ConsensusBlock::from(block);
        if let Some(refused) = self.registration_refusal(&hash, view.block_round()) {
            return Err(BlockRefusal::Early(refused));
        }
        verify_signed_block(
            block,
            signature,
            env.context,
            env.stakes,
            env.primitives,
            env.proposers,
        )
        .map_err(BlockRefusal::Admission)?;

        let (_, link) = proposal_parent(&view);
        let qc = self.process_certificate(rounds, env.proposers, link.clone());
        let time = &block.timestamp;
        let time =
            packed_from_unix_nanos(time.seconds as u64 * 1_000_000_000 + u64::from(time.nanos));
        let stored = self.register_block(PendingBlockHeader::from_block(&view, hash, time));
        if matches!(stored.result, RegisterBlockResult::Registered { .. }) {
            // 0x2e1029d reads the round after the QC may have advanced it.
            let seen = self.signer_rounds.entry(view.proposer).or_default();
            *seen = (*seen).max(rounds.round.min(view.block_round()));
        }
        Ok((qc, stored))
    }

    /// `0x2e0c034`: a timeout for another round still delivers a newer high QC. Nothing binds it to
    /// the sender, whose signature is not checked.
    fn receive_carried_qc<A, P>(
        &mut self,
        rounds: &mut RoundState<Certificate>,
        input: &SignedTimeoutInput,
        env: &Env<'_, A, P>,
    ) -> Option<Result<ProcessQcOutcome, DecisionOutput<Verdict>>>
    where
        A: AdmissionPrimitives,
        P: ProposerProvider,
    {
        let qc = &input.high_qc;
        let highest = self.highest_qc.as_ref().map(|qc| qc.summary().round);
        if input.timeout_round == rounds.round || highest.is_some_and(|round| qc.f30 <= round) {
            return None;
        }
        let decision = decide_nested(qc, env.context, env.stakes, env.primitives);
        Some(if decision.tag() == Some(TAG_CONTINUE) {
            Ok(self.process_certificate(rounds, env.proposers, qc.clone()))
        } else {
            Err(decision)
        })
    }

    /// The timeout-certificate arm: `0x2e0b773` compares the rounds, `0x5b2b460` verifies,
    /// `0x2e0ebe7` processes the high QC and `0x2e0ec1e` advances with the certificate.
    fn receive_timeout_certificate<A, P>(
        &mut self,
        rounds: &mut RoundState<Certificate>,
        tc: VerifiableTimeoutCertificate,
        env: &Env<'_, A, P>,
    ) -> Result<Option<(ProcessQcOutcome, AdvanceRoundReport)>, TcVerifyError>
    where
        A: AdmissionPrimitives,
        P: ProposerProvider,
    {
        if tc.round < rounds.round {
            return Ok(None);
        }
        verify_timeout_certificate(&tc, env.context, env.stakes, env.primitives)?;
        let qc = self.process_certificate(rounds, env.proposers, tc.high_qc.clone());
        let round = tc.round;
        let built = BuiltTimeoutCertificate {
            round,
            high_qc_round: tc.high_qc.f30,
            high_qc: tc.high_qc,
            signers: tc.signatures,
        };
        Ok(Some((
            qc,
            advance_round(rounds, round, Some(built), env.proposers),
        )))
    }
}
