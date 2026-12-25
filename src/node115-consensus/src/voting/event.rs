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
//!
//! Transactions, block requests from peers, the handler's metrics and its mempool maintenance are
//! outside this module.

use super::commit_step::CommitReport;
use super::proposal_order::ProposalBatch;
use super::register::{RegisterBlockReport, RegisterBlockResult};
use super::{
    HotStuffVoteState, PendingBlockHeader, ProcessQcOutcome, ProposalStep, TimeoutHandlerError,
    TimeoutHandlerOutcome, TryVoteOutcome, UnsignedProposal, VoteMembership, proposal_parent,
};
use crate::admission::vote::{SignedVote, VoteAdmissionError};
use crate::admission::{
    AdmissionPrimitives, BlockAdmissionError, DIGEST_VARIANT_BLOCK, SignedTimeoutInput,
    verify_signed_block,
};
use crate::block_rules::{BlockProposerProvider, BlockRuleError, ConsensusBlock};
use crate::certificate_caller::{Block, serialize_variant_zero};
use crate::nested_certificate::{
    Certificate, Context, Output as DecisionOutput, StakeSetProvider, TAG_CONTINUE, Verdict,
    decide_nested, sigmap::Signature,
};
use crate::round_progression::{
    Address, AdvanceRoundReport, BuiltTimeoutCertificate, PackedDateTime, ProposerProvider,
    RoundState, advance_round, packed_from_unix_nanos,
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
}

/// What the handler reads besides its state.
#[derive(Debug)]
pub struct EventContext<'a, S, A, P> {
    pub context: &'a Context,
    pub stakes: &'a S,
    pub primitives: &'a A,
    pub proposers: &'a P,
    /// `Utc::now` for the commit's interval histograms.
    pub now: PackedDateTime,
}

/// The vote tests this node's membership in the same stake sets that admission reads.
impl<S: StakeSetProvider, A, P> VoteMembership for EventContext<'_, S, A, P> {
    fn membership(&self, round: u64, address: &Address) -> Option<bool> {
        let set = self.stakes.stake_set(self.context, round)?;
        Some(set.stakes.contains(address))
    }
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
}

#[derive(Debug)]
pub struct EventReport<E> {
    pub outcome: EventOutcome<E>,
    /// Block events: the commit and the vote after it.
    pub commit: Option<CommitReport<E>>,
    /// The vote timer's vote.
    pub vote: Option<TryVoteOutcome<E>>,
    pub proposal: ProposalStep<E>,
    /// This node's new block, to be signed and broadcast.
    pub block: Option<UnsignedProposal>,
}

/// The state the handler owns: votes and blocks, the round, and the last proposed round
/// (state `+0xaf0`).
#[derive(Clone, Debug)]
pub struct ConsensusMachine {
    pub votes: HotStuffVoteState,
    pub rounds: RoundState<Certificate>,
    pub last_proposed_round: u64,
}

impl ConsensusMachine {
    /// Process one event at `clock`, which the handler stores in its state first (`+0xb9c`).
    /// `rows` are the mempool's proposal candidates in collection order. Outbound messages other
    /// than a proposal are appended to `rounds.outbound`.
    pub fn handle_event<S, A, P>(
        &mut self,
        clock: PackedDateTime,
        event: ConsensusEvent,
        env: &EventContext<'_, S, A, P>,
        rows: Vec<ProposalBatch>,
    ) -> EventReport<P::Error>
    where
        S: StakeSetProvider,
        A: AdmissionPrimitives,
        P: ProposerProvider + BlockProposerProvider,
    {
        self.rounds.clock = clock;
        let (votes, rounds) = (&mut self.votes, &mut self.rounds);
        let mut commit = None;
        let mut vote = None;
        let (outcome, propose) = match event {
            ConsensusEvent::Block { block, signature } => {
                let receipt = votes.receive_signed_block(rounds, &block, &signature, env);
                commit = Some(votes.commit_and_vote(rounds, env, env.proposers, env.now));
                (EventOutcome::Block(receipt), true)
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
            ConsensusEvent::LeaderTimer => {
                let (proposal, block) = votes.handle_leader_timer_expiry(
                    rounds,
                    clock,
                    env.context,
                    env.stakes,
                    env.proposers,
                    &mut self.last_proposed_round,
                    rows,
                );
                return EventReport {
                    outcome: EventOutcome::Timer,
                    commit,
                    vote,
                    proposal,
                    block,
                };
            }
            ConsensusEvent::VoteTimer => {
                vote = Some(votes.try_vote(rounds, env, env.proposers));
                (EventOutcome::Timer, false)
            }
        };
        let (proposal, block) = if propose {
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
        EventReport {
            outcome,
            commit,
            vote,
            proposal,
            block,
        }
    }
}

impl HotStuffVoteState {
    /// The block arm up to the commit at `0x2e0b612`.
    fn receive_signed_block<S, A, P>(
        &mut self,
        rounds: &mut RoundState<Certificate>,
        block: &Block,
        signature: &Signature,
        env: &EventContext<'_, S, A, P>,
    ) -> Result<(ProcessQcOutcome, RegisterBlockReport), BlockRefusal<P::Error>>
    where
        S: StakeSetProvider,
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
    fn receive_carried_qc<S, A, P>(
        &mut self,
        rounds: &mut RoundState<Certificate>,
        input: &SignedTimeoutInput,
        env: &EventContext<'_, S, A, P>,
    ) -> Option<Result<ProcessQcOutcome, DecisionOutput<Verdict>>>
    where
        S: StakeSetProvider,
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
    fn receive_timeout_certificate<S, A, P>(
        &mut self,
        rounds: &mut RoundState<Certificate>,
        tc: VerifiableTimeoutCertificate,
        env: &EventContext<'_, S, A, P>,
    ) -> Result<Option<(ProcessQcOutcome, AdvanceRoundReport)>, TcVerifyError>
    where
        S: StakeSetProvider,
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
