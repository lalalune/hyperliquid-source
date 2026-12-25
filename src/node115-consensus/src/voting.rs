//! Independently authored Rust reconstruction of node #115's HotStuff voting
//! decision (`0x2e07a00..0x2e08745`), QC processing & equivocation detection
//! (`0x2e08750..0x2e089f4` + `0x2e1fe30..0x2e20047`), and uncommitted ancestor
//! chain completeness check (`0x2e20b00..0x2e210ef`).
//!
//! Backed by `research/work-items/RE-008-node115-hotstuff-vote-and-qc`.

pub mod add_tx;
pub mod batch_lookup;
pub mod certified;
pub mod commit_step;
pub mod event;
pub mod execution_state;
pub mod proposal_order;
pub mod proposal_ring;
mod proposal_time;
pub mod register;
pub mod request;
pub mod size_stats;
pub mod vote_tracker;
use proposal_order::ProposalBatch;

use std::collections::{BTreeMap, BTreeSet};

use crate::admission::vote::{SignedVote, VoteAdmissionError, admit_signed_vote};
use crate::block_rules::{BlockJustification, BlockProposerProvider, ConsensusBlock};
use crate::nested_certificate::Certificate;
use crate::round_progression::{
    Address, AdvanceRoundReport, OutboundMessageKind, PACKED_UNIX_EPOCH, PackedDateTime,
    ProposerProvider, RoundState, advance_round, packed_add_subsecond, packed_duration_since,
};

/// Maximum cumulative tx-batch bytes per block enforced at `0x2e082e3` (`cmp rbp, 0x4c4b40`).
pub const MAX_BLOCK_TX_BYTES: u64 = 5_000_000;

/// Absolute drift limit in both directions (legacy constant names) at `.rodata 0x459518`,
/// exceeded only by a larger drift (`ja` at `0x2e084a4`).
pub const MAX_FUTURE_BLOCK_DRIFT_SECS_BITS: u64 = 0x400c_0000_0000_0000; // 3.5 s
pub const MAX_FUTURE_BLOCK_DRIFT_NANOS: u64 = 3_500_000_000;

/// Vote pacing delay (`0.05s` = 50 ms) at `.rodata 0x459038` when `[state+0xbd4] != 0`.
pub const VOTE_PACING_DELAY_SECS_BITS: u64 = 0x3fa9_9999_9999_999a; // 0.05 s
pub const VOTE_PACING_DELAY_NANOS: u64 = 50_000_000;

/// Block digest carried by a quorum certificate.
pub type CertifiedHash = [u8; 32];

/// Zero 32-byte genesis parent hash checked at `0x2e07e2b` / `0x2e20bae`.
pub const GENESIS_HASH: [u8; 32] = [0u8; 32];

/// Unsigned proposal fields carried together at 0x2e14f36. The validation
/// view alone omits the packed timestamp at block +0x110.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct UnsignedProposal {
    pub block: ConsensusBlock,
    pub time: PackedDateTime,
}

/// Minimal consensus block header stored in `[state+0x2c0]` for ancestor & vote checks.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PendingBlockHeader {
    pub block_hash: [u8; 32],
    pub parent_hash: [u8; 32],
    pub parent_round: u64,
    pub block_round: u64,
    pub validator_set_round: u64,
    /// The block time, the chrono `NaiveDateTime` at block `+0x110..+0x11c` (packed date,
    /// second of the day, nanosecond) that `0x2e07a00` compares with the parent's
    /// (`0x2e07eeb..0x2e07f39`) and measures against the clock (`0x1567ba0`).
    pub time: PackedDateTime,
    pub tx_hashes: Vec<[u8; 32]>,
}

// The TC supplies the routing round even when an extra QC supplies the link.
fn proposal_parent(block: &ConsensusBlock) -> (u64, &Certificate) {
    match &block.justification {
        BlockJustification::Qc(qc) => (qc.f30, qc),
        BlockJustification::Tc { tc, extra_qc } => {
            (tc.round, extra_qc.as_ref().unwrap_or(&tc.high_qc))
        }
    }
}

impl PendingBlockHeader {
    /// Project a decoded block into the vote path. Hash and time are supplied
    /// separately because ConsensusBlock models only block validation fields.
    pub fn from_block(block: &ConsensusBlock, block_hash: [u8; 32], time: PackedDateTime) -> Self {
        let (parent_round, certificate) = proposal_parent(block);
        // 0x5960913..0x596092d differs from block proposer validation.
        let validator_set_round = if certificate.f38.saturating_add(1) == certificate.f30 {
            certificate.f38
        } else {
            certificate.f40
        };
        Self {
            block_hash,
            parent_hash: certificate.hash,
            parent_round,
            block_round: parent_round.saturating_add(1),
            validator_set_round,
            time,
            tx_hashes: block.tx_hashes.clone(),
        }
    }
}

/// The vote fields `0x59608b0` (vote data, called at `0x2e08527`) writes besides the block
/// digest at `+0x00`: the pair of the linking certificate at `+0x20`, the block round at `+0x30`,
/// the linking certificate's own round at `+0x38`, the validator-set round at `+0x40` and the
/// voter at `+0x48`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct VoteData {
    pub pair: [u64; 2],
    pub block_round: u64,
    pub certificate_round: u64,
    pub validator_set_round: u64,
    pub voter: Address,
}

/// Reconstructs `0x59608b0`. The linking certificate is the QC, or for a TC-justified block its
/// extra QC, else the TC's high QC (`0x59608c0..0x59608f3`); the block round is the QC or TC
/// round plus 1, saturating (`0x59608eb..0x596090b`). `+0x38` is the certificate's round, not
/// the TC round: node #115 trace G of `RE-008-node115-consensus-multistep-trace` votes for a
/// block with TC round 3 and high QC round 2 with `2` there, while the next-leader query uses the
/// TC round (`proposer:5`).
pub fn vote_data(block: &ConsensusBlock, voter: Address) -> VoteData {
    let (parent_round, certificate) = proposal_parent(block);
    let validator_set_round = if certificate.f38.saturating_add(1) == certificate.f30 {
        certificate.f38
    } else {
        certificate.f40
    };
    VoteData {
        pair: certificate.pair,
        block_round: parent_round.saturating_add(1),
        certificate_round: certificate.f30,
        validator_set_round,
        voter,
    }
}

/// Quorum Certificate summary processed by `0x2e08750` (`process_qc`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct QcSummary {
    pub round: u64,
    pub block_hash: [u8; 32],
}

/// A summary-only caller cannot supply the signature collection or stake rounds.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum StoredQc {
    Summary(QcSummary),
    Full(Certificate),
}

impl StoredQc {
    pub fn summary(&self) -> QcSummary {
        match self {
            Self::Summary(summary) => *summary,
            Self::Full(qc) => QcSummary {
                round: qc.f30,
                block_hash: qc.hash,
            },
        }
    }
}

/// Equivocation safety record emitted by `0x2e1fe30` when two distinct block hashes
/// carry QCs for the same round.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct QcEquivocationAlert {
    pub round: u64,
    pub existing_hash: [u8; 32],
    pub conflicting_hash: [u8; 32],
}

/// Result of `0x2e08750` (`process_qc`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProcessQcOutcome {
    pub equivocation_alert: Option<QcEquivocationAlert>,
    pub updated_highest_qc: bool,
    pub advance: AdvanceRoundReport,
}

/// Logical exits of 0x2e08b90. The two early successes both return tag 0x2e.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum TimeoutHandlerOutcome {
    Ignored,
    QcAdvanced(ProcessQcOutcome),
    Checked {
        qc: ProcessQcOutcome,
        check: crate::TimeoutCheckOutcome,
    },
}

#[derive(Debug, Eq, PartialEq)]
pub enum TimeoutHandlerError {
    Admission(crate::TimeoutAdmissionError),
    /// The timeout and signer round have already been recorded.
    Stake(crate::TimeoutStakeError),
}

/// Boundaries in 0x2e13ea0. RequestAncestor describes the input to
/// 0x2e20050, before the helper decides whether to enqueue anything.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ProposalStep<E> {
    NotScheduled,
    GuardRejected(crate::TryProposeDecision<E>),
    RequestAncestor { hash: [u8; 32], argument: u32 },
    AncestorsReady { excluded: BTreeSet<[u8; 32]> },
}

impl<E> ProposalStep<E> {
    /// Continue to the watermark store at 0x2e14c28. Supply time-eligible
    /// (hash, size) rows in target sort order and the raw state+0x8d1 byte.
    /// Some(empty) still enters construction. None leaves the watermark alone.
    pub fn select_ordered_batches(
        &self,
        state: &HotStuffVoteState,
        rows: impl IntoIterator<Item = ([u8; 32], u64)>,
        current_round: u64,
        last_proposed_round: &mut u64,
        empty_flag: u8,
    ) -> Option<Vec<[u8; 32]>> {
        let Self::AncestorsReady { excluded } = self else {
            return None;
        };
        let eligible = rows.into_iter().filter(|(hash, _)| {
            !excluded.contains(hash) && !state.excluded_batches.contains(hash)
        });
        Self::select_prefix(state, eligible, current_round, last_proposed_round, empty_flag)
    }

    /// Supply time-eligible rows in collection order. Only survivors of
    /// both exclusion lookups participate in the sort at 0x2e14acc.
    pub fn select_batches(
        &self,
        state: &HotStuffVoteState,
        mut rows: Vec<ProposalBatch>,
        current_round: u64,
        last_proposed_round: &mut u64,
        empty_flag: u8,
    ) -> Option<Vec<[u8; 32]>> {
        let Self::AncestorsReady { excluded } = self else {
            return None;
        };
        rows.retain(|row| {
            !excluded.contains(&row.hash) && !state.excluded_batches.contains(&row.hash)
        });
        Self::select_survivors(state, rows, current_round, last_proposed_round, empty_flag)
    }

    fn select_survivors(
        state: &HotStuffVoteState,
        mut rows: Vec<ProposalBatch>,
        current_round: u64,
        last_proposed_round: &mut u64,
        empty_flag: u8,
    ) -> Option<Vec<[u8; 32]>> {
        proposal_order::order_proposal_batches(&mut rows);
        Self::select_prefix(
            state,
            rows.into_iter().map(|row| (row.hash, row.size)),
            current_round,
            last_proposed_round,
            empty_flag,
        )
    }

    fn select_prefix(
        state: &HotStuffVoteState,
        rows: impl IntoIterator<Item = ([u8; 32], u64)>,
        current_round: u64,
        last_proposed_round: &mut u64,
        empty_flag: u8,
    ) -> Option<Vec<[u8; 32]>> {
        let mut selected = Vec::new();
        let mut total = 0u64;
        for (hash, size) in rows {
            total = total.saturating_add(size);
            if total > MAX_BLOCK_TX_BYTES {
                break;
            }
            selected.push(hash);
            if selected.len() == 100 {
                break;
            }
        }
        if selected.is_empty()
            && !state.pending_blocks.values().any(|block| {
                block.parent_round.saturating_add(1) > state.committed_round
                    && !block.tx_hashes.is_empty()
            })
            && empty_flag != 1
        {
            return None;
        }
        *last_proposed_round = current_round;
        Some(selected)
    }
}

/// Result of `0x2e20b00` (`collect_uncommitted_ancestors`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum AncestorChainOutcome {
    /// Tag `0`: unbroken chain back to `committed_round` (with collected uncommitted tx hashes).
    Complete { ancestor_tx_hashes: Vec<[u8; 32]> },
    /// Tag `1`: missing ancestor block or chain skipped past `committed_round`.
    MissingBlock([u8; 32]),
}

/// Outcome of `0x2e07a00` (`try_vote`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum TryVoteOutcome<PE> {
    VoteEmitted {
        block_round: u64,
        block_hash: [u8; 32],
        next_leader_round: u64,
        recipient: Address,
        /// The earliest vote time written to `state+0xb90`.
        new_min_vote_time: PackedDateTime,
    },
    VotePacingNotElapsed,
    AlreadyVotedOrCommitted,
    NoBlockForCurrentRound,
    MissingTxBatch([u8; 32]),
    MissingParentBlock([u8; 32]),
    NonIncreasingTimestamp,
    IncompleteAncestorChain([u8; 32]),
    BatchInUncommittedAncestor([u8; 32]),
    BatchExcludedByState([u8; 32]),
    /// `0x2e0859d`/`0x2e085c7`: the batch's (broadcaster, nonce) is in state+0x128; the target
    /// builds and drops ConsensusError tag 39 `AddTxDuplicateBroadcasterNonce`.
    DuplicateBroadcasterNonce {
        tx_hash: [u8; 32],
        existing: [u8; 32],
    },
    /// `0x2e0860a`: `0x57bbfd0` refused the broadcaster (ConsensusError tag 38
    /// `TxUnexpectedBroadcaster`, dropped).
    UnexpectedBroadcaster {
        tx_hash: [u8; 32],
        broadcaster: Address,
    },
    BlockPayloadTooLarge { total_bytes: u64 },
    MissingStakeSet { round: u64 },
    NotInActiveStakeSet,
    AlreadyTimedOutInRound,
    /// The absolute drift, saturated at `u64::MAX` nanoseconds.
    BlockTooFarInFuture { drift_nanos: u64 },
    BlockTooFarInPast { drift_nanos: u64 },
    NextLeaderLookupFailed(PE),
}

/// Stateful HotStuff voting + QC safety tracker modeling `0x2e07a00`, `0x2e08750`,
/// `0x2e1fe30`, and `0x2e20b00`. The vote reads and writes the last voted round, the clock,
/// the earliest vote time and the pacing byte of [`RoundState`].
#[derive(Clone, Debug, Default)]
pub struct HotStuffVoteState {
    pub committed_round: u64,
    /// State+0x388, used for a zero hash at either depth in 0x2e20b00.
    pub zero_hash_round: u64,
    pub highest_qc: Option<StoredQc>,
    /// Per-address rounds at state+0x988, independent of the timeout collection.
    pub signer_rounds: BTreeMap<Address, u64>,
    /// Logical rows of the certified map at state+0x178 (ring or tree in native).
    pub certified_blocks: BTreeMap<u64, CertifiedHash>,
    /// Insertion order and eviction limit bounding `certified_blocks` (FIFO at state+0x158,
    /// limit at state+0x198, 100,000 from the constructor 0x2e1b6b0).
    pub certified_fifo: certified::Fifo,
    pub pending_blocks: BTreeMap<[u8; 32], PendingBlockHeader>,
    /// Logical keys of the state collection at +0xd8, supplied by the caller.
    pub excluded_batches: BTreeSet<[u8; 32]>,
    pub local_tx_sizes: BTreeMap<[u8; 32], u64>,
    /// Second collection at state+0x2a0, consulted only on a +0x280 miss.
    pub fallback_tx_sizes: BTreeMap<[u8; 32], u64>,
    /// State+0xba8: the time of the last block the commit `0x2e157c0` committed (histogram 0x13).
    pub last_committed_block_time: Option<PackedDateTime>,
    /// State+0xbb4: the clock reading of the last commit (histogram 0x14).
    pub last_commit_clock: Option<PackedDateTime>,
    /// Attributes of a batch in either map that the vote's second batch loop and the commit read
    /// (trace H of RE-008-node115-consensus-multistep-trace). A batch without them skips the
    /// nonce and broadcaster checks (callers that model sizes only).
    pub batch_meta: BTreeMap<[u8; 32], BatchMeta>,
    /// Insertion order of `excluded_batches`: the committed-hash FIFO at state+0xb8 (its set at
    /// +0xd8, limit 100,000 from the constructor 0x2e1b6b0 at 0x2e1c00d). The commit appends each
    /// committed hash that is not yet present (`0x2cad330`).
    pub committed_order: Vec<[u8; 32]>,
    /// State+0x128 (FIFO at +0x108, limit 100,000 from 0x2e1c069): (broadcaster, nonce) of each
    /// committed batch -> its hash (`0x2cad030`).
    pub committed_nonces: BTreeMap<(Address, u64), [u8; 32]>,
    /// First address set of `0x57bbfd0` (state+0x300). Membership suffices for any batch.
    pub allowed_broadcasters: BTreeSet<Address>,
    /// Second set (state+0x318). Membership requires a nonempty eligible action list.
    pub restricted_broadcasters: BTreeSet<Address>,
    /// The check's action fast path, tried first (`0x57bbfe1..0x57bc024`): when the byte at
    /// state+0x338 is zero (`Some`), a batch with at least one action, every action of kind 0xdc
    /// (dword +0x10) whose qword +0x38 equals the qword at state+0x330 (the value held here),
    /// passes without either set (trace I of RE-008-node115-consensus-multistep-trace).
    pub broadcaster_fast_path: Option<u64>,
    /// State+0x0: signatures of received votes by round and item.
    pub vote_tracker: vote_tracker::VoteTracker,
    /// State+0x6d0: when this node formed each round's QC.
    pub qc_times: vote_tracker::QcTimes,
}

/// Batch value fields read on the transaction path: nonce (+0x18), broadcaster (+0x20) and, in the
/// first map (state+0x280) only, the arrival time in the element's 16-byte prefix; the weight word
/// (+0x40, the saturating sum of the action weights `0x36c5a80` that `0x2e215f0` stores) and what
/// the broadcaster check's fast path needs from the actions (`add_tx::fast_path_word`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BatchMeta {
    pub nonce: u64,
    pub broadcaster: Address,
    pub arrival: Option<PackedDateTime>,
    pub weight: u64,
    pub fast_path: Option<u64>,
    /// Policy-independent action test at 0x57bc1a6. Membership is checked afresh
    /// on admission, on vote, and after committed nonces change.
    pub secondary_eligible: bool,
}

/// The commit drops a first-map batch whose arrival is more than 20 s (`.rodata 0x459b70`,
/// read at `0x24c312f`) before the clock unless a pending block carries it (`0x24c3050`).
pub const BATCH_EXPIRY_NANOS: i128 = 20_000_000_000;

/// The vote queries the stake map before checking the timeout flag.
/// A missing snapshot (tag 0x28) is distinct from a missing key.
pub trait VoteMembership {
    fn membership(&self, round: u64, address: &Address) -> Option<bool>;
}

impl VoteMembership for crate::nested_certificate::history::StakeHistory {
    fn membership(&self, round: u64, address: &Address) -> Option<bool> {
        self.lookup(round).map(|set| set.stakes.contains(address))
    }
}

/// For callers that already selected the stake keys for this block.
impl VoteMembership for BTreeSet<Address> {
    fn membership(&self, _: u64, address: &Address) -> Option<bool> {
        Some(self.contains(address))
    }
}

impl HotStuffVoteState {
    /// Proposal receipt after successful admission at 0x2e0eee4. The caller
    /// supplies pending-block handling (0x2e1da10), with Ok for tag zero.
    /// Its failure leaves QC processing intact and skips the proposer update.
    pub fn process_admitted_proposal<P: ProposerProvider, E>(
        &mut self,
        rounds: &mut RoundState<Certificate>,
        proposers: &P,
        block: &ConsensusBlock,
        store: impl FnOnce(&mut Self, &ConsensusBlock) -> Result<(), E>,
    ) -> Result<ProcessQcOutcome, E> {
        // 0x2e0f387 processes one QC, never the enclosing TC. Admission
        // already checked the optional QC's strict round bounds.
        let (_, qc) = proposal_parent(block);
        let outcome = self.process_certificate(rounds, proposers, qc.clone());
        store(self, block)?;

        // 0x2e1029d reads the current round after the QC may have advanced it.
        let seen = self.signer_rounds.entry(block.proposer).or_default();
        *seen = (*seen).max(rounds.round.min(block.block_round()));
        Ok(outcome)
    }

    /// Complete the admitted proposal event. Both storage exits (0x2e0f3dd
    /// and 0x2e102b5) reach 0x2e0b612 with the same state pointer. Even a
    /// rejected insert can leave a newly certified chain ready to commit.
    pub fn handle_admitted_proposal<E>(
        &mut self,
        rounds: &mut RoundState<Certificate>,
        proposers: &impl ProposerProvider,
        block: &ConsensusBlock,
        store: impl FnOnce(&mut Self, &ConsensusBlock) -> Result<(), E>,
        batches: &batch_lookup::BatchStore,
        requests: request::VoteRequests<'_, impl FnMut([u8; 32], u8) -> Option<u64>>,
    ) -> (
        Result<ProcessQcOutcome, E>,
        crate::commit::TwoChainCommitOutcome,
    ) {
        let receipt = self.process_admitted_proposal(rounds, proposers, block, store);
        let commit = self.commit_pending(batches, requests);
        (receipt, commit)
    }

    /// Vote receipt at 0x2e0b61c through the stake lookup at 0x2e0e9e3.
    /// The caller supplies the round timestamps at state+0x6d0 and the signed
    /// admission check (0x27865d0). Return the next stake lookup round, or
    /// None when either stale guard discards the vote.
    pub fn admit_vote_receipt<Q, E>(
        &mut self,
        rounds: &RoundState<Q>,
        vote: &crate::VoteSigningPayload,
        qc_times: &BTreeMap<u64, PackedDateTime>,
        admit: impl FnOnce(&crate::VoteSigningPayload) -> Result<(), E>,
    ) -> Result<Option<u64>, E> {
        let recent = Self::vote_is_recent(rounds, vote.round, qc_times);
        if !recent && vote.round < rounds.round {
            return Ok(None);
        }
        admit(vote)?;
        if !self.note_voter(rounds, vote, recent) {
            return Ok(None);
        }
        Ok(Some(vote.validator_set_round))
    }

    /// The flag in BPL, which survives admission: a row less than 20 ms old for the vote's round
    /// bypasses both round checks.
    fn vote_is_recent<Q>(
        rounds: &RoundState<Q>,
        round: u64,
        qc_times: &BTreeMap<u64, PackedDateTime>,
    ) -> bool {
        qc_times
            .get(&round)
            .is_some_and(|&time| rounds.clock < packed_add_subsecond(time, 20_000_000))
    }

    /// 0x2e0e97c..0x2e0e9d2. The store at 0x2e0e9bf happens even when the second guard
    /// discards the vote.
    fn note_voter<Q>(
        &mut self,
        rounds: &RoundState<Q>,
        vote: &crate::VoteSigningPayload,
        recent: bool,
    ) -> bool {
        let seen = self.signer_rounds.entry(vote.voter).or_default();
        *seen = (*seen).max(rounds.round.min(vote.round));
        recent || vote.round >= rounds.last_voted_round
    }

    /// The vote arm from the admitted vote (0x2e0dea7) to the QC it completes, if any
    /// (RE-008-node115-vote-signature-tracker). The QC is recorded in `qc_times` and not yet
    /// processed. A missing stake set drops the vote.
    pub fn record_admitted_vote<Q>(
        &mut self,
        rounds: &RoundState<Q>,
        signed: &SignedVote,
        recent: bool,
        context: &crate::Context,
        stakes: &impl crate::StakeSetProvider,
    ) -> Option<Certificate> {
        let vote = &signed.vote;
        if !self.note_voter(rounds, vote, recent) {
            return None;
        }
        let set = stakes.stake_set(context, vote.validator_set_round)?;
        let item = vote_tracker::VoteItem {
            block_hash: vote.block_hash,
            parent_round: vote.parent_round,
            validator_set_round: vote.validator_set_round,
        };
        let sigs =
            self.vote_tracker.record(set, vote.round, item, vote.voter, signed.signature)?;
        self.qc_times.insert(vote.round, rounds.clock);
        // 0x2e10191..0x2e10206: the pair comes from the vote, the rest from the tracker's key.
        Some(Certificate {
            sigs,
            pair: [vote.hardfork_version, vote.hardfork_round],
            f30: vote.round,
            f38: vote.parent_round,
            f40: vote.validator_set_round,
            hash: vote.block_hash,
        })
    }

    /// The whole vote arm 0x2e0b61c: staleness, admission (0x27865d0), collection, and for a
    /// completed QC its processing (0x2e08750). `None` means no QC. After an advancing QC the
    /// target attempts a proposal (0x2e10258); it does not commit here.
    pub fn handle_signed_vote(
        &mut self,
        rounds: &mut RoundState<Certificate>,
        signed: SignedVote,
        context: &crate::Context,
        stakes: &impl crate::StakeSetProvider,
        primitives: &impl crate::AdmissionPrimitives,
        proposers: &impl ProposerProvider,
    ) -> Result<Option<ProcessQcOutcome>, VoteAdmissionError> {
        let recent = Self::vote_is_recent(rounds, signed.vote.round, &self.qc_times.rows);
        if !recent && signed.vote.round < rounds.round {
            return Ok(None);
        }
        let signed = admit_signed_vote(signed, context, stakes, primitives)?;
        Ok(self
            .record_admitted_vote(rounds, &signed, recent, context, stakes)
            .map(|qc| self.process_certificate(rounds, proposers, qc)))
    }

    /// Follow the synchronous call at 0x2e11a27 through the two exits
    /// of the ancestor query. No proposal has been written at this point.
    pub fn handle_timeout_and_proposal<P: ProposerProvider + BlockProposerProvider>(
        &mut self,
        rounds: &mut RoundState<Certificate>,
        input: crate::SignedTimeoutInput,
        context: &crate::Context,
        stakes: &impl crate::StakeSetProvider,
        primitives: &impl crate::AdmissionPrimitives,
        proposers: &P,
        last_proposed_round: u64,
    ) -> Result<(TimeoutHandlerOutcome, ProposalStep<P::Error>), TimeoutHandlerError> {
        let result =
            self.handle_signed_timeout(rounds, input, context, stakes, primitives, proposers)?;
        if !matches!(&result, TimeoutHandlerOutcome::Checked { check, .. } if check.should_try_propose)
        {
            return Ok((result, ProposalStep::NotScheduled));
        }
        let step = self.proposal_step(rounds, last_proposed_round, context, stakes, proposers);
        Ok((result, step))
    }

    /// Consume a ready second timer (0x2cddbd4) through unsigned proposal
    /// construction. Supply the event clock and candidate rows in collection order.
    /// The returned step preserves guard failures and missing ancestor requests.
    pub fn handle_leader_timer_expiry<P: ProposerProvider + BlockProposerProvider>(
        &mut self,
        rounds: &mut RoundState<Certificate>,
        clock: PackedDateTime,
        context: &crate::Context,
        stakes: &impl crate::StakeSetProvider,
        proposers: &P,
        last_proposed_round: &mut u64,
        rows: Vec<ProposalBatch>,
    ) -> (ProposalStep<P::Error>, Option<UnsignedProposal>) {
        rounds.leader_timer_enabled = false;
        rounds.clock = clock;
        rounds.secondary_timeout_flag = true; // 0x2e09adb, before the call at 0x2e09af3
        self.attempt_proposal(rounds, context, stakes, proposers, last_proposed_round, rows)
    }

    /// The proposal attempt 0x2e13ea0 at the state clock. Without transactions it builds a block
    /// only after the leader timer.
    pub fn attempt_proposal<P: ProposerProvider + BlockProposerProvider>(
        &mut self,
        rounds: &mut RoundState<Certificate>,
        context: &crate::Context,
        stakes: &impl crate::StakeSetProvider,
        proposers: &P,
        last_proposed_round: &mut u64,
        rows: Vec<ProposalBatch>,
    ) -> (ProposalStep<P::Error>, Option<UnsignedProposal>) {
        let clock = rounds.clock;
        let step = self.proposal_step(rounds, *last_proposed_round, context, stakes, proposers);

        // QC refresh can rearm the timer and clear +0x8d1 before 0x2e1522c.
        let selected = step.select_timed_batches(
            self,
            rows,
            proposal_order::ProposalOrderKey(clock.0, clock.1, clock.2),
            rounds.round,
            last_proposed_round,
            u8::from(rounds.secondary_timeout_flag),
        );
        (step, self.proposal_after_selection(rounds, selected))
    }

    fn proposal_step<P: ProposerProvider + BlockProposerProvider>(
        &mut self,
        rounds: &mut RoundState<Certificate>,
        last_proposed_round: u64,
        context: &crate::Context,
        stakes: &impl crate::StakeSetProvider,
        proposers: &P,
    ) -> ProposalStep<P::Error> {
        let decision =
            self.proposal_guards(rounds, last_proposed_round, context, stakes, proposers);
        if decision != crate::TryProposeDecision::Propose {
            return ProposalStep::GuardRejected(decision);
        }
        // The guard has resolved the full QC. It can be newer than the TC's QC.
        let Some(StoredQc::Full(qc)) = &self.highest_qc else {
            unreachable!("proposal eligibility requires a full QC");
        };
        match self.collect_uncommitted_ancestors(qc.hash) {
            AncestorChainOutcome::MissingBlock(hash) => {
                ProposalStep::RequestAncestor { hash, argument: 5 }
            }
            AncestorChainOutcome::Complete { ancestor_tx_hashes } => ProposalStep::AncestorsReady {
                excluded: ancestor_tx_hashes.into_iter().collect(),
            },
        }
    }

    /// Continue a ProposalStep selection on the same state after the watermark
    /// store. A later failure leaves the watermark in place and preserves the TC.
    /// Requires valid packed timestamps apart from the absent parent date sentinel.
    pub fn proposal_after_selection(
        &self,
        rounds: &mut RoundState<Certificate>,
        selected: Option<Vec<[u8; 32]>>,
    ) -> Option<UnsignedProposal> {
        let tx_hashes = selected?;
        let qc = self.highest_certificate()?;
        // 0x2e14c30..0x2e14d54 needs the parent's time. Genesis uses 0x616c04.
        let parent = if qc.hash == GENESIS_HASH {
            PACKED_UNIX_EPOCH
        } else {
            self.pending_blocks.get(&qc.hash)?.time
        };
        if parent.0 == 0 {
            return None;
        }
        let time = proposal_time::block_time(rounds.clock, parent);

        // 0x2e14dda prefers a direct QC even when a TC also fits. Both
        // construction paths clear state+0x838 at 0x2e14eae.
        let justification = if qc.f30.saturating_add(1) == rounds.round {
            rounds.last_tc = None;
            BlockJustification::Qc(qc.clone())
        } else {
            let tc = rounds
                .last_tc
                .take_if(|tc| tc.round.saturating_add(1) == rounds.round)?;
            let extra_qc = (qc.f30 > tc.high_qc.f30).then(|| qc.clone());
            BlockJustification::Tc {
                tc: tc.into(),
                extra_qc,
            }
        };
        Some(UnsignedProposal {
            block: ConsensusBlock {
                proposer: rounds.self_address,
                tx_hashes,
                justification,
            },
            time,
        })
    }

    /// Proposal entry through membership (0x2e13ea0..0x2e14355).
    /// A QC refresh may itself advance the round and clear the retained TC.
    pub fn proposal_guards<P: ProposerProvider + BlockProposerProvider>(
        &mut self,
        rounds: &mut RoundState<Certificate>,
        last_proposed_round: u64,
        context: &crate::Context,
        stakes: &impl crate::StakeSetProvider,
        proposers: &P,
    ) -> crate::TryProposeDecision<P::Error> {
        if let Some(tc) = &rounds.last_tc
            && self
                .highest_qc
                .as_ref()
                .is_none_or(|old| tc.high_qc.f30 > old.summary().round)
        {
            self.process_certificate(rounds, proposers, tc.high_qc.clone());
        }
        let Some(StoredQc::Full(qc)) = &self.highest_qc else {
            return crate::TryProposeDecision::MissingFullQc;
        };
        crate::wire_codec::proposal_checks(
            proposers,
            rounds.self_address,
            rounds.round,
            qc.f40,
            Some(last_proposed_round),
            || {
                stakes
                    .stake_set(context, qc.f40)
                    .map(|set| set.stakes.contains(&rounds.self_address))
            },
        )
    }

    /// Receive one timeout in a signer-ordered round map. Only the store
    /// path calls 0x2e112f0, using the same context as admission. Proposal
    /// scheduling remains with the caller via the check's should_try_propose.
    pub fn handle_signed_timeout(
        &mut self,
        rounds: &mut RoundState<Certificate>,
        input: crate::SignedTimeoutInput,
        context: &crate::Context,
        stakes: &impl crate::StakeSetProvider,
        primitives: &impl crate::AdmissionPrimitives,
        proposers: &impl ProposerProvider,
    ) -> Result<TimeoutHandlerOutcome, TimeoutHandlerError> {
        let Some(qc) = self
            .record_signed_timeout(rounds, input, context, stakes, primitives, proposers)
            .map_err(TimeoutHandlerError::Admission)?
        else {
            return Ok(TimeoutHandlerOutcome::Ignored);
        };
        if qc.advance.advanced {
            return Ok(TimeoutHandlerOutcome::QcAdvanced(qc));
        }
        let checker = crate::TimeoutStakes {
            context,
            provider: stakes,
        };
        let check = crate::check_timeout_quorum_and_advance(rounds, &checker, proposers)
            .map_err(TimeoutHandlerError::Stake)?;
        Ok(TimeoutHandlerOutcome::Checked { qc, check })
    }

    /// Handler prefix at 0x2e08b90, through the store preceding 0x2e097b2.
    /// As in the native map, existing rows must be unique and sorted by signer.
    /// None means an existing signer has an equal or newer QC. An advancing
    /// QC clears the collection and bypasses both the store and quorum check.
    pub fn record_signed_timeout(
        &mut self,
        rounds: &mut RoundState<Certificate>,
        input: crate::SignedTimeoutInput,
        context: &crate::Context,
        stakes: &impl crate::StakeSetProvider,
        primitives: &impl crate::AdmissionPrimitives,
        proposers: &impl ProposerProvider,
    ) -> Result<Option<ProcessQcOutcome>, crate::TimeoutAdmissionError> {
        let slot = rounds
            .timeouts
            .binary_search_by_key(&input.signer, |row| row.signer);
        if let Ok(index) = slot
            && rounds.timeouts[index].high_qc_round >= input.high_qc.f30
        {
            return Ok(None);
        }
        let admitted = crate::admit_signed_timeout(input, context, stakes, primitives)?;
        let outcome = self.process_certificate(rounds, proposers, admitted.high_qc.clone());
        if !outcome.advance.advanced {
            let seen = self.signer_rounds.entry(admitted.signer).or_default();
            *seen = (*seen).max(rounds.round.min(admitted.timeout_round));

            // The logical map iterates by address in either backing representation.
            let rows = &mut rounds.timeouts;
            match slot {
                Ok(index) => rows[index] = admitted.into(),
                Err(index) => rows.insert(index, admitted.into()),
            }
        }
        Ok(Some(outcome))
    }

    /// Replace pending blocks from decoded physical slots at state+0x2c0.
    /// The logical key is the supplied block hash. Spare slots are ignored.
    /// Reject malformed bounds or nonascending live keys before changing state.
    pub fn load_pending_ring(
        &mut self,
        slots: &[PendingBlockHeader],
        head: usize,
        len: usize,
    ) -> Option<()> {
        if len > slots.len() {
            return None;
        }
        let start = if slots.is_empty() {
            if head != 0 {
                return None;
            }
            0
        } else {
            // 0x2e07ae8 normalizes once, then visits the tail before the prefix.
            let start = head.checked_sub(slots.len()).unwrap_or(head);
            if start >= slots.len() {
                return None;
            }
            start
        };
        let mut pending = BTreeMap::new();
        if len != 0 {
            let (prefix, tail) = slots.split_at(start);
            for block in tail.iter().chain(prefix).take(len) {
                if pending
                    .last_key_value()
                    .is_some_and(|(key, _)| *key >= block.block_hash)
                {
                    return None;
                }
                pending.insert(block.block_hash, block.clone());
            }
        }
        self.pending_blocks = pending;
        Some(())
    }

    /// Reconstructs `0x2e1fe30` (`record_qc_and_check_equivocation`).
    pub fn record_qc_and_check_equivocation(
        &mut self,
        qc: QcSummary,
    ) -> Option<QcEquivocationAlert> {
        if let Some(&existing) = self.certified_blocks.get(&qc.round) {
            if existing != qc.block_hash {
                return Some(QcEquivocationAlert {
                    round: qc.round,
                    existing_hash: existing,
                    conflicting_hash: qc.block_hash,
                });
            }
            None
        } else {
            // A miss hands (round, hash) to the FIFO upsert 0x2cacdb0 at state+0x158.
            self.certified_fifo
                .upsert(&mut self.certified_blocks, qc.round, qc.block_hash);
            None
        }
    }

    pub fn highest_certificate(&self) -> Option<&Certificate> {
        match &self.highest_qc {
            Some(StoredQc::Full(qc)) => Some(qc),
            _ => None,
        }
    }

    /// Process a previously admitted QC. The native replacement at
    /// 0x2e088f6 moves the entire 0x68-byte record, including the signature map.
    pub fn process_certificate<Q, P: ProposerProvider>(
        &mut self,
        round_state: &mut RoundState<Q>,
        proposers: &P,
        qc: Certificate,
    ) -> ProcessQcOutcome {
        self.apply_qc(round_state, proposers, StoredQc::Full(qc))
    }

    /// Summary-only projection for callers without a decoded certificate.
    pub fn process_qc<P: ProposerProvider>(
        &mut self,
        round_state: &mut RoundState,
        proposers: &P,
        qc: QcSummary,
    ) -> ProcessQcOutcome {
        self.apply_qc(round_state, proposers, StoredQc::Summary(qc))
    }

    fn apply_qc<Q, P: ProposerProvider>(
        &mut self,
        round_state: &mut RoundState<Q>,
        proposers: &P,
        incoming: StoredQc,
    ) -> ProcessQcOutcome {
        let qc = incoming.summary();
        let equivocation_alert = self.record_qc_and_check_equivocation(qc);
        let updated_highest_qc = self
            .highest_qc
            .as_ref()
            .is_none_or(|prev| qc.round > prev.summary().round);
        if updated_highest_qc {
            if let StoredQc::Full(qc) = &incoming {
                round_state.history_round = qc.f40;
            }
            self.highest_qc = Some(incoming);
        }
        // Both branches call 0x2e19920, including equal or older QCs.
        let advance = advance_round(round_state, qc.round, None, proposers);
        ProcessQcOutcome {
            equivocation_alert,
            updated_highest_qc,
            advance,
        }
    }

    /// Reconstructs `0x2e20b00` (`collect_uncommitted_ancestors`):
    /// walks `parent_hash` links down to `committed_round`.
    pub fn collect_uncommitted_ancestors(&self, start_parent_hash: [u8; 32]) -> AncestorChainOutcome {
        let mut cur_hash = start_parent_hash;
        let mut ancestor_tx_hashes = Vec::new();
        let mut visited = BTreeSet::new();

        loop {
            if cur_hash == GENESIS_HASH {
                if self.committed_round == self.zero_hash_round {
                    return AncestorChainOutcome::Complete { ancestor_tx_hashes };
                }
                return AncestorChainOutcome::MissingBlock(cur_hash);
            }
            if !visited.insert(cur_hash) {
                return AncestorChainOutcome::MissingBlock(cur_hash);
            }
            let Some(block) = self.pending_blocks.get(&cur_hash) else {
                return AncestorChainOutcome::MissingBlock(cur_hash);
            };
            if block.block_round <= self.committed_round {
                if block.block_round == self.committed_round {
                    return AncestorChainOutcome::Complete { ancestor_tx_hashes };
                }
                return AncestorChainOutcome::MissingBlock(cur_hash);
            }
            ancestor_tx_hashes.extend_from_slice(&block.tx_hashes);
            cur_hash = block.parent_hash;
        }
    }

    // Both availability (0x2e07db3) and charging (0x2e08156) use 0x2e1f740.
    pub(crate) fn batch_size(&self, hash: &[u8; 32]) -> Option<&u64> {
        self.local_tx_sizes
            .get(hash)
            .or_else(|| self.fallback_tx_sizes.get(hash))
    }

    /// Reconstructs `0x2e07a00` (`try_vote`) in exact native predicate order. The clock is
    /// `round_state.clock` (`state+0xb9c`); a vote updates the last voted round and the
    /// earliest vote time of `round_state`.
    pub fn try_vote<Q, P: BlockProposerProvider>(
        &mut self,
        round_state: &mut RoundState<Q>,
        active_validators: &impl VoteMembership,
        proposers: &P,
    ) -> TryVoteOutcome<P::Error> {
        self.vote_with_lookup(
            round_state,
            active_validators,
            proposers,
            |state, key| state.batch_size(key).copied(),
            |size| size,
            |_, _| {},
        )
    }

    /// The same with the request helper `0x2e20050` as `request(rounds, committed round, hash,
    /// reason)`: 3 for a block with an unknown batch, 4 for a missing parent. No vote follows one.
    fn try_vote_with<Q, P: BlockProposerProvider>(
        &mut self,
        round_state: &mut RoundState<Q>,
        active_validators: &impl VoteMembership,
        proposers: &P,
        mut request: impl FnMut(&mut RoundState<Q>, u64, [u8; 32], u8),
    ) -> TryVoteOutcome<P::Error> {
        let mut asked = None;
        let outcome = self.vote_with_lookup(
            round_state,
            active_validators,
            proposers,
            |state, key| state.batch_size(key).copied(),
            |size| size,
            |hash, reason| asked = Some((hash, reason)),
        );
        if let Some((hash, reason)) = asked {
            request(round_state, self.committed_round, hash, reason);
        }
        outcome
    }

    /// Use the physical batch collections instead of pre-resolved size maps.
    /// Availability alone never needs the backing object's size.
    pub fn try_vote_from_store<Q, P: BlockProposerProvider>(
        &mut self,
        round_state: &mut RoundState<Q>,
        active_validators: &impl VoteMembership,
        proposers: &P,
        store: &batch_lookup::BatchStore,
        mut resolve_size: impl FnMut(u64) -> u64,
    ) -> TryVoteOutcome<P::Error> {
        self.vote_with_lookup(
            round_state,
            active_validators,
            proposers,
            |_, key| store.lookup(key),
            |batch| resolve_size(batch.backing),
            |_, _| {},
        )
    }

    fn vote_with_lookup<Q, P: BlockProposerProvider, T>(
        &mut self,
        round_state: &mut RoundState<Q>,
        active_validators: &impl VoteMembership,
        proposers: &P,
        lookup: impl Fn(&Self, &[u8; 32]) -> Option<T>,
        mut size: impl FnMut(T) -> u64,
        mut request: impl FnMut([u8; 32], u8),
    ) -> TryVoteOutcome<P::Error> {
        // 0x2e07a14..0x2e07a4b: the clock is compared with the earliest vote time as
        // (signed date, second, nanosecond); an equal time may vote.
        if round_state.clock < round_state.min_vote_time {
            return TryVoteOutcome::VotePacingNotElapsed;
        }
        let cur_round = round_state.round;
        if cur_round <= round_state.last_voted_round || cur_round <= self.committed_round {
            return TryVoteOutcome::AlreadyVotedOrCommitted;
        }

        let Some(block) = self
            .pending_blocks
            .values()
            .find(|b| b.block_round == cur_round && b.block_round > self.committed_round)
            .cloned()
        else {
            return TryVoteOutcome::NoBlockForCurrentRound;
        };

        // 0x2e07f51 moves the parent into the cursor. The committed
        // header supplies a lower bound but is not itself walked.
        let mut child = &block;
        while child.block_round > self.committed_round {
            // The lookup loop at 0x2e07d80 runs before each parent lookup.
            for tx_hash in &child.tx_hashes {
                if lookup(self, tx_hash).is_none() {
                    request(child.block_hash, 3);
                    return TryVoteOutcome::MissingTxBatch(*tx_hash);
                }
            }
            if child.parent_hash == GENESIS_HASH {
                // 0x2e07e86..0x2e07f31: the time must follow 1970-01-01 00:00:00 in the
                // order below.
                if child.time <= PACKED_UNIX_EPOCH {
                    return TryVoteOutcome::NonIncreasingTimestamp;
                }
                break;
            }
            let Some(parent) = self.pending_blocks.get(&child.parent_hash) else {
                // Both map representations route misses to 0x2e08282.
                request(child.parent_hash, 4);
                return if child.parent_hash == block.parent_hash {
                    TryVoteOutcome::MissingParentBlock(child.parent_hash)
                } else {
                    TryVoteOutcome::IncompleteAncestorChain(child.parent_hash)
                };
            };
            // 0x2e07eeb..0x2e07f48: (signed date, second, nanosecond) must increase from the
            // parent; strict descent also rules out cycles.
            if child.time <= parent.time {
                return TryVoteOutcome::NonIncreasingTimestamp;
            }
            child = parent;
        }

        let ancestor_batches = match self.collect_uncommitted_ancestors(block.parent_hash) {
            AncestorChainOutcome::MissingBlock(missing) => {
                return TryVoteOutcome::IncompleteAncestorChain(missing);
            }
            AncestorChainOutcome::Complete { ancestor_tx_hashes } => {
                BTreeSet::from_iter(ancestor_tx_hashes)
            }
        };

        // The second batch loop 0x2e080b6..0x2e082ea, in the target's order (trace H of
        // RE-008-node115-consensus-multistep-trace): the batch (0x2e08156), its (broadcaster,
        // nonce) in state+0x128 (0x24c9aa0 or 0x243cac0), the broadcaster check 0x57bbfd0, the
        // ancestor set (0x2e0821a) and the committed hashes at state+0xd8; then the charge.
        let mut total_bytes = 0u64;
        for tx_hash in &block.tx_hashes {
            let Some(batch) = lookup(self, tx_hash) else {
                return TryVoteOutcome::MissingTxBatch(*tx_hash);
            };
            if let Some(meta) = self.batch_meta.get(tx_hash) {
                if let Some(existing) = self.committed_nonces.get(&(meta.broadcaster, meta.nonce)) {
                    return TryVoteOutcome::DuplicateBroadcasterNonce {
                        tx_hash: *tx_hash,
                        existing: *existing,
                    };
                }
                if !self.broadcaster_admitted(meta) {
                    return TryVoteOutcome::UnexpectedBroadcaster {
                        tx_hash: *tx_hash,
                        broadcaster: meta.broadcaster,
                    };
                }
            }
            if ancestor_batches.contains(tx_hash) {
                return TryVoteOutcome::BatchInUncommittedAncestor(*tx_hash);
            }
            if self.excluded_batches.contains(tx_hash) {
                return TryVoteOutcome::BatchExcludedByState(*tx_hash);
            }
            total_bytes = total_bytes.saturating_add(size(batch));
        }
        if total_bytes > MAX_BLOCK_TX_BYTES {
            return TryVoteOutcome::BlockPayloadTooLarge { total_bytes };
        }

        // 0x2e0840d resolves the snapshot, 0x2e0844f tests only its key.
        let round = block.validator_set_round;
        match active_validators.membership(round, &round_state.self_address) {
            None => return TryVoteOutcome::MissingStakeSet { round },
            Some(false) => return TryVoteOutcome::NotInActiveStakeSet,
            Some(true) => {}
        }
        if round_state.timed_out_this_round {
            return TryVoteOutcome::AlreadyTimedOutInRound;
        }
        // 0x1567ba0 converts chrono's duration from the clock to the block time
        // (0x162a290) to f64 seconds and clears the sign before the strict comparison at
        // 0x2e0849c. A drift compares above 3.5 exactly when it exceeds 3.5e9 nanoseconds.
        let since = packed_duration_since(block.time, round_state.clock);
        let drift_nanos = u64::try_from(since.unsigned_abs()).unwrap_or(u64::MAX);
        if drift_nanos > MAX_FUTURE_BLOCK_DRIFT_NANOS {
            return if since < 0 {
                TryVoteOutcome::BlockTooFarInPast { drift_nanos }
            } else {
                TryVoteOutcome::BlockTooFarInFuture { drift_nanos }
            };
        }

        let next_leader_round = block.parent_round.saturating_add(2);
        let recipient = match proposers
            .proposer_for_block(next_leader_round, block.validator_set_round)
        {
            Ok(addr) => addr,
            Err(err) => return TryVoteOutcome::NextLeaderLookupFailed(err),
        };

        // 0x2e08523, then 0x2e08546..0x2e0866f: the clock plus 0.05 s or plus zero through
        // 0x1570f30, the addition 0x2e19920 makes.
        round_state.last_voted_round = block.block_round;
        let pacing = if round_state.vote_pacing_enabled {
            VOTE_PACING_DELAY_NANOS
        } else {
            0
        };
        round_state.min_vote_time = packed_add_subsecond(round_state.clock, pacing as u32);
        // 0x2e086c7 calls the queue push 0x2e223f0: the vote message (tag
        // 0x8000000000000001) joins the outbound queue at state+0x3c0 behind any timeout
        // messages (RE-008-node115-consensus-multistep-trace, trace D).
        round_state.outbound.push(OutboundMessageKind::Vote);

        TryVoteOutcome::VoteEmitted {
            block_round: block.block_round,
            block_hash: block.block_hash,
            next_leader_round,
            recipient,
            new_min_vote_time: round_state.min_vote_time,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proposer::ProposerScheduleHistory;

    fn addr(b: u8) -> Address {
        [b; 20]
    }

    #[test]
    fn process_qc_detects_equivocation_and_advances_round() {
        let hist = ProposerScheduleHistory {
            jailed_base_round: 0,
            jailed_snapshots: vec![(0, vec![])],
            stake_base_round: 0,
            stake_snapshots: vec![(0, vec![(addr(1), 1)])],
            extra_members: vec![],
        };
        let mut rs = RoundState::new(addr(1), 5);
        let mut vs = HotStuffVoteState::default();

        let out1 = vs.process_qc(
            &mut rs,
            &hist,
            QcSummary {
                round: 5,
                block_hash: [0xaa; 32],
            },
        );
        assert!(out1.equivocation_alert.is_none());
        assert!(out1.updated_highest_qc);
        assert!(out1.advance.advanced);
        assert_eq!(rs.round, 6);

        // Conflicting QC for round 5 triggers equivocation alert and does not overwrite highest_qc
        let out2 = vs.process_qc(
            &mut rs,
            &hist,
            QcSummary {
                round: 5,
                block_hash: [0xbb; 32],
            },
        );
        assert_eq!(
            out2.equivocation_alert,
            Some(QcEquivocationAlert {
                round: 5,
                existing_hash: [0xaa; 32],
                conflicting_hash: [0xbb; 32],
            })
        );
        assert!(!out2.updated_highest_qc);
        assert!(!out2.advance.advanced);
    }

    #[test]
    fn try_vote_enforces_5mb_cap_timeout_excl_3_5s_drift_and_50ms_pacing() {
        let hist = ProposerScheduleHistory {
            jailed_base_round: 0,
            jailed_snapshots: vec![(0, vec![])],
            stake_base_round: 0,
            stake_snapshots: vec![(0, vec![(addr(1), 1)])],
            extra_members: vec![],
        };
        let mut active = BTreeSet::new();
        active.insert(addr(1));
        // Packed times on 1970-01-01.
        let at = |secs, nanos| (PACKED_UNIX_EPOCH.0, secs, nanos);

        let mut rs = RoundState::<u64>::new(addr(1), 1);
        rs.vote_pacing_enabled = true;
        rs.clock = at(10, 0);
        let mut vs = HotStuffVoteState::default();
        let tx_h = [0x11; 32];
        vs.local_tx_sizes.insert(tx_h, MAX_BLOCK_TX_BYTES + 1);
        vs.pending_blocks.insert(
            [0x22; 32],
            PendingBlockHeader {
                block_hash: [0x22; 32],
                parent_hash: GENESIS_HASH,
                parent_round: 0,
                block_round: 1,
                validator_set_round: 0,
                time: at(10, 0),
                tx_hashes: vec![tx_h],
            },
        );

        // Exceeds 5MB cap
        assert_eq!(
            vs.try_vote(&mut rs, &active, &hist),
            TryVoteOutcome::BlockPayloadTooLarge {
                total_bytes: MAX_BLOCK_TX_BYTES + 1,
            }
        );

        // Shrink tx to fit 5MB, but set the clock so drift is 3.5s + 1ns -> rejected
        vs.local_tx_sizes.insert(tx_h, MAX_BLOCK_TX_BYTES);
        rs.clock = at(6, 499_999_999);
        assert_eq!(
            vs.try_vote(&mut rs, &active, &hist),
            TryVoteOutcome::BlockTooFarInFuture {
                drift_nanos: MAX_FUTURE_BLOCK_DRIFT_NANOS + 1,
            }
        );

        // Already timed out in round -> rejected
        rs.clock = at(10, 0);
        rs.timed_out_this_round = true;
        assert_eq!(
            vs.try_vote(&mut rs, &active, &hist),
            TryVoteOutcome::AlreadyTimedOutInRound
        );
        assert_eq!((rs.last_voted_round, rs.min_vote_time), (0, PACKED_UNIX_EPOCH));

        // Clear timeout -> emits vote routed to proposer(parent_round + 2 = 2) and sets +50ms pacing
        rs.timed_out_this_round = false;
        assert_eq!(
            vs.try_vote(&mut rs, &active, &hist),
            TryVoteOutcome::VoteEmitted {
                block_round: 1,
                block_hash: [0x22; 32],
                next_leader_round: 2,
                recipient: addr(1),
                new_min_vote_time: at(10, 50_000_000),
            }
        );
        assert_eq!((rs.last_voted_round, rs.min_vote_time), (1, at(10, 50_000_000)));
        // Immediate retry rejected by pacing, after pacing rejected by anti-double-vote
        rs.clock = at(10, 49_999_999);
        assert_eq!(
            vs.try_vote(&mut rs, &active, &hist),
            TryVoteOutcome::VotePacingNotElapsed
        );
        rs.clock = at(10, 50_000_000);
        assert_eq!(
            vs.try_vote(&mut rs, &active, &hist),
            TryVoteOutcome::AlreadyVotedOrCommitted
        );
        assert_eq!(f64::from_bits(MAX_FUTURE_BLOCK_DRIFT_SECS_BITS), 3.5);
        assert_eq!(f64::from_bits(VOTE_PACING_DELAY_SECS_BITS), 0.05);
    }
}
