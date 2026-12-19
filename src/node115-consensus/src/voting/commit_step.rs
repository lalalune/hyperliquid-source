//! The commit `0x2e157c0..0x2e197f5` (16,437 B, node/src/consensus/mempool.rs) for QC-justified
//! blocks without transactions, as trace F of
//! `research/work-items/RE-008-node115-consensus-multistep-trace` executes it on node #115
//! bytes (SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).
//!
//! Order in the target:
//! 1. `0x2e15826..0x2e1584d`: a zero highest-QC hash (`state+0x768`) commits nothing.
//! 2. The certified block B (the highest QC's hash) in the pending map (`state+0x2c0`); when it
//!    is missing, the request helper `0x2e20050` runs with reason 0 for its hash.
//! 3. `0x2e15b9b..0x2e15bb7`: B's parent hash zero commits nothing. Otherwise the parent P is
//!    looked up; when it is missing, `0x2e20050` runs with reason 0 for P's hash.
//! 4. `0x2e15d12..0x2e15d4a`: the two-chain rule, `round(B) == P.qc_round + 2` (saturating).
//! 5. `0x2e15d98`: P is hashed (`0x57e8d40`, tag 0); `0x2e15e38..0x2e15e53`: P's round must be
//!    above the committed round (`state+0x380`). When it equals it, the commit only prunes;
//!    when it is below, nothing happens (static `jne 0x2e19046` at `0x2e16cb8`; not traced).
//! 6. The walk from P through parents collects every block above the committed round; a zero
//!    parent hash ends it. A parent missing from the pending map aborts the commit: the lazy
//!    static `0x1560a40` is read, `0x2e20050` runs with reason 2 for the missing hash and the
//!    collected committed-block Arcs (`0x4faffd0`) are dropped, newest first.
//! 7. On success the committed round becomes P's round (`0x2e16cdd`), three gauges are set under
//!    the lock at `state+0x378`, the "committed" and "committed block sizes" records are
//!    written, pending blocks whose round is below the new committed round are removed
//!    (`0x239ad30`: `cmp (%r9), %r10; jb` at `0x239ae00`), and when the committed round advanced
//!    the jailed (`0x595c3a0`) and stake (`0x595e5c0`) sets of the old and new committed
//!    rounds are compared. Per committed block, oldest first, two interval histograms are
//!    observed (ids `0x13`, `0x14`) and `state+0xba8`/`state+0xbb4` are updated. The committed
//!    blocks are queued on the outbound queue (`0x2317460`, tag 0), oldest first.
//! 8. Every exit ends with the vote `0x2e07a00` (`0x2e16ba1`) and the proposal attempt
//!    `0x2e13ea0` (`0x2e16ba9`).
//!
//! Not modeled: blocks with transactions (transaction lookups `0x2e1f740`, the transaction-map
//! pruning `0x24c3050` and the second and third gauge values), TC-justified blocks, the
//! validator-set change handling (the trace's jailed and stake sets are equal and empty), the
//! event-log records, and the body of the proposal attempt `0x2e13ea0`.

use super::{HotStuffVoteState, TryVoteOutcome, VoteMembership};
use crate::block_rules::BlockProposerProvider;
use crate::round_progression::{
    OutboundMessageKind, PackedDateTime, RoundState, packed_duration_since,
};

/// Why the commit committed nothing, or what it committed.
#[derive(Clone, Debug, PartialEq)]
pub enum CommitOutcome {
    /// The highest QC's hash is zero.
    ZeroHighestQc,
    /// The certified block is not pending; `0x2e20050` runs with reason 0 for it.
    MissingCertifiedBlock([u8; 32]),
    /// The certified block's parent hash is zero.
    GenesisParent,
    /// The parent is not pending; `0x2e20050` runs with reason 0 for it.
    MissingParent([u8; 32]),
    /// The certified block's round is not the parent's round + 1.
    NotConsecutive,
    /// The parent's round is not above the committed round; `pruned` tells whether the pruning
    /// pass ran (equal rounds).
    NotAboveCommitted { pruned: bool },
    /// The walk met a block that is not pending; `collected` holds the blocks gathered before,
    /// newest first. `0x2e20050` runs with reason 2 for `missing`.
    MissingAncestor {
        missing: [u8; 32],
        collected: Vec<[u8; 32]>,
    },
    /// Committed blocks, oldest first.
    Committed(Vec<[u8; 32]>),
}

/// One commit: the outcome, the pruned pending blocks (key order), the previous committed round,
/// the two interval observations per committed block (seconds, ids `0x13` and `0x14`) and the
/// outcome of the vote that follows.
#[derive(Clone, Debug)]
pub struct CommitReport<PE> {
    pub outcome: CommitOutcome,
    pub pruned: Vec<[u8; 32]>,
    pub previous_committed_round: u64,
    pub intervals: Vec<(f64, f64)>,
    pub vote: TryVoteOutcome<PE>,
}

/// Seconds of a signed nanosecond duration as `0x2e169f2..0x2e16a3b` converts it: whole seconds
/// and a remainder of the same sign, `secs + nanos / 1e9`, then `maxsd` with 0.
fn interval_seconds(nanos: i128) -> f64 {
    let secs = (nanos / 1_000_000_000) as i64;
    let rest = (nanos % 1_000_000_000) as i32;
    let value = secs as f64 + f64::from(rest) / 1e9;
    if value > 0.0 { value } else { 0.0 }
}

impl HotStuffVoteState {
    /// Reconstructs `0x2e157c0`, then runs the vote as the target does. `now` is the `Utc::now`
    /// reading of the interval histograms.
    ///
    /// # Panics
    ///
    /// If a committed block carries transaction hashes: that path is not reconstructed.
    pub fn commit_and_vote<P: BlockProposerProvider>(
        &mut self,
        round_state: &mut RoundState,
        active_validators: &impl VoteMembership,
        proposers: &P,
        now: PackedDateTime,
    ) -> CommitReport<P::Error> {
        let previous_committed_round = self.committed_round;
        let mut pruned = Vec::new();
        let mut intervals = Vec::new();
        let outcome = self.commit_step(round_state, now, &mut pruned, &mut intervals);
        let vote = self.try_vote(round_state, active_validators, proposers);
        CommitReport {
            outcome,
            pruned,
            previous_committed_round,
            intervals,
            vote,
        }
    }

    fn commit_step(
        &mut self,
        round_state: &mut RoundState,
        now: PackedDateTime,
        pruned: &mut Vec<[u8; 32]>,
        intervals: &mut Vec<(f64, f64)>,
    ) -> CommitOutcome {
        let certified = match &self.highest_qc {
            Some(qc) => qc.summary().block_hash,
            None => return CommitOutcome::ZeroHighestQc,
        };
        if certified == [0; 32] {
            return CommitOutcome::ZeroHighestQc;
        }
        let Some(block) = self.pending_blocks.get(&certified) else {
            return CommitOutcome::MissingCertifiedBlock(certified);
        };
        if block.parent_hash == [0; 32] {
            return CommitOutcome::GenesisParent;
        }
        let Some(parent) = self.pending_blocks.get(&block.parent_hash) else {
            return CommitOutcome::MissingParent(block.parent_hash);
        };
        if block.block_round != parent.parent_round.saturating_add(2) {
            return CommitOutcome::NotConsecutive;
        }
        let parent_round = parent.parent_round.saturating_add(1);
        if parent_round <= self.committed_round {
            let equal = parent_round == self.committed_round;
            if equal {
                self.prune_below_committed(pruned);
            }
            return CommitOutcome::NotAboveCommitted { pruned: equal };
        }
        // (hash, time, transaction count) of each committed block, newest first.
        let mut chain = vec![(parent.block_hash, parent.time, parent.tx_hashes.len())];
        let mut cursor = parent;
        loop {
            if cursor.parent_hash == [0; 32] {
                break;
            }
            match self.pending_blocks.get(&cursor.parent_hash) {
                None => {
                    return CommitOutcome::MissingAncestor {
                        missing: cursor.parent_hash,
                        collected: chain.iter().map(|link| link.0).collect(),
                    };
                }
                Some(next) if next.block_round <= self.committed_round => break,
                Some(next) => {
                    chain.push((next.block_hash, next.time, next.tx_hashes.len()));
                    cursor = next;
                }
            }
        }
        chain.reverse();
        assert!(
            chain.iter().all(|link| link.2 == 0),
            "commit: the transaction path of 0x2e157c0 is not reconstructed"
        );
        self.committed_round = parent_round;
        self.prune_below_committed(pruned);
        for &(_, time, _) in &chain {
            let last_block = *self.last_committed_block_time.get_or_insert(time);
            let last_now = *self.last_commit_clock.get_or_insert(now);
            intervals.push((
                interval_seconds(packed_duration_since(time, last_block)),
                interval_seconds(packed_duration_since(now, last_now)),
            ));
            self.last_committed_block_time = Some(time);
            self.last_commit_clock = Some(now);
        }
        let committed: Vec<[u8; 32]> = chain.iter().map(|link| link.0).collect();
        round_state.outbound.extend(
            committed
                .iter()
                .map(|hash| OutboundMessageKind::CommittedBlock(*hash)),
        );
        CommitOutcome::Committed(committed)
    }

    /// `0x239ad30` with the predicate `block_round < committed_round`, removing in key order.
    fn prune_below_committed(&mut self, pruned: &mut Vec<[u8; 32]>) {
        let committed = self.committed_round;
        pruned.extend(
            self.pending_blocks
                .iter()
                .filter(|(_, block)| block.block_round < committed)
                .map(|(hash, _)| *hash),
        );
        self.pending_blocks
            .retain(|_, block| block.block_round >= committed);
    }
}
