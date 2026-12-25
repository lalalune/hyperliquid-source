//! The commit `0x2e157c0..0x2e197f5` (16,437 B, node/src/consensus/mempool.rs), as traces F
//! (QC-justified blocks), G (TC-justified blocks) and H (blocks with transactions) of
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
//! 6. The walk from P through parents collects every block above the committed round. It must end
//!    at exactly that round (`0x2e1903d`; a zero parent hash counts as the round at
//!    `state+0x388`), else nothing is committed. A parent missing from the pending map aborts the commit: the lazy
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
//! Transactions (trace H): each collected block's hashes are looked up with `0x2e1f740`
//! (`0x2e15fc4`); a miss aborts the commit and `0x2e20050` runs with reason 1 for the digest of
//! the block that lacks it (`0x2e16fbf..0x2e16feb`; P or an ancestor of P, as
//! RE-008-node115-consensus-sync-event-trace shows). The gauges are (blocks, transactions, sum of the batches' size words
//! `[[batch+0x38]+0x20]`). After the records, every committed hash, newest block first, is removed
//! from the first map (`0x2dcc970`; histogram `0x15` observes the clock minus its arrival time) and
//! from the second, and appended to the committed-hash FIFO (`0x2cad330`) and the
//! (broadcaster, nonce) map (`0x2cad030`). `0x24c3050` then drops each first-map batch that arrived
//! more than 20 s before the clock and that no pending block carries ("dropping txs", gauge 3 = the
//! count).
//!
//! `0x2e210f0` runs at the end of `0x2e1f9b0` (called at `0x2e17b6f` once the commit's loop over
//! one or more committed hashes ends; `0x2e173f4` skips both for none) and again after the
//! pending-map pruning (both paths that prune, `0x2e18ce0` and `0x2e18e69`). It returns at once when the second batch map (`state+0x2a0`) is empty; otherwise it
//! collects the transaction hashes of the pending blocks (`0x22bc9a0`), keeps only the second-map
//! batches among them (`0x24c1880`, dropping each other batch's value with `0x24b45f0`) and drops
//! the collected set (trace I of the packet, step I28; before, trace H saw only its set drops).
//!
//! Before the first retention pass, `0x2e1f9b0` collects invalid first-map entries,
//! removes them and offers their batch values to the fallback map. See
//! RE-008-i3926-pair23-A-mempool for the collector and both admission sets.
//!
//! The jailed and stake sets of step 7 give the validators who join (`0x2e16677..0x2e17ee8`):
//! released from jail, or staked at the new committed round only. Their heartbeat rows start again
//! (`0x5a71aa0`, not modeled) and their entries at `state+0x988` become the current round
//! (`0x2e17fc2..0x2e181a6`; RE-008-node115-consensus-validator-history-trace).
//!
//! Not modeled: the event-log records, the second map's representation change
//! in `0x2e210f0` (tree form below 32 entries), FIFO eviction at the 100,000 limits, and the body of
//! the proposal attempt `0x2e13ea0`.

use super::{HotStuffVoteState, TryVoteOutcome, VoteMembership};
use std::collections::BTreeSet;

use crate::block_rules::BlockProposerProvider;
use crate::round_progression::{
    Address, OutboundMessageKind, PackedDateTime, RoundState, packed_duration_since,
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
    /// A collected block's transaction is in neither batch map; `0x2e20050` runs with reason 1
    /// for `block`. `collected` holds the blocks gathered before `block`, newest first.
    MissingCommittedBatch {
        tx_hash: [u8; 32],
        block: [u8; 32],
        collected: Vec<[u8; 32]>,
    },
    /// The walk ended below the committed round without meeting it: the chain forks off before
    /// the last committed block (`0x2e1903d`). Nothing is committed, pruned or requested.
    SkipsCommittedRound,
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
    /// Gauges 1 and 2: committed transactions and the sum of their batches' size words.
    pub tx_count: u64,
    pub tx_bytes: u64,
    /// Histogram `0x15`, one value per committed first-map batch in processing order.
    pub tx_ages: Vec<f64>,
    /// First-map batches dropped as expired (key order).
    pub expired: Vec<[u8; 32]>,
    /// `0x2e210f0` from `0x2e1f9b0` after the committed-hash loop (outer `None` when the commit
    /// had no hash and the call did not happen), in the form of `second_map_dropped`.
    pub tx_loop_second_map_dropped: Option<Option<Vec<[u8; 32]>>>,
    /// `0x2e210f0` after the pruning: `None` when it returned at once (empty second map),
    /// otherwise the second-map batches no pending block carries, dropped in key order.
    pub second_map_dropped: Option<Vec<[u8; 32]>>,
    /// Validators who joined between the two committed rounds.
    pub joined: BTreeSet<Address>,
}

/// Seconds of a signed nanosecond duration as `0x2e169f2..0x2e16a3b` converts it: whole seconds
/// and a remainder of the same sign, `secs + nanos / 1e9`, then `maxsd` with 0.
fn interval_seconds(nanos: i128) -> f64 {
    let secs = (nanos / 1_000_000_000) as i64;
    let rest = (nanos % 1_000_000_000) as i32;
    let value = secs as f64 + f64::from(rest) / 1e9;
    if value > 0.0 { value } else { 0.0 }
}

/// The block an aborted commit asks for and the reason code.
fn commit_request(outcome: &CommitOutcome) -> Option<([u8; 32], u8)> {
    match outcome {
        CommitOutcome::MissingCertifiedBlock(hash) | CommitOutcome::MissingParent(hash) => {
            Some((*hash, 0))
        }
        CommitOutcome::MissingAncestor { missing, .. } => Some((*missing, 2)),
        CommitOutcome::MissingCommittedBatch { block, .. } => Some((*block, 1)),
        _ => None,
    }
}

impl HotStuffVoteState {
    /// Reconstructs `0x2e157c0`, then runs the vote as the target does. `now` is the `Utc::now`
    /// reading of the interval histograms.
    ///
    /// # Panics
    ///
    /// First-map entries processed during a commit must include their arrival time.
    pub fn commit_and_vote<Q, P: BlockProposerProvider>(
        &mut self,
        round_state: &mut RoundState<Q>,
        active_validators: &impl VoteMembership,
        proposers: &P,
        now: PackedDateTime,
    ) -> CommitReport<P::Error> {
        self.commit_and_vote_with(round_state, active_validators, proposers, now, |_, _| BTreeSet::new(), |_, _, _, _| {})
    }

    /// The same with the validators who joined between two committed rounds as `joined(old, new)`
    /// and the request helper `0x2e20050` as `request(rounds, committed round, hash, reason)`: the
    /// commit's request precedes the vote.
    pub(super) fn commit_and_vote_with<Q, P: BlockProposerProvider>(
        &mut self,
        round_state: &mut RoundState<Q>,
        active_validators: &impl VoteMembership,
        proposers: &P,
        now: PackedDateTime,
        joined: impl FnOnce(u64, u64) -> BTreeSet<Address>,
        mut request: impl FnMut(&mut RoundState<Q>, u64, [u8; 32], u8),
    ) -> CommitReport<P::Error> {
        let previous_committed_round = self.committed_round;
        let mut report = CommitReport {
            outcome: CommitOutcome::ZeroHighestQc,
            pruned: Vec::new(),
            previous_committed_round,
            intervals: Vec::new(),
            vote: TryVoteOutcome::VotePacingNotElapsed,
            tx_count: 0,
            tx_bytes: 0,
            tx_ages: Vec::new(),
            expired: Vec::new(),
            tx_loop_second_map_dropped: None,
            second_map_dropped: None,
            joined: BTreeSet::new(),
        };
        report.outcome = self.commit_step(round_state, now, &mut report);
        if self.committed_round > previous_committed_round {
            report.joined = joined(previous_committed_round, self.committed_round);
            let seen = report.joined.iter().map(|address| (*address, round_state.round));
            self.signer_rounds.extend(seen);
        }
        if let Some((hash, reason)) = commit_request(&report.outcome) {
            request(round_state, self.committed_round, hash, reason);
        }
        report.vote = self.try_vote_with(round_state, active_validators, proposers, request);
        report
    }

    /// The end of a commit, also run when the two-chain names the committed block again
    /// (RE-008-node115-consensus-four-node-run, `split`): first-map batches that are too old and in
    /// no pending block (`0x24c3050`), blocks below the committed round, the second map.
    fn clean_up<PE>(&mut self, clock: PackedDateTime, report: &mut CommitReport<PE>) {
        let carried: std::collections::BTreeSet<[u8; 32]> = self
            .pending_blocks
            .values()
            .flat_map(|block| block.tx_hashes.iter().copied())
            .collect();
        let expired: Vec<[u8; 32]> = self
            .local_tx_sizes
            .keys()
            .filter(|tx| {
                let arrival = self.batch_meta[*tx].arrival.expect("first-map batch arrival");
                packed_duration_since(clock, arrival) > super::BATCH_EXPIRY_NANOS
                    && !carried.contains(*tx)
            })
            .copied()
            .collect();
        for tx in &expired {
            self.local_tx_sizes.remove(tx);
            self.batch_meta.remove(tx);
        }
        report.expired = expired;
        Self::prune(&mut self.pending_blocks, self.committed_round, &mut report.pruned);
        report.second_map_dropped = self.retain_carried_second_map();
    }

    fn commit_step<Q, PE>(
        &mut self,
        round_state: &mut RoundState<Q>,
        now: PackedDateTime,
        report: &mut CommitReport<PE>,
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
                self.clean_up(round_state.clock, report);
            }
            return CommitOutcome::NotAboveCommitted { pruned: equal };
        }
        // (hash, time, transaction hashes) of each committed block, newest first; each block's
        // hashes are looked up as it is collected (0x2e15fc4).
        let lookup = |state: &Self, block: &super::PendingBlockHeader, chain: &[([u8; 32], PackedDateTime, Vec<[u8; 32]>)]| {
            match block.tx_hashes.iter().find(|tx| state.batch_size(tx).is_none()) {
                Some(tx_hash) => Err(CommitOutcome::MissingCommittedBatch {
                    tx_hash: *tx_hash,
                    block: block.block_hash,
                    collected: chain.iter().map(|link| link.0).collect(),
                }),
                None => Ok((block.block_hash, block.time, block.tx_hashes.clone())),
            }
        };
        let mut chain = Vec::new();
        match lookup(self, parent, &chain) {
            Ok(link) => chain.push(link),
            Err(outcome) => return outcome,
        }
        let mut cursor = parent;
        loop {
            if cursor.parent_hash == [0; 32] {
                if self.zero_hash_round == self.committed_round {
                    break;
                }
                return CommitOutcome::SkipsCommittedRound;
            }
            match self.pending_blocks.get(&cursor.parent_hash) {
                None => {
                    return CommitOutcome::MissingAncestor {
                        missing: cursor.parent_hash,
                        collected: chain.iter().map(|link| link.0).collect(),
                    };
                }
                Some(next) if next.block_round == self.committed_round => break,
                Some(next) if next.block_round < self.committed_round => {
                    return CommitOutcome::SkipsCommittedRound;
                }
                Some(next) => {
                    match lookup(self, next, &chain) {
                        Ok(link) => chain.push(link),
                        Err(outcome) => return outcome,
                    }
                    cursor = next;
                }
            }
        }
        self.committed_round = parent_round;
        // Newest block first, each block's hashes in order (0x2e17487).
        let committed_txs: Vec<[u8; 32]> = chain.iter().flat_map(|link| link.2.iter().copied()).collect();
        report.tx_count = committed_txs.len() as u64;
        report.tx_bytes = committed_txs
            .iter()
            .fold(0u64, |sum, tx| sum.saturating_add(*self.batch_size(tx).unwrap()));
        for tx in &committed_txs {
            let meta = self.batch_meta.get(tx).copied();
            if self.local_tx_sizes.remove(tx).is_some() {
                let arrival = meta.and_then(|m| m.arrival).expect("first-map batch arrival");
                report.tx_ages.push(interval_seconds(packed_duration_since(round_state.clock, arrival)));
            }
            // 0x2e174bc..0x2e178e7: also after a first-map hit. A block reply can store a batch in
            // the second map before the same transaction arrives by itself.
            self.fallback_tx_sizes.remove(tx);
            if self.excluded_batches.insert(*tx) {
                self.committed_order.push(*tx);
            }
            if let Some(meta) = meta {
                self.committed_nonces.insert((meta.broadcaster, meta.nonce), *tx);
                self.batch_meta.remove(tx);
            }
        }
        if !committed_txs.is_empty() {
            self.reclassify_batches();
            report.tx_loop_second_map_dropped = Some(self.retain_carried_second_map());
        }
        self.clean_up(round_state.clock, report);
        let intervals = &mut report.intervals;
        chain.reverse();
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

    /// 0x23669d0 collects first-map errors in key order after all nonce updates.
    /// 0x2dd4310 tests the nonce before the broadcaster, skipping successes (0x2e).
    /// 0x2e1fbe9 removes each invalid entry and 0x2e1fcae calls Entry::or_insert.
    pub(super) fn reclassify_batches(&mut self) {
        let invalid: Vec<_> = self
            .local_tx_sizes
            .keys()
            .filter(|hash| {
                let meta = &self.batch_meta[*hash];
                self.committed_nonces.contains_key(&(meta.broadcaster, meta.nonce))
                    || !self.broadcaster_admitted(meta)
            })
            .copied()
            .collect();
        for hash in invalid {
            let size = self.local_tx_sizes.remove(&hash).unwrap();
            self.fallback_tx_sizes.entry(hash).or_insert(size);
            // The arrival prefix belongs only to the first map. Both maps
            // share one projection of the decoded batch for a given hash.
            self.batch_meta.get_mut(&hash).unwrap().arrival = None;
        }
    }

    /// `0x2e210f0`: keep the second-map batches a pending block carries.
    pub(super) fn retain_carried_second_map(&mut self) -> Option<Vec<[u8; 32]>> {
        if self.fallback_tx_sizes.is_empty() {
            return None;
        }
        let carried: std::collections::BTreeSet<[u8; 32]> = self
            .pending_blocks
            .values()
            .flat_map(|block| block.tx_hashes.iter().copied())
            .collect();
        let dropped: Vec<[u8; 32]> = self
            .fallback_tx_sizes
            .keys()
            .filter(|tx| !carried.contains(*tx))
            .copied()
            .collect();
        for tx in &dropped {
            self.fallback_tx_sizes.remove(tx);
            if !self.local_tx_sizes.contains_key(tx) {
                self.batch_meta.remove(tx);
            }
        }
        Some(dropped)
    }

    /// `0x239ad30` with the predicate `block_round < committed_round`, removing in key order.
    fn prune(
        pending: &mut std::collections::BTreeMap<[u8; 32], super::PendingBlockHeader>,
        committed: u64,
        pruned: &mut Vec<[u8; 32]>,
    ) {
        pruned.extend(
            pending
                .iter()
                .filter(|(_, block)| block.block_round < committed)
                .map(|(hash, _)| *hash),
        );
        pending.retain(|_, block| block.block_round >= committed);
    }
}
