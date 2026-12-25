//! Vote collection of node #115: the "votes" tracker at consensus state +0 and the QC it yields.
//!
//! `0x2cc00c0` guards and prunes, `0x28b1ab0` stores one vote, `0x28aa050` is the quorum and
//! `0x28ad910` the prune. The rules are those the target bytes show on the traces of
//! `research/work-items/RE-008-node115-vote-signature-tracker` (SHA-256
//! `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`):
//!
//! - A vote is for an item (block hash, parent round, validator-set round) in a round. Its
//!   signature is stored under the voter twice: in the staker map if the voter has stake, then in
//!   the validator map if the voter is a validator key of the stake set. A later signature
//!   of the same voter replaces the earlier one, also after the decision.
//! - A round is decided by the first item that reaches the quorum; that vote returns the staker
//!   map as the QC's signatures. Later votes for the item are stored without a second QC, votes
//!   for any other item of the round are ignored. Before the decision a voter may be counted for
//!   several items of one round.
//! - A voter's signature opens no further item while more than 2,199 undecided items hold one.
//! - A QC of round `r >= 95` drops the rounds below `r - 95` and refuses later votes for them. This
//!   floor never falls.
//!
//! The native maps switch between a ring and a B-tree; only their rows are modeled. The prune's
//! missing-validator report (its threshold 0.9 is at state +0x50) has no effect on this state.

use std::collections::BTreeMap;
use std::collections::btree_map::Entry;

use crate::nested_certificate::{
    sigmap::{SigMap, SigRow, Signature},
    stake::StakeSet,
};
use crate::round_progression::Address;

/// Rounds kept below a decided round (`sub r14, 0x5f` at `0x2e0ea00`).
pub const VOTE_ROUND_RETENTION: u64 = 95;
/// `cmp rbx, 0x897; ja` at `0x28b27d0`: a count above this refuses the signature.
pub const MAX_OPEN_VOTES: usize = 0x897;
/// Above this many rows the native signature map is a B-tree.
const RING_ROWS: usize = 64;

/// The 48-byte key votes are grouped by, in the target's order.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct VoteItem {
    pub block_hash: [u8; 32],
    pub parent_round: u64,
    pub validator_set_round: u64,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ItemVotes {
    pub stakers: BTreeMap<Address, Signature>,
    pub validators: BTreeMap<Address, Signature>,
}

impl ItemVotes {
    /// `0x28aa050`: more than two thirds of the stake signed the first map and, unless the
    /// fraction is zero, more than `fraction` of the validators signed the second.
    fn has_quorum(&self, stakes: &StakeSet, count_fraction: f64) -> bool {
        let signers: Vec<Address> = self.stakers.keys().copied().collect();
        if !stakes.stakes.stake_test(&signers) {
            return false;
        }
        let present = self
            .validators
            .keys()
            .filter(|key| stakes.validators.contains(*key));
        count_fraction == 0.0
            || present.count() as f64 > count_fraction * stakes.validators.len() as f64
    }
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct RoundVotes {
    pub decided: Option<VoteItem>,
    pub items: BTreeMap<VoteItem, ItemVotes>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct VoteTracker {
    /// State +0: the lowest round still accepted, unset before the first prune.
    pub floor: Option<u64>,
    /// State +0x28.
    pub rounds: BTreeMap<u64, RoundVotes>,
    /// State +0x48. The constructor loads it from the table `0x458800` at `0x2e1c5fb`
    /// ([`crate::override_watch::INITIAL_FRACTIONS`]).
    pub count_fraction: f64,
}

impl Default for VoteTracker {
    fn default() -> Self {
        Self {
            floor: None,
            rounds: BTreeMap::new(),
            count_fraction: crate::override_watch::INITIAL_FRACTIONS[0],
        }
    }
}

impl VoteTracker {
    /// `0x2cc00c0` as the vote handler calls it. Returns the QC signatures when this vote decides
    /// its round.
    pub fn record(
        &mut self,
        stakes: &StakeSet,
        round: u64,
        item: VoteItem,
        voter: Address,
        signature: Signature,
    ) -> Option<SigMap> {
        if self.floor.is_some_and(|floor| round < floor) {
            return None;
        }
        let mut signed = None;
        if stakes.stakes.contains(&voter) {
            signed = self.store(stakes, round, item, voter, signature, |votes| {
                &mut votes.stakers
            });
        }
        if stakes.validators.contains(&voter) {
            let second = self.store(stakes, round, item, voter, signature, |votes| {
                &mut votes.validators
            });
            signed = second.or(signed);
        }
        if signed.is_some()
            && let Some(floor) = round.checked_sub(VOTE_ROUND_RETENTION)
        {
            self.rounds = self.rounds.split_off(&floor);
            self.floor = self.floor.max(Some(floor));
        }
        signed
    }

    /// One pass of the loop in `0x28b1ab0`.
    fn store(
        &mut self,
        stakes: &StakeSet,
        round: u64,
        item: VoteItem,
        voter: Address,
        signature: Signature,
        map: fn(&mut ItemVotes) -> &mut BTreeMap<Address, Signature>,
    ) -> Option<SigMap> {
        let known = self.rounds.get(&round);
        if known
            .and_then(|votes| votes.decided)
            .is_some_and(|decided| decided != item)
        {
            return None;
        }
        if !known.is_some_and(|votes| votes.items.contains_key(&item))
            && self.open_votes(&voter, map) > MAX_OPEN_VOTES
        {
            return None;
        }
        let fraction = self.count_fraction;
        let entry = self.rounds.entry(round).or_default();
        let votes = entry.items.entry(item).or_default();
        let before = entry.decided.is_some() || votes.has_quorum(stakes, fraction);
        map(votes).insert(voter, signature);
        if before || !votes.has_quorum(stakes, fraction) {
            return None;
        }
        entry.decided = Some(item);
        Some(signature_map(&votes.stakers))
    }

    /// Items other than their round's decided one whose map holds a signature of `voter`.
    fn open_votes(
        &mut self,
        voter: &Address,
        map: fn(&mut ItemVotes) -> &mut BTreeMap<Address, Signature>,
    ) -> usize {
        self.rounds
            .values_mut()
            .flat_map(|votes| {
                let decided = votes.decided;
                votes
                    .items
                    .iter_mut()
                    .filter(move |(item, _)| decided != Some(**item))
            })
            .filter_map(|(_, votes)| map(votes).contains_key(voter).then_some(()))
            .count()
    }
}

fn signature_map(rows: &BTreeMap<Address, Signature>) -> SigMap {
    let rows = rows.iter().map(|(&key, &sig)| SigRow { key, sig });
    if rows.len() > RING_ROWS {
        SigMap::tree(rows)
    } else {
        let rows: Vec<SigRow> = rows.collect();
        let len = rows.len();
        SigMap::Ring { rows, head: 0, len }
    }
}

/// Limit of the QC time FIFO (`mov qword ptr [rsp+...], 0x186a0` in the constructor `0x2e1b6b0`).
pub const QC_TIME_LIMIT: usize = 100_000;

/// State +0x6d0: the clock at which this node formed each round's QC, oldest first
/// (`0x2cad590`, `RE-012-node115-consensus-recent-insert`).
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct QcTimes {
    pub rows: BTreeMap<u64, crate::round_progression::PackedDateTime>,
    pub order: std::collections::VecDeque<u64>,
}

impl QcTimes {
    pub fn insert(&mut self, round: u64, time: crate::round_progression::PackedDateTime) {
        match self.rows.entry(round) {
            Entry::Occupied(mut row) => {
                row.insert(time);
            }
            Entry::Vacant(row) => {
                row.insert(time);
                self.order.push_back(round);
            }
        }
        while self.order.len() > QC_TIME_LIMIT {
            let oldest = self.order.pop_front().expect("nonempty queue");
            self.rows.remove(&oldest);
        }
    }
}
