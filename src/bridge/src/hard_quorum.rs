//! Removal of a decided entry from the two vote trackers.
//!
//! One function compiles to both bodies. `0x3689fd0` (`0x3689fd0..0x368a570`)
//! serves the signature tracker at owner +0x80, keyed by withdrawal terms.
//! `0x36898b0` (`0x36898b0..0x3689fc5`) serves the vote tracker at owner
//! +0xb8, keyed by the voted hash.
//! Evidence: `research/work-items/RE-011-node115-bridge-identity-batch-20/`.
//!
//! [`Voters::has_quorum`] compiles to the two checks `0x3686d90`
//! (`0x3686d90..0x3686fba`) and `0x36872c0` (`0x36872c0..0x36874d1`).
//! Evidence: `research/work-items/RE-011-node115-bridge-identity-batch-22/`.

use crate::small_map::SmallMap;
use std::collections::BTreeSet;

/// Voter type of the hard quorum. The target names it
/// `hard_quorum_policy::NoVoter` and it has no values, so both trackers
/// always report an empty set.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum NoVoter {}

/// Whether an entry holds a selected value. The names are inferred.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Selection<T> {
    Selected(T),
    Open,
}

/// Votes grouped by value, each with its ordinary and its hard voters.
pub trait Ballots<T> {
    type HardVoter: Ord;

    /// Hard voters of one value, or `None` if nobody voted for it.
    fn hard_voters(&self, value: &T) -> Option<BTreeSet<Self::HardVoter>>;
}

/// The entry a tracker stores under one key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VoteEntry<T, B> {
    pub selection: Selection<T>,
    pub ballots: B,
}

impl<T, B: Ballots<T>> VoteEntry<T, B> {
    /// Hard voters of the selected value.
    #[inline]
    pub fn hard_voters(&self) -> Option<BTreeSet<B::HardVoter>> {
        match &self.selection {
            Selection::Selected(value) => self.ballots.hard_voters(value),
            Selection::Open => None,
        }
    }

    /// The target collects the same set again from the moved entry and
    /// discards it before the entry is released.
    fn finish(self) {
        let Some(voters) = self.hard_voters() else {
            return;
        };
        drop(voters);
    }
}

/// Entries of one tracker.
pub trait VoteEntries<K> {
    type Value;
    type Ballots: Ballots<Self::Value>;

    fn take(&mut self, key: &K) -> Option<VoteEntry<Self::Value, Self::Ballots>>;
}

/// Removes the entry and reports the hard voters of its selected value.
/// `None` covers a missing key, an open entry and a value without votes. The
/// entry is gone in each case.
pub fn remove_entry<K, E: VoteEntries<K>>(
    entries: &mut E,
    key: &K,
) -> Option<BTreeSet<<E::Ballots as Ballots<E::Value>>::HardVoter>> {
    let entry = entries.take(key)?;
    let voters = entry.hard_voters();
    entry.finish();
    voters
}

/// Decides whether the ordinary voters of a value are enough. In the target
/// this is the weighted check `0x36c7f70` for the current epoch.
pub trait QuorumRule<K> {
    fn is_quorum(&self, voters: &BTreeSet<K>) -> bool;
}

/// A voter type that carries its own second rule.
pub trait HardVoter: Ord + Copy {
    fn is_quorum(voters: &BTreeSet<Self>) -> bool;
}

impl HardVoter for NoVoter {
    /// There are no hard voters, so their rule always holds.
    #[inline]
    fn is_quorum(_: &BTreeSet<Self>) -> bool {
        true
    }
}

/// The voters of one value, each with what it sent: a signature in one
/// tracker, nothing in the other.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Voters<K, H, S> {
    pub ordinary: SmallMap<K, S>,
    pub hard: SmallMap<H, S>,
}

impl<K: Ord + Copy, H: HardVoter, S> Voters<K, H, S> {
    /// Both rules must hold. The hard voters are only collected once the
    /// ordinary ones pass.
    pub fn has_quorum<R: QuorumRule<K>>(&self, rule: &R) -> bool {
        rule.is_quorum(&key_set(&self.ordinary)) && H::is_quorum(&key_set(&self.hard))
    }
}

#[inline]
fn key_set<K: Ord + Copy, V>(map: &SmallMap<K, V>) -> BTreeSet<K> {
    map.keys().copied().collect()
}
