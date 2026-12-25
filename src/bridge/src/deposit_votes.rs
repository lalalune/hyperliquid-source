//! Votes on bridge deposits: the tracker at `Bridge2 +0x18`.
//!
//! Two groups vote on a deposit. `vote_eth_deposit` (`0x283cc50`) votes for a
//! validator of the active epoch, `l1_validator_vote_bridge_deposit`
//! (`0x285eb90`) for a member of the address set at Exchange `+0xdb8`. Both
//! call `0x44d6400`, which reaches the tracker body `0x368d380`. A deposit is
//! decided when both groups agree (`0x3687710`).
//!
//! The tracker is the one in [`crate::raw_signature_tracker`] compiled for
//! another key, value and second voter group.
//! Evidence: `research/work-items/RE-011-node115-bridge-deposit-votes/`.

use std::collections::{BTreeMap, BTreeSet};

use crate::machine::{
    has_bridge_quorum_for_voters, DepositVotePayload, EthEventKey, ValidatorKey,
    ValidatorSetSnapshot,
};
use crate::raw_signature_tracker::OUTSTANDING_VOTE_LIMIT;

type Address = [u8; 20];

/// Smallest credited deposit in units of 10^-6 USDC: `cmp rbp, 0x4c4b40; jae`
/// at `0x44d692e`.
pub const MIN_CREDITED_DEPOSIT_USD: u64 = 5_000_000;

/// The sender of a vote.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DepositVoter {
    Validator(Address),
    Member(Address),
}

/// What a vote is stored under.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DepositVoteKey {
    Validator(ValidatorKey),
    Member(Address),
}

/// Who may vote, read at the time of the vote.
#[derive(Clone, Copy, Debug)]
pub struct DepositElectorate<'a> {
    pub validators: &'a ValidatorSetSnapshot,
    /// Address set at Exchange `+0xdb8`.
    pub members: &'a BTreeSet<Address>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DepositVoters {
    pub validators: BTreeSet<ValidatorKey>,
    pub members: BTreeSet<Address>,
}

impl DepositVoters {
    fn insert(&mut self, voter: DepositVoteKey) {
        match voter {
            DepositVoteKey::Validator(key) => self.validators.insert(key),
            DepositVoteKey::Member(address) => self.members.insert(address),
        };
    }

    fn contains(&self, voter: DepositVoteKey) -> bool {
        match voter {
            DepositVoteKey::Validator(key) => self.validators.contains(&key),
            DepositVoteKey::Member(address) => self.members.contains(&address),
        }
    }

    /// `0x3687710`.
    fn agree(&self, fraction: f64, electorate: DepositElectorate) -> bool {
        has_bridge_quorum_for_voters(&self.validators, electorate.validators)
            && members_agree(fraction, &self.members, electorate.members)
    }
}

/// Votes on one Ethereum event, per reported user and amount.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DepositEntry {
    pub decided: Option<DepositVotePayload>,
    pub votes: BTreeMap<DepositVotePayload, DepositVoters>,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct DepositTracker {
    pub entries: BTreeMap<EthEventKey, DepositEntry>,
    /// The `f64` at `Bridge2 +0x50`. Selector 0 of the threshold setter
    /// `0x54cf1b0` writes it (`mov ecx, 0xbf0` at `0x54cf1f1`, Bridge2 being
    /// Exchange `+0xba0`); see [`DepositTracker::decide_open`].
    pub member_fraction: f64,
    /// The `f64` at `Bridge2 +0x58`, written as `hsc.i` after `member_fraction` (`hsc.q`) by
    /// `0x420ccf0` (RE-011-i3917-bridge-state-rmp). No read of it is known.
    pub hsc_i: f64,
}

/// `0x41f7c40`: a fraction of zero needs no member votes. Otherwise the
/// members that voted must be strictly more than that fraction of the set.
pub fn members_agree(fraction: f64, voters: &BTreeSet<Address>, members: &BTreeSet<Address>) -> bool {
    if fraction == 0.0 {
        return true;
    }
    let voted = voters.intersection(members).count();
    voted as f64 > fraction * members.len() as f64
}

impl DepositTracker {
    /// `0x4352bd0`: reports of `voter`, except those that were decided.
    pub fn outstanding_votes(&self, voter: DepositVoteKey) -> u64 {
        self.entries
            .values()
            .flat_map(|entry| {
                let open = entry.votes.iter().filter(|(p, _)| entry.decided.as_ref() != Some(p));
                open.filter(|(_, voters)| voters.contains(voter))
            })
            .count() as u64
    }

    /// `0x3f0e280`: whether the event has a vote for exactly this report.
    pub fn has_report(&self, event: &EthEventKey, report: &DepositVotePayload) -> bool {
        self.entries.get(event).is_some_and(|entry| entry.votes.contains_key(report))
    }

    /// `0x368d380` for an eligible voter. True if this vote decides the
    /// deposit. The other cases look alike to the caller: an open vote, a late
    /// one, and one dropped for contradicting the decision or because the
    /// voter has too many open reports.
    pub fn vote(
        &mut self,
        event: EthEventKey,
        report: &DepositVotePayload,
        voter: DepositVoteKey,
        electorate: DepositElectorate,
    ) -> bool {
        if !self.has_report(&event, report) && self.outstanding_votes(voter) > OUTSTANDING_VOTE_LIMIT {
            return false;
        }
        let fraction = self.member_fraction;
        let entry = self.entries.entry(event).or_default();
        if entry.decided.as_ref().is_some_and(|decided| decided != report) {
            return false;
        }
        let voters = entry.votes.entry(report.clone()).or_default();
        let before = voters.agree(fraction, electorate);
        voters.insert(voter);
        if entry.decided.is_some() || before || !voters.agree(fraction, electorate) {
            return false;
        }
        entry.decided = Some(report.clone());
        true
    }

    /// `0x53758a0`: forget the votes on an event, and return the members that made the report it
    /// was decided for. `None` if nobody voted on the event or it was not decided.
    pub fn take_member_voters(&mut self, event: &EthEventKey) -> Option<BTreeSet<Address>> {
        let mut entry = self.entries.remove(event)?;
        let decided = entry.decided?;
        entry.votes.remove(&decided).map(|voters| voters.members)
    }

    /// `0x36879a0`, which the threshold dispatchers (`0x54cae80`, `0x2beecd0`)
    /// run for selector 0 right after the setter stores a new fraction: every
    /// open deposit, in key order, is decided for its first report, in report
    /// order, that both groups agree on now. Unlike a vote, this also decides
    /// a report that agreed already before (stake that moved, a lower
    /// fraction). Decided deposits are not looked at again. The stake test of
    /// the target is `0x36c7f70`, not `0x422e0f0`; they agreed on every
    /// interpreted case, overflow of the total included.
    ///
    /// Evidence: `research/work-items/RE-009-i3923-deposit-recheck-credit-115/`.
    pub fn decide_open(&mut self, electorate: DepositElectorate) -> Vec<(EthEventKey, DepositVotePayload)> {
        let fraction = self.member_fraction;
        let mut decided = Vec::new();
        for (event, entry) in &mut self.entries {
            if entry.decided.is_some() {
                continue;
            }
            let agreed = entry.votes.iter().find(|(_, voters)| voters.agree(fraction, electorate));
            if let Some((report, _)) = agreed {
                entry.decided = Some(report.clone());
                decided.push((*event, report.clone()));
            }
        }
        decided
    }
}

/// Native return-buffer handling for the two deposit handlers.
pub mod native;
