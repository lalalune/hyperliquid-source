//! Inner VoteGlobal path from 0x2bf00f0 through the call to 0x28cd7a0.
//! See RE-010-node115-exchange-global-vote. The selected action handler
//! and the outer admission checks belong to the caller.

use crate::{orchestrator::Exchange, Address};
use action_wire::user::{nested::global::GlobalVote, ContainerMode};
use node115_staking::{SnapshotStore, ValidatorKey};
use std::collections::{BTreeMap, BTreeSet};

// Full sets from 0x14c4020 and 0x14c4570, including the immediate operands.
// Shared values with node-runtime's startup quorum, validated independently.
#[rustfmt::skip]
const OTHER_LISTED: [Address; 5] = [
    [0x25, 0x72, 0xe7, 0x58, 0x76, 0x17, 0x3e, 0x88, 0x92, 0xc7, 0x64, 0x37, 0xab, 0xc0, 0xdb, 0xcc, 0x41, 0xe7, 0x13, 0x97],
    [0x34, 0x7e, 0x6c, 0x73, 0x76, 0xd3, 0x3a, 0x5c, 0x6c, 0x1d, 0x0d, 0xfe, 0x60, 0x6a, 0x49, 0x02, 0xeb, 0x87, 0xcc, 0x86],
    [0x84, 0xee, 0x01, 0xf9, 0xf3, 0x72, 0xd4, 0x52, 0x9c, 0xfe, 0x9e, 0x88, 0x39, 0x41, 0xa8, 0x0a, 0x2c, 0x99, 0xb6, 0xa7],
    [0xb9, 0x31, 0x0f, 0xf6, 0xca, 0xa9, 0x8c, 0xba, 0x94, 0x42, 0xb3, 0x66, 0x38, 0x76, 0xcb, 0xab, 0xab, 0x0b, 0x5a, 0xc6],
    [0xbd, 0xca, 0xe9, 0x9d, 0xbc, 0x8f, 0xf0, 0x81, 0xdd, 0x36, 0xf3, 0x95, 0xb0, 0x56, 0x87, 0xae, 0x71, 0x0b, 0xed, 0x49],
];

#[rustfmt::skip]
const MAINNET_LISTED: [Address; 2] = [
    [0x5f, 0xd0, 0x3b, 0x40, 0xf2, 0x7b, 0xfb, 0x3b, 0xa5, 0xcd, 0xd1, 0x0b, 0xd7, 0x0f, 0x8d, 0xb3, 0x3a, 0x88, 0xa0, 0x52],
    [0xde, 0x6d, 0x9d, 0xe3, 0xe0, 0x45, 0x44, 0x5d, 0xf6, 0x68, 0x94, 0xa8, 0xef, 0x2b, 0xfd, 0xef, 0x5d, 0x49, 0x7f, 0x08],
];

pub fn listed_addresses(chain: u8) -> &'static [Address] {
    if chain == 3 {
        &MAINNET_LISTED
    } else {
        &OTHER_LISTED
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VoteError {
    /// The caller is neither a validator signer nor a listed address.
    Unauthorized,
    /// A typed value exceeded a length representable by the wire encoder.
    LengthOverflow,
    /// The selected action's handler rejected it after the round was removed.
    Action(u16),
}

impl VoteError {
    pub fn status(&self) -> Option<u16> {
        match self {
            Self::Unauthorized => Some(0x95),
            Self::LengthOverflow => None,
            Self::Action(tag) => Some(*tag),
        }
    }
}

/// The two collections at +0 and +0x20 in one candidate's vote record.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Support {
    pub validators: BTreeSet<ValidatorKey>,
    pub listed: BTreeSet<Address>,
}

/// The key of a proposal. `l` is a set in #115, so the order of its assets on
/// the wire and repeated ones do not make another proposal.
fn proposal(action: &GlobalVote<'_>) -> Result<Vec<u8>, VoteError> {
    let encoded = if let GlobalVote::l(assets) = action {
        let mut assets = assets.clone();
        assets.sort_unstable();
        assets.dedup();
        GlobalVote::l(assets).encode(ContainerMode::Map)
    } else {
        action.encode(ContainerMode::Map)
    };
    encoded.map_err(|_| VoteError::LengthOverflow)
}

impl Support {
    fn meets_quorum(&self, snapshots: &SnapshotStore, listed: &[Address], minimum: usize) -> bool {
        snapshots
            .active_epoch_has_quorum(self.validators.iter().copied())
            .unwrap_or(false)
            && listed.iter().filter(|a| self.listed.contains(*a)).count() >= minimum
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct GlobalVotes {
    // One round at +0x3d40 + 0x18. The Rust keys own a deterministic encoding
    // of each typed vote so that actions can outlive their input buffers.
    candidates: BTreeMap<Vec<u8>, Support>,
}

impl GlobalVotes {
    pub fn is_empty(&self) -> bool {
        self.candidates.is_empty()
    }

    /// Every proposal of the round in its encoded form, with its support.
    pub fn proposals(&self) -> impl Iterator<Item = (&[u8], &Support)> {
        self.candidates.iter().map(|(key, support)| (key.as_slice(), support))
    }

    /// A round from the rows of [`Self::proposals`].
    pub fn from_proposals(rows: impl IntoIterator<Item = (Vec<u8>, Support)>) -> Self {
        Self { candidates: rows.into_iter().collect() }
    }

    /// Record an admitted vote. On the first transition to quorum the entire
    /// round is removed and the result is true: the action must then run.
    pub fn select(
        &mut self,
        chain: u8,
        snapshots: &SnapshotStore,
        caller: Address,
        action: &GlobalVote<'_>,
    ) -> Result<bool, VoteError> {
        let listed = listed_addresses(chain);
        let address = listed.contains(&caller).then_some(caller);
        let validator = snapshots
            .snapshot_for_epoch(snapshots.active_epoch)
            .ok()
            .and_then(|epoch| epoch.key_for_signer(&caller));
        if validator.is_none() && address.is_none() {
            return Err(VoteError::Unauthorized);
        }
        if !self.record(action, snapshots, listed, validator, address)? {
            return Ok(false);
        }
        self.candidates.clear();
        Ok(true)
    }

    pub fn pending(&self, action: &GlobalVote<'_>) -> Result<Option<&Support>, VoteError> {
        Ok(self.candidates.get(&proposal(action)?))
    }

    fn record(
        &mut self,
        action: &GlobalVote<'_>,
        snapshots: &SnapshotStore,
        listed: &[Address],
        validator: Option<ValidatorKey>,
        address: Option<Address>,
    ) -> Result<bool, VoteError> {
        // 0x2420c90 clones the same member set and zeros the two trailing
        // words. 0x14cf4de uses the first as an inclusive threshold.
        let minimum = usize::from(!matches!(
            action,
            GlobalVote::l(_) | GlobalVote::G(_) | GlobalVote::zz(true) | GlobalVote::LL(_)
        ));
        let key = proposal(action)?;
        let mut selected = false;
        // 0x28b02b0 processes a 32-byte key before the optional address.
        // The second part sees the first part's insertion.
        for voter in validator
            .into_iter()
            .map(Voter::Key)
            .chain(address.map(Voter::Address))
        {
            if !self.candidates.contains_key(&key)
                && self
                    .candidates
                    .values()
                    .filter(|support| voter.included(support))
                    .take(2200)
                    .count()
                    == 2200
            {
                continue;
            }
            let support = self.candidates.entry(key.clone()).or_default();
            let already = selected || support.meets_quorum(snapshots, listed, minimum);
            match voter {
                Voter::Key(key) => {
                    support.validators.insert(key);
                }
                Voter::Address(address) => {
                    support.listed.insert(address);
                }
            }
            if !already && support.meets_quorum(snapshots, listed, minimum) {
                selected = true;
            }
        }
        Ok(selected)
    }
}

enum Voter {
    Key(ValidatorKey),
    Address(Address),
}

impl Voter {
    fn included(&self, support: &Support) -> bool {
        match self {
            Self::Key(k) => support.validators.contains(k),
            Self::Address(a) => support.listed.contains(a),
        }
    }
}

impl Exchange {
    /// Record an admitted global vote. Return false for pending votes. On
    /// the first transition to quorum, remove the entire round before the
    /// selected action runs. A downstream error leaves that removal intact.
    pub fn vote_global(
        &mut self,
        chain: u8,
        snapshots: &SnapshotStore,
        caller: Address,
        action: &GlobalVote<'_>,
        apply: impl FnOnce(&mut Self, &GlobalVote<'_>) -> Result<(), u16>,
    ) -> Result<bool, VoteError> {
        if !self.select_global(chain, snapshots, caller, action)? {
            return Ok(false);
        }
        apply(self, action).map_err(VoteError::Action)?;
        Ok(true)
    }

    pub(super) fn select_global(
        &mut self,
        chain: u8,
        snapshots: &SnapshotStore,
        caller: Address,
        action: &GlobalVote<'_>,
    ) -> Result<bool, VoteError> {
        self.global_votes.select(chain, snapshots, caller, action)
    }
}
