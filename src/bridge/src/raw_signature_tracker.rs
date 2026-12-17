//! Node #115 `l1/src/raw_signature_tracker.rs` vote as reached from
//! VoteEthFinalizedWithdrawal: `0x44d7df5 -> 0x3f0eb10 -> 0x368c5b0` on the
//! Bridge2 member at owner+0xb8 (`withdrawal_finalized_votes` by serializer
//! order). The source path comes from the panic `Location` at `0x6468b38`
//! (line 231, column 9) loaded at `0x368cc50`.
//!
//! This is a logical model. Native flat/tree representation changes, the
//! cloned voter sets that `0x3f0eb10` disposes of, allocation and unwinding
//! are not modeled. Evidence:
//! `research/work-items/RE-005-node115-bridge-request-mutation/finalized-vote-decision/`.

use std::collections::{BTreeMap, BTreeSet};

use crate::state::WithdrawalHandoff;
use crate::BridgeRequestKey;

/// 32-byte validator key; `0x44d7b10` passes helper bytes `[2..34]` of
/// `0x36ca5b0` behind tag byte 1.
pub type ValidatorKey = [u8; 32];

/// Value being voted on; `0x44d7b10` passes input bytes `0..32`.
pub type VotedValue = [u8; 32];

/// `cmp rax, 0x897; ja` at `0x368cc5c` on the count returned by `0x4351f60`.
pub const OUTSTANDING_VOTE_LIMIT: u64 = 0x897;

/// First result qword when no decision is produced: `lea r13, [r12 + 1]`
/// at `0x368c5ef`, stored at `0x368c5f4`, tested by `0x3f0eb10` at `0x3f0eb4c`.
pub const NO_DECISION_SENTINEL: u64 = 0x8000_0000_0000_0001;

/// One tracker value (72 native bytes in a 104-byte flat row).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct VoteEntry {
    /// Native byte `+0x20` is 0 with the value at `+0x21..+0x41`. The default
    /// built by `0x3f161e0` stores byte 1 (no decision).
    pub decided: Option<VotedValue>,
    /// Voter sets per voted value (`0x3cd29b0`/`0x3f17320`). Only the 32-byte
    /// key family is represented. The second container holds the uninhabited
    /// `hard_quorum_policy::NoVoter` (sibling packet withdrawal-no-voter), and
    /// `0x36872c0` reaches `ud2` if it yields an element.
    pub votes: BTreeMap<VotedValue, BTreeSet<ValidatorKey>>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RawSignatureTracker {
    /// Map at tracker+0x18, keyed like the outer withdrawal map (20 address
    /// bytes, then the unsigned word).
    pub entries: BTreeMap<BridgeRequestKey, VoteEntry>,
}

/// What `0x368c5b0` reads through the staking history it receives in R9.
pub trait VoteAuthority {
    /// Snapshot of the epoch at history+0x58 (`0x368c643`). `None` when that
    /// epoch is absent (the `0x9b` record at `0x368c690`), otherwise whether
    /// the 32-byte key is a member of the snapshot's key map.
    fn active_member(&self, voter: &ValidatorKey) -> Option<bool>;
    /// `0x36872c0`: `0x36c7f70(history, [history+0x58], voters)`.
    fn has_quorum(&self, voters: &BTreeSet<ValidatorKey>) -> bool;
}

/// Native paths of one `0x368c5b0` call. Every variant except `Decided`
/// leaves the result qword at [`NO_DECISION_SENTINEL`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum VoteStep {
    /// Byte `[r8]` is not 1 (`0x368c5fc`); the loop body is not entered.
    MissingVoter,
    /// `0x368c690`: no snapshot for the active epoch. No mutation.
    MissingEpoch,
    /// `0x368c8d1` (flat) or the tree descent: key absent. No mutation.
    NotMember,
    /// `0x368ca94`: the entry decided a different value. No mutation.
    ConflictsWithDecided,
    /// `0x368cc62`: a new key or value while the voter already holds more
    /// than [`OUTSTANDING_VOTE_LIMIT`] outstanding votes. No mutation.
    OutstandingLimit(u64),
    /// `0x368cea6..0x368ceda`: entry already decided; the vote is recorded.
    LateVote,
    /// `0x368ce32`: the set already had quorum before this vote, which is
    /// recorded without a decision.
    AlreadyQuorate,
    /// `0x368ce47`: recorded, quorum still not reached.
    Pending,
    /// `0x368ce4d..0x368ce6a`: false-to-true quorum crossing. The decision
    /// is stored and a clone of the voter set is returned with the value.
    Decided {
        voters: BTreeSet<ValidatorKey>,
        value: VotedValue,
    },
}

impl VoteStep {
    pub fn decision(&self) -> Option<&VotedValue> {
        match self {
            Self::Decided { value, .. } => Some(value),
            _ => None,
        }
    }

    /// The lanes of the 96-byte result that `0x3f0eb10` consumes: qword 0
    /// (sentinel test) and bytes 64..96 (value). Native qword 0 of a decision
    /// is the first word of the cloned voter-set descriptor; only its
    /// inequality with the sentinel matters, so the voter count stands in.
    /// The remaining lanes are disposal descriptors and stay zero here.
    pub fn result_image(&self) -> [u8; 96] {
        let mut image = [0u8; 96];
        match self {
            Self::Decided { voters, value } => {
                image[..8].copy_from_slice(&(voters.len() as u64).to_le_bytes());
                image[64..].copy_from_slice(value);
            }
            _ => image[..8].copy_from_slice(&NO_DECISION_SENTINEL.to_le_bytes()),
        }
        image
    }
}

impl RawSignatureTracker {
    /// `0x4351f60` with the voter captured at iterator +0x48: per entry, the
    /// number of voted values whose set holds `voter`, skipping the decided
    /// value (`0x435203c..0x43521f8`). Entries add with saturation
    /// (`0x435236a..0x435237b`).
    pub fn outstanding_votes(&self, voter: &ValidatorKey) -> u64 {
        self.entries.values().fold(0u64, |total, entry| {
            let held = entry
                .votes
                .iter()
                .filter(|(value, set)| {
                    entry.decided.as_ref() != Some(*value) && set.contains(voter)
                })
                .count() as u64;
            total.saturating_add(held)
        })
    }

    /// `0x368c5b0` for one optional voter. The collection of at most ten
    /// items after the loop (`0x368d1a7..0x368d2ab`, only when twice the map
    /// length exceeds 0x898) is freed without being read and is not modeled.
    pub fn vote(
        &mut self,
        key: &BridgeRequestKey,
        value: VotedValue,
        voter: Option<ValidatorKey>,
        authority: &impl VoteAuthority,
    ) -> VoteStep {
        let Some(voter) = voter else {
            return VoteStep::MissingVoter;
        };
        match authority.active_member(&voter) {
            None => return VoteStep::MissingEpoch,
            Some(false) => return VoteStep::NotMember,
            Some(true) => {}
        }
        let known = match self.entries.get(key) {
            Some(entry) => {
                if entry.decided.is_some_and(|decided| decided != value) {
                    return VoteStep::ConflictsWithDecided;
                }
                entry.votes.contains_key(&value)
            }
            None => false,
        };
        if !known {
            let held = self.outstanding_votes(&voter);
            if held > OUTSTANDING_VOTE_LIMIT {
                return VoteStep::OutstandingLimit(held);
            }
        }
        let entry = self.entries.entry(key.clone()).or_default();
        let set = entry.votes.entry(value).or_default();
        if entry.decided.is_some() {
            set.insert(voter);
            return VoteStep::LateVote;
        }
        let before = authority.has_quorum(set);
        set.insert(voter);
        if before {
            return VoteStep::AlreadyQuorate;
        }
        if !authority.has_quorum(set) {
            return VoteStep::Pending;
        }
        entry.decided = Some(value);
        VoteStep::Decided {
            voters: set.clone(),
            value,
        }
    }
}

impl WithdrawalHandoff {
    /// The `0x44d7df5` call with the logical tracker at owner+0xb8. The
    /// handoff's tag byte selects the voter, its prefix is the voted value.
    /// On a decision `remove_request` stands for the owner+0x80 call
    /// (`0x44d7e54`), the tracker row is removed (owner+0xb8, `0x44d7ea4`) and
    /// `record_finished` stands for the owner+0x1a0 call (`0x44d7edd`), in
    /// that order. The returned step is what `0x368c5b0` decided.
    pub fn vote_and_finish(
        self,
        tracker: &mut RawSignatureTracker,
        authority: &impl VoteAuthority,
        remove_request: impl FnOnce(&BridgeRequestKey),
        record_finished: impl FnOnce(&BridgeRequestKey),
        output: &mut [u8; 112],
    ) -> VoteStep {
        let voter = (self.tagged_lookup[0] == 1).then(|| {
            let mut key = [0u8; 32];
            key.copy_from_slice(&self.tagged_lookup[1..]);
            key
        });
        let step = tracker.vote(&self.key, self.prefix, voter, authority);
        self.finish(
            &step.result_image(),
            |key| {
                remove_request(key);
                tracker.entries.remove(key);
                record_finished(key);
            },
            output,
        );
        step
    }
}
