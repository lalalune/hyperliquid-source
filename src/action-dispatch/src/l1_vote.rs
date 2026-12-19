//! Node #115 arm 21 (`validator_l1_vote`): the entry checks of 0x285c300
//! (timed and recording copies 0x50a4f80 and 0x50a53b0) before the vote
//! reaches its handler 0x2bef7b0.
//!
//! The payload is `ValidatorL1VoteAction` at action +8. Variants 0..=6 are
//! D, Q, C, P, G, O, E. O is the dataful variant: its first word is at most
//! 0x800000000000000c (or the unused niche 0x8000000000000012); the others
//! carry the niche word 0x800000000000000d + variant. Evidence:
//! research/work-items/RE-010-node115-validator-l1-vote-behaviour.
use crate::selection::{load, ActionView, DispatchError};
use action_wire::Address;
use std::collections::{BTreeMap, BTreeSet};

/// Tag word of variant 0 (`D`); 0x285c314 + 0x1a.
pub const NICHE_BASE: u64 = 0x8000_0000_0000_000d;
/// D, P and G: a text above 100 bytes gives 0x158 (0x285c374, 0x285c407).
pub const LONG_TEXT_LIMIT: u64 = 100;
/// D, P and G: a text of 21..=100 bytes gives 0x155 (0x285c37e, 0x285c538).
pub const TEXT_LIMIT: u64 = 20;
/// C: the token name check 0x4308890 (slot 0x64e4e58) returns 0xfb.
pub const TOKEN_NAME_ERROR: u16 = 0xfb;

/// Variant index of the vote whose first word is `word` (the switch at
/// 0x285c321..0x285c346).
pub fn variant(word: u64) -> u8 {
    match word.wrapping_sub(NICHE_BASE) {
        index @ (0..=4 | 6) => index as u8,
        _ => 5,
    }
}

/// 0x4308890: one to six bytes, A..=Z, except that the last byte may also be
/// a digit when the name has at least two bytes.
pub fn token_name_valid(name: &[u8]) -> bool {
    let Some((last, head)) = name.split_last() else {
        return false;
    };
    name.len() <= 6
        && head.iter().all(u8::is_ascii_uppercase)
        && (last.is_ascii_uppercase() || !head.is_empty() && last.is_ascii_digit())
}

/// The entry's own outcomes for a vote at `action.bytes[8..]`. `Ok` means the
/// vote is passed on (strings cloned, Q and E copied, O converted by
/// 0x2938c20, which has no failure exit in the entry).
pub(crate) fn check_entry(action: &ActionView<'_>) -> Result<(), DispatchError> {
    match variant(load(action.bytes, 8, 8)?) {
        0 | 3 | 4 => {
            let length = load(action.bytes, 0x20, 8)?;
            if length > LONG_TEXT_LIMIT {
                return Err(DispatchError::Rejected(0x158));
            }
            if length > TEXT_LIMIT {
                return Err(DispatchError::Rejected(0x155));
            }
            action.detached_string(0x10, length, TEXT_LIMIT)?;
            Ok(())
        }
        2 => {
            let length = load(action.bytes, 0x20, 8)?;
            // The name check runs before any length check; it reads the bytes only
            // for one to six of them.
            let name = if (1..=6).contains(&length) {
                action.detached_string(0x10, length, 6)?
            } else {
                &[]
            };
            if token_name_valid(name) {
                Ok(())
            } else {
                Err(DispatchError::Rejected(TOKEN_NAME_ERROR))
            }
        }
        _ => Ok(()),
    }
}

/// The account a vote is recorded under by the handler 0x2bef7b0 (timed
/// 0x54cbc70, recording 0x54cc2e0). Only a vote whose first word is below
/// `NICHE_BASE` (the dataful variant O) is looked up (0x2bef7dd): slot
/// 0x64e4f18 (0x3c3d240) scans the staking state at exchange +0xd88 for the
/// first validator whose signer is `user` and, if one exists, the vote is
/// recorded under that validator (cmovne at 0x2bef802). Every other variant,
/// including the unused niche word of O, is recorded under `user`.
/// `validator_signers` maps validator to signer in key order, as in
/// `HandlerContext::validator_signers`. 0x3c3d240 returns the first match in
/// storage order (compact rows from the deque head, B-tree through 0x37c8560),
/// which is key order for every sorted L1Map state
/// (RE-010-node115-signer-lookup-order, 60 interpreted rows).
pub fn voter(word: u64, user: Address, validator_signers: &BTreeMap<Address, Address>) -> Address {
    if word >= NICHE_BASE {
        return user;
    }
    validator_signers
        .iter()
        .find_map(|(&validator, &signer)| (signer == user).then_some(validator))
        .unwrap_or(user)
}

/// The handler 0x2bef7b0 after the entry checks. A clone of the vote goes to
/// the tracker (slot 0x64e79a0, 0x3691520, with the exchange tracker at
/// +0x4058, the mode byte +0xb9a, the time at +0x60 and the staking state at
/// +0xd88) under `voter`. A tracker error is the reply. A success word with
/// any byte other than 1 is `Ok(false)` and nothing is applied. Byte 1 applies
/// a second clone of the vote (0x2913750): its error is the reply, otherwise
/// `Ok(true)` (0x2befd6d). The entry wraps `Ok(b)` as tag 0x0a with byte `b`.
/// The input vote is dropped exactly once on every path (0x2ca1930).
pub fn handle<V: Clone, E>(
    word: u64,
    user: Address,
    validator_signers: &BTreeMap<Address, Address>,
    vote: &V,
    record: impl FnOnce(Address, V) -> Result<u8, E>,
    apply: impl FnOnce(V) -> Result<(), E>,
) -> Result<bool, E> {
    let voter = voter(word, user, validator_signers);
    if record(voter, vote.clone())? != 1 {
        return Ok(false);
    }
    apply(vote.clone())?;
    Ok(true)
}

/// Reply word of the tracker 0x3691520 when the voter is not an active
/// validator or the tracker is disabled (0x3691551, 0x3691643, 0x3691c1d).
pub const TRACKER_NOT_ADMITTED: u16 = 0x98;
/// Reply word of the tracker when too many tracked entries already hold
/// the voter (0x3691860).
pub const TRACKER_VOTER_LIMIT: u16 = 0x38;
/// At most this many tracked entries may already hold the voter
/// (`cmp $0x3e7` at 0x3691859, `jbe`).
pub const TRACKER_VOTER_ENTRIES_MAX: usize = 999;

/// The admission prefix of the tracker 0x3691520 (0x3691520..0x369189f),
/// before the vote is recorded. A zero byte at staking +0x35c
/// (`skip_validator_check == false`) requires the voter in the validator
/// set at staking +0x2d8; the tracker byte at +0x40 must be nonzero; and
/// `entries_with_voter`, the number of tracked entries whose voter query
/// 0x3f0ed80 holds the voter (every entry is queried), must not exceed
/// `TRACKER_VOTER_ENTRIES_MAX`. On an error only the reply word is written
/// and the vote clone is dropped (0x36dfda0). Evidence:
/// research/work-items/RE-010-node115-vote-tracker-admission.
pub fn tracker_admission(
    skip_validator_check: bool,
    validators: &BTreeSet<Address>,
    enabled: bool,
    voter: &Address,
    entries_with_voter: usize,
) -> Result<(), DispatchError> {
    if !skip_validator_check && !validators.contains(voter) || !enabled {
        return Err(DispatchError::Rejected(TRACKER_NOT_ADMITTED));
    }
    if entries_with_voter > TRACKER_VOTER_ENTRIES_MAX {
        return Err(DispatchError::Rejected(TRACKER_VOTER_LIMIT));
    }
    Ok(())
}
