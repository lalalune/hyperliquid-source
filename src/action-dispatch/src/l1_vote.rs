//! Node #115 arm 21 (`validator_l1_vote`): the entry checks of 0x285c300
//! (timed and recording copies 0x50a4f80 and 0x50a53b0) before the vote
//! reaches its handler 0x2bef7b0.
//!
//! The payload is `ValidatorL1VoteAction` at action +8. Variants 0..=6 are
//! D, Q, C, P, G, O, E. O is the dataful variant: its first word is at most
//! 0x800000000000000c (or the unused niche 0x8000000000000012); the others
//! carry the niche word 0x800000000000000d + variant. Evidence:
//! research/work-items/RE-010-node115-validator-l1-vote-behaviour.
use crate::l1_vote_recheck::expired;
use crate::selection::{load, ActionView, DispatchError};
use action_wire::Address;
use node115_staking::{ActiveValidatorStake, DelegationState, ValidatorLifecycleState};
use serde::{Deserialize, Serialize};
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
/// 0x3f0ed80 holds the voter (every entry is queried; see the function of
/// that name), must not exceed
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

/// Reply word of the profile lookup 0x3c3f5a0 (slot 0x64e4f48) when the voter
/// has no validator profile at staking +0xd0; the tracker returns it as is.
pub const TRACKER_NO_PROFILE: u16 = 0x95;
/// Name given to the raw signature tracker of a new entry (0x79d37c, 15 bytes).
pub const TRACKER_NAME: &str = "l1_vote_tracker";
/// A new entry expires this long after the vote time (f64 at 0x4592f0).
pub const TRACKER_EXPIRY_SECS: i64 = 604_800;
/// Fractions of the dataful variant O by its inner kind (f64 table at
/// 0x79dcf8). A first word below i64::MIN (O's own dataful kind) uses entry 8.
pub const O_KIND_FRACTIONS: [f64; 13] = [
    0.05, 0.05, 0.05, 0.05, 0.2, 0.2, 0.2, 0.05, 0.05, 0.05, 0.05, 0.2, 0.2,
];

/// Quorum fraction stored in a new entry (0x369189f..0x36918d3): 2/3 (f64 at
/// 0x4591c0) for D, Q, C, P, G and E; the O table otherwise.
pub fn quorum_fraction(word: u64) -> f64 {
    if word >= NICHE_BASE {
        2.0 / 3.0
    } else if word >= 1 << 63 {
        O_KIND_FRACTIONS[(word ^ 1 << 63) as usize]
    } else {
        O_KIND_FRACTIONS[8]
    }
}

/// A chrono `NaiveDateTime` as days from the common era (0001-01-01 is day 1),
/// seconds of the day and nanoseconds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TrackerTime {
    pub days: i64,
    pub secs: u32,
    pub nanos: u32,
}

/// chrono 0.4.38 `NaiveDateTime::MAX` (262142-12-31T23:59:59.999999999), the
/// constant at 0x4679d0.
pub const TRACKER_TIME_MAX: TrackerTime = TrackerTime {
    days: 95_745_399,
    secs: 86_399,
    nanos: 999_999_999,
};

/// Expiry of a new entry (0x3691c4e..0x3691d85): the vote time plus
/// `TRACKER_EXPIRY_SECS`, or `TRACKER_TIME_MAX` when the sum is not a valid
/// date. Leap-second times (nanos above 999,999,999) are not covered.
pub fn tracker_expiry(time: TrackerTime) -> TrackerTime {
    later(time, TRACKER_EXPIRY_SECS)
}

/// `time` plus whole days given in seconds, saturating at `TRACKER_TIME_MAX`.
fn later(time: TrackerTime, secs: i64) -> TrackerTime {
    let days = time.days + secs / 86_400;
    if days > TRACKER_TIME_MAX.days {
        TRACKER_TIME_MAX
    } else {
        TrackerTime { days, ..time }
    }
}

/// An undecided vote stays this long after its expiry (f64 at 0x459ac0).
pub const TRACKER_PRUNE_SECS: i64 = 86_400;

/// Whether the tracker drops `vote` at `now` (0x4550620 / 0x3877970): a
/// finished one after its expiry, and another one from `TRACKER_PRUNE_SECS`
/// after that. Evidence: research/work-items/RE-010-node115-l1-vote-block.
pub fn prunable(vote: &TrackedVote, now: TrackerTime) -> bool {
    expired(now, vote.expires)
        && (vote.finished || !expired(later(vote.expires, TRACKER_PRUNE_SECS), now))
}

/// One tracked vote: the 0x80-byte value of the tracker map. Of the raw
/// signature tracker at +0 (name `TRACKER_NAME`), `signer_fraction` is its f64
/// at +0x38 (the tracker's f64 at +0x30 when the entry was created) and `round`
/// its round map at +0x18 (see `VoteRound`); the tracker's f64 at +0x38 (value
/// +0x40) is not read by the vote path and not modelled. `weights` is the map
/// of the 0x4224130 struct at +0x48 whose f64 at +0x20 (+0x68) is replaced by
/// `fraction`; `expires` is at +0x70 and `finished` at +0x7c.
#[derive(Clone, Debug, PartialEq)]
pub struct TrackedVote {
    pub weights: BTreeMap<Address, u64>,
    pub fraction: f64,
    pub expires: TrackerTime,
    pub finished: bool,
    pub signer_fraction: f64,
    pub round: Option<VoteRound>,
}

/// The recording part of the tracker 0x3691520 (0x369189f..0x36920b4), after
/// `tracker_admission`. The vote is looked up by its key (0x3cc87b0).
///
/// - Tracked already: the voter must be a key of the entry's `weights`, else
///   0x98. The active map and the profile lookup are not consulted.
/// - New: the active-signer map (slot 0x64e8d08) is built first, then the
///   voter's current signer is read from its profile (slot 0x64e4f48; none gives
///   `TRACKER_NO_PROFILE`), and the signer must be a key of the active map,
///   else 0x98. Otherwise an entry with the weights of slot 0x64e8d10,
///   `quorum_fraction(word)`, `tracker_expiry(time)` and `finished == false`
///   is inserted.
///
/// A new entry starts with `signer_fraction` (the tracker's f64 at +0x30) and
/// no round (0x3f0e380).
///
/// Then the vote is added (0x3f0e460: `add`) and its answer is returned (reply
/// 0x1a2 with that byte); a true answer sets `finished`, a false one leaves it.
#[allow(clippy::too_many_arguments)]
pub fn tracker_record<K: Ord>(
    tracked: &mut BTreeMap<K, TrackedVote>,
    key: K,
    word: u64,
    voter: &Address,
    time: TrackerTime,
    signer_fraction: f64,
    active_signers: impl FnOnce() -> BTreeSet<Address>,
    signer_of: impl FnOnce(&Address) -> Option<Address>,
    weights: impl FnOnce() -> BTreeMap<Address, u64>,
    add: impl FnOnce(&mut TrackedVote, &Address) -> bool,
) -> Result<bool, DispatchError> {
    use std::collections::btree_map::Entry;
    let entry = match tracked.entry(key) {
        Entry::Occupied(occupied) => {
            let entry = occupied.into_mut();
            if !entry.weights.contains_key(voter) {
                return Err(DispatchError::Rejected(TRACKER_NOT_ADMITTED));
            }
            entry
        }
        Entry::Vacant(vacant) => {
            let active = active_signers();
            let signer =
                signer_of(voter).ok_or(DispatchError::Rejected(TRACKER_NO_PROFILE))?;
            if !active.contains(&signer) {
                return Err(DispatchError::Rejected(TRACKER_NOT_ADMITTED));
            }
            vacant.insert(TrackedVote {
                weights: weights(),
                fraction: quorum_fraction(word),
                expires: tracker_expiry(time),
                finished: false,
                signer_fraction,
                round: None,
            })
        }
    };
    let reached = add(entry, voter);
    if reached {
        entry.finished = true;
    }
    Ok(reached)
}

/// The stake test 0x430a340 (slot 0x64e8ce8) the vote add 0x3f0e460 uses
/// through 0x3686fc0, on a tracked vote's `weights` and `fraction`. `voted` is
/// the checked sum of the weights of the voters found in `weights` (absent
/// voters add nothing; 0x4351890), `total` the checked sum of all weights. An
/// overflow of either sum gives false; otherwise the test is
/// `voted as f64 > total as f64 * fraction` (`ucomisd`, `seta` at 0x430a569),
/// so a NaN fraction gives false. Evidence:
/// research/work-items/RE-010-node115-vote-quorum-weight.
pub fn quorum_reached(
    weights: &BTreeMap<Address, u64>,
    fraction: f64,
    voters: &BTreeSet<Address>,
) -> bool {
    let voted = voters
        .iter()
        .filter_map(|voter| weights.get(voter))
        .try_fold(0u64, |sum, weight| sum.checked_add(*weight));
    let total = weights
        .values()
        .try_fold(0u64, |sum, weight| sum.checked_add(*weight));
    match (voted, total) {
        (Some(voted), Some(total)) => voted as f64 > total as f64 * fraction,
        _ => false,
    }
}

/// The one round of signatures the raw signature tracker of a tracked vote
/// (value +0x00, "l1_vote_tracker") holds for the l1 vote tracker. In node #115
/// both of its L1Maps (round map at +0x18 with 0x28-byte rounds, record deque
/// in each round with 0x40-byte records) are searched without a key compare
/// (0x3ccc050 / 0x3ccdcb0), so there is at most one round with one record.
/// `pending` is the round byte +0x20 (set when the round is created,
/// 0x3f184e6); `validators` and `signers` are the record sets at +0x00 and
/// +0x20. Evidence: research/work-items/RE-010-node115-vote-add-quorum.
#[derive(Clone, Debug, PartialEq)]
pub struct VoteRound {
    pub pending: bool,
    pub validators: BTreeSet<Address>,
    pub signers: BTreeSet<Address>,
}

/// The second test 0x41f7c40 of 0x3686fc0. A `fraction` equal to 0.0 (also
/// -0.0) passes. Otherwise the voters found in `signer_set` (the staking
/// BTreeSet at +0x30) are counted and the test is
/// `count as f64 > signer_set.len() as f64 * fraction` (`seta` at 0x41f7ff7),
/// so NaN fails and an empty set fails for any non-zero fraction.
pub fn signer_share_reached(
    fraction: f64,
    signer_set: &BTreeSet<Address>,
    voters: &BTreeSet<Address>,
) -> bool {
    if fraction == 0.0 {
        return true;
    }
    let count = voters
        .iter()
        .filter(|voter| signer_set.contains(*voter))
        .count();
    count as f64 > signer_set.len() as f64 * fraction
}

/// 0x3686fc0: `quorum_reached` on the validators of the round, then (only if
/// that holds, 0x3687126) `signer_share_reached` on its signers with the raw
/// tracker f64 at value +0x38.
pub fn round_quorum(
    weights: &BTreeMap<Address, u64>,
    fraction: f64,
    signer_fraction: f64,
    signer_set: &BTreeSet<Address>,
    round: &VoteRound,
) -> bool {
    quorum_reached(weights, fraction, &round.validators)
        && signer_share_reached(signer_fraction, signer_set, &round.signers)
}

/// The vote add 0x3f0e460 / 0x368eeb0 as the tracker 0x3691520 calls it (the
/// voter in both slots of the signer pair). The voter is recorded as a
/// validator if it is a key of `weights`, then as a signer if it is in
/// `signer_set`; each admitted slot creates the round (pending) if there is
/// none. Around each insert the round is tested: if it was not pending, or
/// `round_quorum` already held before the insert, nothing fires; if it fails
/// before and holds after, the round stops pending and the add answers true.
/// The 2,199 limit at 0x368f4aa counts pending records that already hold the
/// voter and is evaluated only when the round has no record, so it never
/// refuses a vote here.
pub fn add_vote(
    round: &mut Option<VoteRound>,
    weights: &BTreeMap<Address, u64>,
    fraction: f64,
    signer_fraction: f64,
    signer_set: &BTreeSet<Address>,
    voter: &Address,
) -> bool {
    let mut fired = false;
    for as_validator in [true, false] {
        let admitted = if as_validator {
            weights.contains_key(voter)
        } else {
            signer_set.contains(voter)
        };
        if !admitted {
            continue;
        }
        let current = round.get_or_insert_with(|| VoteRound {
            pending: true,
            validators: BTreeSet::new(),
            signers: BTreeSet::new(),
        });
        let before = !current.pending
            || round_quorum(weights, fraction, signer_fraction, signer_set, current);
        if as_validator {
            current.validators.insert(*voter);
        } else {
            current.signers.insert(*voter);
        }
        if !before && round_quorum(weights, fraction, signer_fraction, signer_set, current) {
            current.pending = false;
            fired = true;
        }
    }
    fired
}

/// The per-entry voter query 0x3f0ed80 (1,376 B) of the tracker's admission
/// prefix, on a tracked vote's round. The pair is (validator, signer), each an
/// `Option<Address>` (tag byte 1 = `Some`, address at +1; the second at
/// +0x15). It looks only at the round map at value +0x18 and the record deque
/// of that round (both unit-keyed: the last row of a compact deque, the first
/// value of a B-tree root), never at the pending byte. A `Some` validator is
/// searched in the record's validator set (+0x00; compact rows through
/// 0x4555910, or a B-tree); on a miss a `Some` signer is searched in the signer
/// set (+0x20). No round or no record gives false. Evidence:
/// research/work-items/RE-010-node115-vote-tracker-voter-query.
pub fn round_holds(
    round: Option<&VoteRound>,
    validator: Option<&Address>,
    signer: Option<&Address>,
) -> bool {
    round.is_some_and(|round| {
        validator.is_some_and(|validator| round.validators.contains(validator))
            || signer.is_some_and(|signer| round.signers.contains(signer))
    })
}

/// The count `tracker_admission` compares with `TRACKER_VOTER_ENTRIES_MAX`:
/// the tracker passes (Some(voter), Some(voter)) to `round_holds` for every
/// tracked entry (0x3691815..0x3691834), so an entry counts when the voter is
/// in its round as a validator or as a signer, whether the round is still
/// pending, the entry finished or expired.
pub fn entries_with_voter<K>(tracked: &BTreeMap<K, TrackedVote>, voter: &Address) -> usize {
    tracked
        .values()
        .filter(|entry| round_holds(entry.round.as_ref(), Some(voter), Some(voter)))
        .count()
}

/// The weights builder 0x4224130 (slot 0x64e8d10) the tracker calls for a new
/// entry. It builds the active-signer map again (slot 0x64e8d08, here
/// `active_signers`, its keys) and keeps, in key order, every owner of the
/// current-stake map at staking +0x10 whose profile signer (0x3c3f5a0 through
/// the predicate 0x42302d0) is a key of that map, with its current stake (the
/// second word of the value, 0x3dacaad / 0x3dacc83). An owner without a profile
/// is left out; the stake itself is not tested (zero is kept). The result is a
/// ring for at most `TRACKER_WEIGHTS_RING_MAX` rows and a B-tree above
/// (0x3cc5980, `cmp $0x40` at 0x3cc59be); both iterate in key order. Evidence:
/// research/work-items/RE-010-node115-vote-tracker-weights.
pub fn tracker_weights(
    stakes: &BTreeMap<Address, ActiveValidatorStake>,
    active_signers: &BTreeSet<Address>,
    signer_of: impl Fn(&Address) -> Option<Address>,
) -> BTreeMap<Address, u64> {
    stakes
        .iter()
        .filter(|(owner, _)| signer_of(owner).is_some_and(|signer| active_signers.contains(&signer)))
        .map(|(owner, stake)| (*owner, stake.current_stake))
        .collect()
}

/// Largest weights map 0x3cc5980 keeps in ring form.
pub const TRACKER_WEIGHTS_RING_MAX: usize = 64;

/// The staking state the tracker 0x3691520 reads for a vote: the current-stake
/// map at +0x10, the address set at +0x30 (the add's signer set), and the
/// profile signer of an address (profiles at +0xd0, slot 0x64e4f48).
pub struct TrackerStaking<'a, F: Fn(&Address) -> Option<Address>> {
    pub stakes: &'a BTreeMap<Address, ActiveValidatorStake>,
    pub signer_set: &'a BTreeSet<Address>,
    pub signer_of: F,
}

/// The recording path of the tracker 0x3691520 with its callees wired in:
/// `tracker_record` with the weights of `tracker_weights` and the add
/// `add_vote` on the entry's own round, weights, fraction and signer fraction.
/// `active_signers` stands for the map builder 0x4224b30 (slot 0x64e8d08); it
/// is evaluated once by the tracker and once more by 0x4224130 for a new
/// entry. The weights are a snapshot taken when the entry is created: later
/// stake, profile or active-map changes do not reach an existing entry.
/// Evidence: research/work-items/RE-010-node115-vote-tracker-weights.
#[allow(clippy::too_many_arguments)]
pub fn tracker_vote<K: Ord, F: Fn(&Address) -> Option<Address>>(
    tracked: &mut BTreeMap<K, TrackedVote>,
    key: K,
    word: u64,
    voter: &Address,
    time: TrackerTime,
    signer_fraction: f64,
    staking: &TrackerStaking<'_, F>,
    active_signers: impl Fn() -> BTreeSet<Address>,
) -> Result<bool, DispatchError> {
    tracker_record(
        tracked,
        key,
        word,
        voter,
        time,
        signer_fraction,
        &active_signers,
        |voter| (staking.signer_of)(voter),
        || tracker_weights(staking.stakes, &active_signers(), &staking.signer_of),
        |entry, voter| {
            add_vote(
                &mut entry.round,
                &entry.weights,
                entry.fraction,
                entry.signer_fraction,
                staking.signer_set,
                voter,
            )
        },
    )
}

/// The active-signer map builder 0x4224b30 (slot 0x64e8d08) as the tracker
/// calls it, at 0x369196d and inside 0x4224130 (0x4224150): with (staking,
/// chain, staking), so the staking state is its own stake-history row. The row
/// cap is the live one at staking +0x00 (tag byte, value +0x08; `live_limit`),
/// the stakes are the live map at +0x10 (`delegations.active_stakes`), and the
/// protected keys are the chain's (0x46f3fc0 through slot 0x64e5be8, or the
/// OnceLock at 0x64fdb90 for chain 3; here `state.protected_validators`). The
/// tracker only tests keys, so this is the key set of node115-staking's
/// `select_epoch_owners` followed by `signer_weights`: a selected owner's
/// profile signer (the owner itself without a record, as for protected keys
/// without one), whatever its scaled weight, zero included. Evidence:
/// research/work-items/RE-010-node115-vote-tracker-live-signers.
pub fn live_active_signers(
    state: &ValidatorLifecycleState,
    delegations: &DelegationState,
    live_limit: Option<usize>,
) -> BTreeSet<Address> {
    let selected = state.select_epoch_owners(&delegations.active_stakes, live_limit, delegations);
    state.signer_weights(&selected).into_keys().collect()
}

/// `tracker_vote` on a live staking state: the stakes at +0x10, the profile
/// signers of the validator records at +0xd0 and `live_active_signers` for the
/// active-signer map. An owner that was not selected (row cap, self-delegation
/// minimum) still gets a weight and may open a new entry when its profile
/// signer is the signer of a selected owner or a protected key without a
/// record. Evidence: research/work-items/RE-010-node115-vote-tracker-live-signers.
#[allow(clippy::too_many_arguments)]
pub fn tracker_vote_live<K: Ord>(
    tracked: &mut BTreeMap<K, TrackedVote>,
    key: K,
    word: u64,
    voter: &Address,
    time: TrackerTime,
    signer_fraction: f64,
    state: &ValidatorLifecycleState,
    delegations: &DelegationState,
    live_limit: Option<usize>,
    signer_set: &BTreeSet<Address>,
) -> Result<bool, DispatchError> {
    let staking = TrackerStaking {
        stakes: &delegations.active_stakes,
        signer_set,
        signer_of: |owner: &Address| state.validators.get(owner).map(|v| v.profile.signer),
    };
    tracker_vote(
        tracked,
        key,
        word,
        voter,
        time,
        signer_fraction,
        &staking,
        || live_active_signers(state, delegations, live_limit),
    )
}

/// The staking state at exchange +0xd88 as the handler 0x2bef7b0 and the
/// tracker 0x3691520 read it: the validator records (+0xd0, their profile
/// signers) and the chain's protected keys in `state`, the live stakes (+0x10)
/// in `delegations`, the live row cap (+0x00 / +0x08), the address set at
/// +0x30, the validator set at +0x2d8 and the admission bypass byte +0x35c.
#[derive(Clone, Debug, Default)]
pub struct VoteStaking {
    pub state: ValidatorLifecycleState,
    pub delegations: DelegationState,
    pub live_limit: Option<usize>,
    pub signer_set: BTreeSet<Address>,
    pub validators: BTreeSet<Address>,
    pub skip_validator_check: bool,
}

impl VoteStaking {
    /// Validator to profile signer, in key order (the map `voter` searches).
    pub fn validator_signers(&self) -> BTreeMap<Address, Address> {
        self.state
            .validators
            .iter()
            .map(|(owner, record)| (*owner, record.profile.signer))
            .collect()
    }
}

/// The l1 vote tracker at exchange +0x4058: the tracked-vote map at +0, the
/// signer fraction a new entry starts with (f64 at +0x30) and the enabled byte
/// at +0x40.
#[derive(Clone, Debug, PartialEq)]
pub struct VoteTracker<K: Ord> {
    pub tracked: BTreeMap<K, TrackedVote>,
    pub signer_fraction: f64,
    pub enabled: bool,
}

impl<K: Ord> Default for VoteTracker<K> {
    fn default() -> Self {
        Self {
            tracked: BTreeMap::new(),
            signer_fraction: 0.0,
            enabled: false,
        }
    }
}

impl<K: Ord> VoteTracker<K> {
    /// `validator_l1_vote_tracker_prune_expired` (0x3cea030), which the first
    /// block of each period of the guard at +0x20 runs.
    pub fn prune(&mut self, now: TrackerTime) {
        self.tracked.retain(|_, vote| !prunable(vote, now));
    }

    /// The whole tracker 0x3691520: `tracker_admission` with
    /// `entries_with_voter` (0x3691520..0x369189f), then `tracker_vote_live`
    /// (from 0x369189f). An admission error leaves the map unchanged.
    pub fn vote(
        &mut self,
        key: K,
        word: u64,
        voter: &Address,
        time: TrackerTime,
        staking: &VoteStaking,
    ) -> Result<bool, DispatchError> {
        tracker_admission(
            staking.skip_validator_check,
            &staking.validators,
            self.enabled,
            voter,
            entries_with_voter(&self.tracked, voter),
        )?;
        tracker_vote_live(
            &mut self.tracked,
            key,
            word,
            voter,
            time,
            self.signer_fraction,
            &staking.state,
            &staking.delegations,
            staking.live_limit,
            &staking.signer_set,
        )
    }
}

/// What arm 21 reads besides the action: the tracker (exchange +0x4058), the
/// staking state (+0xd88) and the exchange time (+0x60). The tracker is
/// written through a shared `HandlerContext`, hence the cell.
pub struct VoteContext {
    pub tracker: std::cell::RefCell<VoteTracker<VoteKey>>,
    pub staking: VoteStaking,
    pub time: TrackerTime,
}

fn address_at(bytes: &[u8], offset: usize) -> Result<Address, DispatchError> {
    bytes
        .get(offset..offset + 20)
        .and_then(|b| b.try_into().ok())
        .ok_or(DispatchError::Truncated)
}

/// The tracker key of the vote at `action.bytes[8..]` after `check_entry`
/// passed (vote offsets + 8; the entry clones texts and copies Q and E
/// verbatim). The text is the detached string at action +0x10 with its length
/// at +0x20. `None` for O: its converted payload (0x2938c20) is not built
/// from the action view.
pub fn vote_key(action: &ActionView<'_>) -> Result<Option<VoteKey>, DispatchError> {
    let text = || -> Result<VoteText, DispatchError> {
        let length = load(action.bytes, 0x20, 8)?;
        Ok(action.detached_string(0x10, length, length)?.to_vec())
    };
    let flag = |offset| Ok::<bool, DispatchError>(load(action.bytes, offset, 1)? != 0);
    Ok(Some(match variant(load(action.bytes, 8, 8)?) {
        0 => VoteKey::D(text()?),
        1 => VoteKey::Q(address_at(action.bytes, 0x11)?, flag(0x10)?),
        2 => VoteKey::C(text()?, address_at(action.bytes, 0x28)?),
        3 => VoteKey::P(text()?, flag(0x28)?),
        4 => VoteKey::G(text()?, flag(0x28)?),
        6 => VoteKey::E {
            token: load(action.bytes, 0x10, 8)?,
            technical_staker: address_at(action.bytes, 0x18)?,
            treasury_staker: address_at(action.bytes, 0x2c)?,
            treasury_evm_address: address_at(action.bytes, 0x40)?,
            evm_rebalance_contract: address_at(action.bytes, 0x54)?,
        },
        _ => return Ok(None),
    }))
}

/// Arm 21 after `check_entry`, through the tracker: the handler 0x2bef7b0
/// records the vote under `voter(word, user, ..)` with the whole tracker.
/// `Pending` is the reply tag 0x0a with byte 0 (nothing applied). `Fired`
/// carries the vote for the apply step 0x2913750, which runs next (exchange
/// `apply_l1_vote`). `Ok(None)` is an O vote, not recorded here.
pub(crate) fn record_action(
    action: &ActionView<'_>,
    user: Address,
    context: &VoteContext,
) -> Result<Option<Recorded>, DispatchError> {
    let Some(key) = vote_key(action)? else {
        return Ok(None);
    };
    let word = load(action.bytes, 8, 8)?;
    let voter = voter(word, user, &context.staking.validator_signers());
    let fired = context.tracker.borrow_mut().vote(
        key.clone(),
        word,
        &voter,
        context.time,
        &context.staking,
    )?;
    Ok(Some(if fired {
        Recorded::Fired(key)
    } else {
        Recorded::Pending
    }))
}

/// Result of `record_action`.
pub(crate) enum Recorded {
    Pending,
    Fired(VoteKey),
}

/// A text field of a vote (Rust `String` in node #115; compared bytewise, then
/// by length).
pub type VoteText = Vec<u8>;

/// The key of the l1 vote tracker map: the whole vote, ordered as the key
/// compare 0x452b0a0 orders it (the compact-row search 0x4555d80 and the
/// B-tree search 0x35bfc20 use that order). It is the declaration order of
/// `ValidatorL1VoteAction` (D, Q, C, P, G, O, E), then each variant's fields
/// in declaration order: so two votes share a tracked entry only when every
/// field is equal (a P and a G vote with the same text and flag, or two P
/// votes that differ only in the flag, are separate entries). Evidence:
/// research/work-items/RE-010-node115-vote-key-order (5,184 interpreted pairs).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum VoteKey {
    /// Text at +0x10 / +0x18.
    D(VoteText),
    /// User at +9 (compared first), flag at +8.
    Q(Address, bool),
    /// Name at +0x10 / +0x18, then the user at +0x20.
    C(VoteText, Address),
    /// Text, then the flag at +0x20.
    P(VoteText, bool),
    G(VoteText, bool),
    O(OutcomeKey),
    /// Token u64 at +8 (unsigned), then the four addresses at +0x10, +0x24,
    /// +0x38 and +0x4c.
    E {
        token: u64,
        technical_staker: Address,
        treasury_staker: Address,
        treasury_evm_address: Address,
        evm_rebalance_contract: Address,
    },
}

impl VoteKey {
    /// First word of the vote, which selects its [`quorum_fraction`].
    pub fn word(&self) -> u64 {
        let index = match self {
            Self::D(_) => 0,
            Self::Q(..) => 1,
            Self::C(..) => 2,
            Self::P(..) => 3,
            Self::G(..) => 4,
            Self::E { .. } => 6,
            Self::O(vote) => return vote.word(),
        };
        NICHE_BASE + index
    }

    /// `check_entry` for a vote that is not read from the action bytes.
    pub fn check_entry(&self) -> Result<(), DispatchError> {
        let tag = match self {
            Self::D(text) | Self::P(text, _) | Self::G(text, _) => match text.len() as u64 {
                ..=TEXT_LIMIT => return Ok(()),
                ..=LONG_TEXT_LIMIT => 0x155,
                _ => 0x158,
            },
            Self::C(name, _) if !token_name_valid(name) => TOKEN_NAME_ERROR,
            _ => return Ok(()),
        };
        Err(DispatchError::Rejected(tag))
    }
}

/// `OutcomeArgs` (0x458b180): quote token at +0x60, then the four texts.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct OutcomeArgsKey {
    pub quote_token: u64,
    pub name_and_description: (VoteText, VoteText),
    pub side_names: (VoteText, VoteText),
}

/// `OutcomeSettlement`: outcome at vote +0x98, then six texts.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct SettlementKey {
    pub outcome: u64,
    pub settle_fraction: VoteText,
    pub details: VoteText,
    pub name_and_description: (VoteText, VoteText),
    pub side_names: (VoteText, VoteText),
}

/// One `SetSubDeployerInput` (0x16 bytes: allowed +0, variant +1, user +2),
/// compared variant, user, allowed.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct SubDeployerKey {
    pub variant: u8,
    pub user: Address,
    pub allowed: bool,
}

/// A text-to-text L1Map as its entries in key order. The tracker orders maps
/// entry by entry (0x3d1af20), for the eight maps, each in both forms, of
/// research/work-items/RE-012-i11361-live-vote-and-halt-replies.
pub type VoteTextMap = Vec<(VoteText, VoteText)>;

/// `TemplateInstance`: id, then the keyword map (0x4505080).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct InstanceKey {
    pub id: VoteText,
    pub keyword_to_value: VoteTextMap,
}

/// `PricedTemplateInstance`: id (+0x10), keyword map (+0x38, 0x3d1af20), fee
/// scale (+0x28).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct PricedInstanceKey {
    pub id: VoteText,
    pub keyword_to_value: VoteTextMap,
    pub deployer_fee_scale: VoteText,
}

impl OutcomeKey {
    /// Kind 8 has the capacity of its first text there. Zero stands for it.
    fn word(&self) -> u64 {
        let kind = match self {
            Self::RegisterTokensAndStandaloneOutcome(_) => 0,
            Self::RegisterTokensAndQuestion { .. } => 1,
            Self::SettleOutcome(_) => 2,
            Self::SettleQuestion2 { .. } => 3,
            Self::ChangeOutcomeDescription { .. } => 4,
            Self::RegisterAndAssociateNamedOutcome { .. } => 5,
            Self::ChangeQuestionDescription { .. } => 6,
            Self::RegisterTemplate(_) => 7,
            Self::RegisterTemplateGroup { .. } => return 0,
            Self::RegisterStandaloneOutcomeFromTemplate(_) => 9,
            Self::RegisterQuestionFromTemplate { .. } => 10,
            Self::RegisterAndAssociateNamedOutcomeFromTemplate { .. } => 11,
            Self::SetSubDeployers(_) => 12,
        };
        1 << 63 | kind
    }
}

/// Role of a template (+0x68): the names of the two sides, a niche word for a
/// question, or another one with the id of the question's template.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum TemplateRole {
    StandaloneOutcome([VoteText; 2]),
    Question,
    QuestionOutcome(VoteText),
}

/// A `Template` (0x98 bytes) in the order of its compare 0x457d640, which is
/// interpreted (`RE-010-node115-l1-vote-outcome/order.jsonl`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct TemplateKey {
    pub id: VoteText,
    pub role: TemplateRole,
    pub name_and_description: (VoteText, VoteText),
    /// In key order, with the hint as its number among the wire names.
    pub keyword_to_hint: Vec<(VoteText, u8)>,
}

/// The O payload (`OutcomeDeployOperation`), kinds in declaration order
/// 0..=12. Kind k has the word i64::MIN + k, except kind 8, which is dataful
/// (its first word is the template id's capacity) and is ranked as 8 (`mov
/// $0x8` / `cmovns` at 0x452b200). Once their leading fields are equal, kind 3
/// reaches a compare that is not interpreted, and kinds 9, 10 and 11 one that is
/// interpreted for a few maps (see the types above); every other field order is
/// interpreted.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum OutcomeKey {
    RegisterTokensAndStandaloneOutcome(OutcomeArgsKey),
    /// Quote token at +0x80, four texts, then the named outcomes (0x30 B each).
    RegisterTokensAndQuestion {
        quote_token: u64,
        question_name_and_description: (VoteText, VoteText),
        fallback_name_and_description: (VoteText, VoteText),
        named_outcomes: Vec<(VoteText, VoteText)>,
    },
    SettleOutcome(SettlementKey),
    /// Question at +0x38, then the settlement set (0x38ff720, not interpreted;
    /// assumed to compare as its elements in order), then the two texts.
    SettleQuestion2 {
        question: u64,
        outcome_settlements: Vec<SettlementKey>,
        name_and_description: (VoteText, VoteText),
    },
    /// Number at +0x20, then the text.
    ChangeOutcomeDescription { outcome: u64, description: VoteText },
    /// Question at +0x70, then the arguments at +8.
    RegisterAndAssociateNamedOutcome { question: u64, args: OutcomeArgsKey },
    ChangeQuestionDescription { question: u64, description: VoteText },
    RegisterTemplate(TemplateKey),
    RegisterTemplateGroup {
        question_template: TemplateKey,
        named_outcome_templates: Vec<TemplateKey>,
    },
    RegisterStandaloneOutcomeFromTemplate(PricedInstanceKey),
    RegisterQuestionFromTemplate {
        question_template_instance: PricedInstanceKey,
        named_outcome_template_instances: Vec<InstanceKey>,
    },
    /// Question at +0x40, then the instance at +8.
    RegisterAndAssociateNamedOutcomeFromTemplate {
        question: u64,
        named_outcome_template_instance: InstanceKey,
    },
    SetSubDeployers(Vec<SubDeployerKey>),
}
