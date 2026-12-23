//! Node #115 threshold dispatcher case 1: `VoteGlobalAction::SetHardPolicy`
//! with the tracker name `v` changes the signer fraction of the validator L1
//! vote tracker and decides the tracked votes that now pass.
//!
//! The setter (0x54cf1b0 / 0x54cf3c0 / 0x2bf2a60, selector 1, collector
//! 0x5b97860 / 0x234d370) stores `q` in the tracker's default for new entries
//! (tracker +0x30) and in every tracked vote's signer fraction (value +0x38),
//! and `i` next to each (+0x38 / +0x40, not read here). Its dispatcher
//! (0x54cae80 / 0x54ca6b0 / 0x2beecd0) then, only when the tracker byte +0x40
//! is set, collects the votes the closure 0x50ee500 decides (0x5b94490 /
//! 0x5b8b5a0, inlined in 0x23489f0) and applies each one in key order through
//! the vote apply (0x50d3f40 / 0x50d3530 / 0x2913750) with the exchange state.
//! An apply error is dropped (0x5630000 / 0x2c94f00) and the loop goes on.
//! Evidence: research/work-items/RE-009-i3923-l1-vote-recheck-115.
use crate::l1_vote::{round_quorum, TrackedVote, TrackerTime};
use action_wire::Address;
use std::collections::{BTreeMap, BTreeSet};

/// The setter's selector-1 store into every tracked vote (row +0xe8, value
/// +0x38). The tracker's own default (+0x30) is not part of the map.
pub fn set_signer_fraction<K>(tracked: &mut BTreeMap<K, TrackedVote>, q: f64) {
    for entry in tracked.values_mut() {
        entry.signer_fraction = q;
    }
}

/// True when `now` is after `expires`, compared as chrono orders a
/// `NaiveDateTime`: date, then seconds, then nanoseconds (0x50ee51e..0x50ee54f:
/// `setg` on the date word, `seta` on the seconds, `jbe` on the nanoseconds).
pub fn expired(now: TrackerTime, expires: TrackerTime) -> bool {
    (now.days, now.secs, now.nanos) > (expires.days, expires.secs, expires.nanos)
}

/// The collection 0x5b94490 / 0x5b8b5a0 (0x23489f0) over the tracker map in
/// key order with the closure 0x50ee500. An entry is skipped when it is
/// finished (value +0x7c) or expired at `now` (the exchange time +0x60/+0x68);
/// otherwise the round scan 0x3688520 runs on its raw signature tracker with
/// the entry's weights and `signer_set` (staking +0x30): a pending round whose
/// record passes `round_quorum` (stake test 0x430a340, then the signer share
/// with the entry's signer fraction) is closed. If any round closed the entry
/// is marked finished and its key is returned. Rounds that are already closed
/// are not rescanned.
pub fn decide_tracked<K: Ord + Clone>(
    tracked: &mut BTreeMap<K, TrackedVote>,
    now: TrackerTime,
    signer_set: &BTreeSet<Address>,
) -> Vec<K> {
    let mut decided = Vec::new();
    for (key, entry) in tracked.iter_mut() {
        if entry.finished || expired(now, entry.expires) {
            continue;
        }
        let Some(round) = entry.round.as_mut() else {
            continue;
        };
        if round.pending
            && round_quorum(
                &entry.weights,
                entry.fraction,
                entry.signer_fraction,
                signer_set,
                round,
            )
        {
            round.pending = false;
            entry.finished = true;
            decided.push(key.clone());
        }
    }
    decided
}

/// Selector 1 end to end: store `q`, then, if the tracker is `enabled`, decide
/// with `decide_tracked`. The caller applies the returned votes in order; an
/// apply error does not stop the others.
pub fn set_signer_fraction_and_decide<K: Ord + Clone>(
    tracked: &mut BTreeMap<K, TrackedVote>,
    enabled: bool,
    q: f64,
    now: TrackerTime,
    signer_set: &BTreeSet<Address>,
) -> Vec<K> {
    set_signer_fraction(tracked, q);
    if !enabled {
        return Vec::new();
    }
    decide_tracked(tracked, now, signer_set)
}
