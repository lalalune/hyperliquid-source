// SPDX-License-Identifier: MIT
// SPDX-License-Identifier: MIT
use crate::action::VoteAction;
use crate::l1_entry::Entry;
use crate::l1_map::L1Map;
use crate::signatures::{SignatureTracker, Signers};
use crate::staking::{Chain, Staking, Validator, Weights};
use crate::{Address, Status};
use chrono::{NaiveDateTime, TimeDelta};

#[allow(improper_ctypes)]
unsafe extern "Rust" {
    /// 0x15ed960.
    safe fn duration_from_seconds(seconds: f64) -> std::time::Duration;
    safe fn find_vote(votes: &mut L1Map<VoteAction, Vote>, action: VoteAction) -> Entry<'_, VoteAction, Vote>;
}

/// The conversion stands inside the call: `time` is copied before the seconds are converted.
#[inline]
fn add_seconds(time: &NaiveDateTime, seconds: f64) -> NaiveDateTime {
    time.checked_add_signed(TimeDelta::nanoseconds(duration_from_seconds(seconds).as_nanos().min(i64::MAX as u128) as i64))
        .unwrap_or(NaiveDateTime::MAX)
}

/// One vote action with its signatures, 0x80 bytes.
pub struct Vote {
    expires: NaiveDateTime,
    signatures: SignatureTracker,
    done: bool,
    weights: Weights,
}

#[repr(C)]
pub struct VoteTracker {
    votes: L1Map<VoteAction, Vote>,
    a: [u64; 2],
    fractions: (f64, f64), // 0x30
    enabled: bool,         // 0x40
}

/// 0x3cc87b0: the ordered search with the change to a tree. The body is a stand-in.
#[inline(never)]
fn entry(votes: &mut L1Map<VoteAction, Vote>, action: VoteAction) -> Entry<'_, VoteAction, Vote> {
    find_vote(votes, action)
}

const MAX_VOTES: usize = 1000;

impl VoteTracker {
    /// 0x3691520.
    pub fn vote(&mut self, chain: Chain, time: &NaiveDateTime, validator: &Address, action: VoteAction, staking: &Staking) -> Result<bool, Status> {
        if !staking.open && !staking.active.contains(validator) {
            return Err(Status::NoValidator);
        }
        if !self.enabled {
            return Err(Status::NoValidator);
        }
        let count = self.votes.values().filter(|v| v.signatures.has(&Signers { first: Some(*validator), second: Some(*validator) })).count();
        if count >= MAX_VOTES {
            return Err(Status::TooManyVotes);
        }
        let fraction = action.fraction();
        let vote = match entry(&mut self.votes, action) {
            Entry::Occupied(entry) => {
                let vote = entry.into_mut();
                if !vote.weights.has(Validator(*validator)) {
                    return Err(Status::NoValidator);
                }
                vote
            }
            Entry::Vacant(entry) => {
                let mut active = staking.active_signers(chain);
                let mut known = |signer: Address| active.has(&Validator(signer));
                if !known(staking.signer(*validator)?.0) {
                    return Err(Status::NoValidator);
                }
                entry.insert(Vote {
                    expires: add_seconds(time, 604_800.0),
                    weights: staking.vote_weights(chain, fraction)?,
                    signatures: SignatureTracker::new("l1_vote_tracker", self.fractions.0, self.fractions.1),
                    done: false,
                })
            }
        };
        let set = &staking.signers;
        if vote.signatures.add(Signers { first: Some(*validator), second: Some(*validator) }, &vote.weights, &set) {
            vote.done = true;
            Ok(true)
        } else {
            Ok(false)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::action::{User, VoteAction};
    use crate::staking::Stake;
    use std::collections::{BTreeMap, BTreeSet, VecDeque};
    use std::mem::MaybeUninit;

    // Bodies of the external functions, with the first word of `Staking` as their only state.
    const SIGNER: Address = Address([7; 20]);
    const VALIDATOR: Address = Address([3; 20]);
    thread_local! {
        static TREE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
        static ACTIVE: std::cell::Cell<bool> = const { std::cell::Cell::new(true) };
        static SIGNED: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    }
    fn map<V>(key: Address, value: V) -> L1Map<Validator, V> {
        let row = (Validator(key), value);
        if TREE.get() { L1Map::Large(BTreeMap::from([row])) } else { L1Map::Small(VecDeque::from([row])) }
    }
    #[unsafe(no_mangle)]
    fn duration_from_seconds(seconds: f64) -> std::time::Duration {
        std::time::Duration::from_secs_f64(seconds)
    }
    #[unsafe(no_mangle)]
    fn active_signers(_: &Staking, _: Chain, _: &Staking) -> L1Map<Validator, u64> {
        map(if ACTIVE.get() { SIGNER } else { VALIDATOR }, 1)
    }
    #[unsafe(no_mangle)]
    fn profile_signer(_: &Staking, validator: Address) -> Result<Validator, Status> {
        if validator == VALIDATOR { Ok(Validator(SIGNER)) } else { Err(Status::Text("no profile".into())) }
    }
    #[unsafe(no_mangle)]
    fn current_weights(_: Chain, _: &Staking) -> L1Map<Validator, Stake> {
        map(VALIDATOR, Stake(5))
    }
    #[unsafe(no_mangle)]
    fn compare_actions(a: &VoteAction, b: &VoteAction) -> std::cmp::Ordering {
        let key = |x: &VoteAction| match x {
            VoteAction::Q(User(user), _) => *user,
            _ => unreachable!(),
        };
        key(a).cmp(&key(b))
    }
    #[unsafe(no_mangle)]
    fn find_vote(votes: &mut L1Map<VoteAction, Vote>, action: VoteAction) -> Entry<'_, VoteAction, Vote> {
        use crate::l1_entry::{OccupiedEntry, VacantEntry};
        let L1Map::Small(map) = votes else { unreachable!() };
        match map.binary_search_by(|(k, _)| k.cmp(&action)) {
            Ok(idx) => Entry::Occupied(OccupiedEntry::Small { map, idx }),
            Err(idx) => Entry::Vacant(VacantEntry::Small { map, idx, key: action }),
        }
    }
    /// The stand-ins `has` and `add` compare the results of two calls.
    #[unsafe(no_mangle)]
    fn opaque(x: *const u8) -> usize {
        if SIGNED.get() { 0 } else { x as usize }
    }

    fn action(n: u8) -> VoteAction {
        VoteAction::Q(User(Address([n; 20])), true)
    }
    fn staking(open: bool, active: &[Address]) -> Staking {
        // All fields may be zero: numbers, empty sets and `false`.
        let mut s: Staking = unsafe { MaybeUninit::zeroed().assume_init() };
        s.open = open;
        s.active = active.iter().copied().collect::<BTreeSet<_>>();
        s
    }
    fn tracker(enabled: bool) -> VoteTracker {
        VoteTracker { votes: L1Map::default(), a: [0; 2], fractions: (0.25, 0.5), enabled }
    }
    fn vote(t: &mut VoteTracker, who: Address, n: u8, s: &Staking) -> Result<bool, u16> {
        t.vote(Chain::Local, &NaiveDateTime::MIN, &who, action(n), s).map_err(|e| match e {
            Status::NoValidator => 0x98,
            Status::TooManyVotes => 0x38,
            Status::Text(_) => 8,
            _ => 0,
        })
    }
    fn len(t: &VoteTracker) -> usize {
        t.votes.values().count()
    }

    #[test]
    fn needs_an_open_state_or_an_active_validator() {
        let mut t = tracker(true);
        assert_eq!(vote(&mut t, VALIDATOR, 1, &staking(false, &[SIGNER])), Err(0x98));
        assert_eq!(vote(&mut tracker(false), VALIDATOR, 1, &staking(true, &[])), Err(0x98));
        assert_eq!(len(&t), 0);
        assert_eq!(vote(&mut t, VALIDATOR, 1, &staking(false, &[VALIDATOR])), Ok(false));
        assert_eq!(len(&t), 1);
    }

    #[test]
    fn a_new_vote_needs_an_active_signer() {
        for tree in [false, true] {
            TREE.set(tree);
            let s = staking(true, &[]);
            let mut t = tracker(true);
            assert_eq!(vote(&mut t, SIGNER, 1, &s), Err(8));
            ACTIVE.set(false);
            assert_eq!(vote(&mut t, VALIDATOR, 1, &s), Err(0x98));
            assert_eq!(len(&t), 0);
            ACTIVE.set(true);
            assert_eq!(vote(&mut t, VALIDATOR, 1, &s), Ok(false));
            let row = t.votes.values().next().unwrap();
            assert_eq!(row.expires, NaiveDateTime::MIN + TimeDelta::days(7));
            assert_eq!((row.done, row.weights.fraction), (false, 2.0 / 3.0));
            // An old vote needs the validator among its weights instead.
            assert_eq!(vote(&mut t, SIGNER, 1, &s), Err(0x98));
            assert_eq!(vote(&mut t, VALIDATOR, 1, &s), Ok(false));
            assert_eq!(len(&t), 1);
        }
    }

    #[test]
    fn finishes_a_vote_and_limits_the_votes_of_a_validator() {
        let s = staking(true, &[]);
        let mut t = tracker(true);
        SIGNED.set(true);
        assert_eq!(vote(&mut t, VALIDATOR, 1, &s), Ok(true));
        assert!(t.votes.values().next().unwrap().done);
        let L1Map::Small(rows) = &mut t.votes else { unreachable!() };
        while rows.len() < MAX_VOTES {
            let row = Vote {
                expires: NaiveDateTime::MIN,
                signatures: SignatureTracker::new("x", 0.0, 0.0),
                done: false,
                weights: Weights { by_validator: L1Map::default(), fraction: 0.0 },
            };
            rows.push_back((action(9), row));
        }
        assert_eq!(vote(&mut t, VALIDATOR, 2, &s), Err(0x38));
        SIGNED.set(false);
        assert_eq!(vote(&mut t, VALIDATOR, 2, &s), Ok(false));
        assert_eq!(len(&t), MAX_VOTES + 1);
    }

    #[test]
    fn the_end_of_time_is_the_last_expiry() {
        assert_eq!(add_seconds(&NaiveDateTime::MAX, 604_800.0), NaiveDateTime::MAX);
    }
}
