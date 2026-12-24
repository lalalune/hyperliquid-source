//! Signing statistics of the bridge validators, one step per expired event.
use indexmap::IndexMap;
use small_map::{Address, SmallMap};
use std::collections::BTreeSet;
use std::num::NonZeroI32;
use std::panic::Location;

/// Date and time of day. The date is never zero.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(C)]
pub struct Time {
    pub date: NonZeroI32,
    pub seconds: u32,
    pub nanos: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Kind {
    A,
    B,
    C,
    D,
    E,
    F,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Event {
    pub key: [u64; 7],
    pub kind: Kind,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(C)]
pub struct Stats {
    pub voted: u64,
    pub events: u64,
    pub missing_since: Option<Time>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(C)]
pub struct Validator {
    pub head: [u64; 2],
    pub pending: u64,
    pub tail: [u64; 5],
}

#[repr(C)]
pub struct Bridge {
    pub head: [u64; 3],
    pub votes: [u64; 9],
    pub queue: [u64; 36],
    pub stats: SmallMap<Address, Stats>,
    pub gap: [u64; 4],
    pub horizon: [u64; 3],
    pub last: Time,
}

#[repr(C)]
pub struct Context<const N: usize> {
    pub head: [u64; N],
    pub validators: IndexMap<Address, Validator>,
}

/// The two steps with functions of their own in the node.
pub mod steps {
    use super::*;

    unsafe extern "Rust" {
        fn next_expired(queue: *mut u64, horizon: *const u64, now: *const u64) -> Option<(Time, Event)>;
        fn agreed_voters(votes: *mut u64, event: *const Event, active: *const BTreeSet<Address>,
                         caller: &'static Location<'static>) -> Option<BTreeSet<Address>>;
    }

    #[inline(never)]
    pub fn pop_expired(queue: &mut [u64; 36], horizon: &[u64; 3], now: &u64) -> Option<(Time, Event)> {
        unsafe { next_expired(queue.as_mut_ptr(), horizon.as_ptr(), now) }
    }

    /// End the vote on an event and return who voted for the agreed claim.
    #[inline(never)]
    #[track_caller]
    pub fn finish_votes(votes: &mut [u64; 9], event: &Event, active: &&BTreeSet<Address>) -> Option<BTreeSet<Address>> {
        unsafe { agreed_voters(votes.as_mut_ptr(), event, *active, Location::caller()) }
    }
}

/// Forget the statistics of validators that left the set. For each expired event
/// that reached agreement, take two off the pending count of every voter and
/// record for every active validator whether it voted.
#[inline(never)]
pub fn prune_expired<const N: usize>(
    bridge: &mut Bridge,
    now: &u64,
    active: &&BTreeSet<Address>,
    context: &mut Context<N>,
) {
    let current: &BTreeSet<Address> = active;
    bridge.stats.retain(|address| current.contains(address));
    while let Some((time, event)) = steps::pop_expired(&mut bridge.queue, &bridge.horizon, now) {
        let voters = steps::finish_votes(&mut bridge.votes, &event, active);
        bridge.last = time;
        if let Some(voters) = voters {
            for &address in &voters {
                if let Some(validator) = context.validators.get_mut(&address) {
                    validator.pending = validator.pending.saturating_sub(2);
                }
            }
            for &address in active.iter() {
                let stats = bridge.stats.entry(address).or_default();
                stats.events = stats.events.saturating_add(1);
                if voters.contains(&address) {
                    stats.voted = stats.voted.saturating_add(1);
                    stats.missing_since = None;
                } else if stats.missing_since.is_none() {
                    stats.missing_since = Some(time);
                }
            }
        }
    }
}

#[unsafe(no_mangle)]
pub fn prune_first(bridge: &mut Bridge, now: &u64, active: &&BTreeSet<Address>, context: &mut Context<0x29b>) {
    prune_expired(bridge, now, active, context)
}

#[unsafe(no_mangle)]
pub fn prune_second(bridge: &mut Bridge, now: &u64, active: &&BTreeSet<Address>, context: &mut Context<0x12d>) {
    prune_expired(bridge, now, active, context)
}

pub mod users;

#[cfg(test)]
mod tests;
