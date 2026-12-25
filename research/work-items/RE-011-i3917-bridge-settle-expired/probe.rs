//! Settle the expired events of the bridge: close the vote on each event and
//! record which validators voted. Names are ours; layouts come from the target.
use indexmap::IndexMap;
use small_map::*;
use std::collections::{BTreeSet, VecDeque};
use std::num::NonZeroI32;
use std::time::Duration;

/// The node allocates through jemalloc. Tests use the system allocator.
#[cfg(not(test))]
mod heap {
    use std::alloc::{GlobalAlloc, Layout};
    unsafe extern "C" {
        fn _rjem_malloc(size: usize) -> *mut u8;
        fn _rjem_mallocx(size: usize, flags: i32) -> *mut u8;
        fn _rjem_sdallocx(at: *mut u8, size: usize, flags: i32);
    }
    struct Jemalloc;
    #[inline(always)]
    fn flags(layout: Layout) -> i32 {
        if layout.align() <= 16 && layout.align() <= layout.size() { 0 } else { layout.align().trailing_zeros() as i32 }
    }
    unsafe impl GlobalAlloc for Jemalloc {
        #[inline]
        unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
            match flags(layout) {
                0 => unsafe { _rjem_malloc(layout.size()) },
                f => unsafe { _rjem_mallocx(layout.size(), f) },
            }
        }
        #[inline]
        unsafe fn dealloc(&self, at: *mut u8, layout: Layout) {
            unsafe { _rjem_sdallocx(at, layout.size(), flags(layout)) }
        }
    }
    #[global_allocator]
    static HEAP: Jemalloc = Jemalloc;
}

/// Date and time of day. The date is never zero.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[repr(C)]
pub struct Time {
    pub date: NonZeroI32,
    pub seconds: u32,
    pub nanos: u32,
}

impl Time {
    /// Last moment of the calendar.
    pub const MAX: Time = Time { date: NonZeroI32::new(0x7fff_d6de).unwrap(), seconds: 86_399, nanos: 999_999_999 };
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub enum Kind {
    A,
    B,
    C,
    D,
    E,
    F,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Event {
    pub a: u64,
    pub b: u64,
    pub hash: [u8; 32],
    pub c: u64,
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

pub type EventVotes = L1Map<Event, Votes>;
pub type AllStats = L1Map<Address, Stats>;

#[repr(C)]
pub struct Tracker {
    pub head: [u64; 3],
    pub votes: EventVotes,
    pub tail: u64,
    pub threshold: f64,
}

#[repr(C)]
pub struct Bridge {
    pub head: [u64; 3],
    pub votes: Tracker,
    pub queue: VecDeque<(Time, Event)>,
    pub gap: [u64; 32],
    pub stats: AllStats,
    pub gap2: [u64; 4],
    pub delay: f64,
    pub gap3: [u64; 2],
    pub last: Time,
}

#[repr(C)]
pub struct Context<const N: usize> {
    pub head: [u64; N],
    pub validators: IndexMap<Address, Validator>,
}

/// Functions that only have a size. They steer how the compiler groups functions
/// into codegen units and are not part of the node.
macro_rules! mixers {
    ($($name:ident $start:literal $factor:literal $turn:literal,)*) => {$(
        #[unsafe(no_mangle)]
        pub fn $name(words: &mut [u64; 64], at: usize) -> u64 {
            let mut sum = $start;
            for word in words.iter_mut() {
                *word = word.wrapping_mul($factor).rotate_left($turn);
                sum ^= *word;
            }
            words[at].wrapping_add(sum)
        }
    )*};
}
/// Steps with functions of their own in the node. The first four are stand-ins
/// that call what the tests supply.
pub mod steps {
    use super::*;

    unsafe extern "Rust" {
        fn stats_retain(stats: &mut AllStats, active: &Users);
        fn votes_remove(votes: &mut EventVotes, event: &Event) -> Option<Votes>;
        fn stats_entry<'a>(stats: &'a mut AllStats, address: Address) -> Entry<'a, Address, Stats>;
        fn stats_or_default<'a>(entry: Entry<'a, Address, Stats>) -> &'a mut Stats;
        fn duration_from_seconds(seconds: f64) -> Duration;
        fn time_checked_add(time: Time, seconds: i64, nanos: u32) -> Option<Time>;
    }

    #[inline(never)]
    pub fn retain(stats: &mut AllStats, active: &Users) {
        unsafe { stats_retain(stats, active) }
    }

    #[inline(never)]
    pub fn remove(votes: &mut EventVotes, event: &Event) -> Option<Votes> {
        unsafe { votes_remove(votes, event) }
    }

    #[inline(never)]
    pub fn entry(stats: &mut AllStats, address: Address) -> Entry<'_, Address, Stats> {
        unsafe { stats_entry(stats, address) }
    }

    #[inline(never)]
    pub fn or_default(entry: Entry<'_, Address, Stats>) -> &mut Stats {
        unsafe { stats_or_default(entry) }
    }

    mixers! {
        mix_c0 0 3 1,
        mix_c1 1 5 2,
        mix_c2 2 7 3,
        mix_c3 3 9 4,
        mix_c4 4 11 5,
        mix_c5 5 13 6,
        mix_c6 6 15 7,
        mix_c7 7 17 8,
    }

    fn later(time: Time, seconds: f64) -> Time {
        let nanos = unsafe { duration_from_seconds(seconds) }.as_nanos().min(i64::MAX as u128) as i64;
        let (seconds, nanos) = (nanos.div_euclid(1_000_000_000), nanos.rem_euclid(1_000_000_000) as u32);
        unsafe { time_checked_add(time, seconds, nanos) }.unwrap_or(Time::MAX)
    }

    /// Take the oldest event if its delay is over. This must not carry an inline
    /// attribute: see the README.
    pub fn pop_expired(queue: &mut VecDeque<(Time, Event)>, delay: &f64, now: &Time) -> Option<(Time, Event)> {
        let (time, _) = queue.front()?;
        if later(*time, *delay) <= *now { queue.pop_front() } else { None }
    }
}

/// End of the vote on one event. The two other instances of the step call this
/// as the function 0x53758a0; here it is part of the step.
pub mod votes {
    use super::*;

    mixers! {
        mix_d0 0 3 1,
        mix_d1 1 5 2,
        mix_d2 2 7 3,
        mix_d3 3 9 4,
        mix_d4 4 11 5,
        mix_d5 5 13 6,
        mix_d6 6 15 7,
        mix_d7 7 17 8,
    }

    fn voters(votes: &Votes, claim: &Claim) -> Option<Users> {
        votes.by_claim.get(claim).map(|row| row.users.keys().cloned().collect())
    }

    /// Validators that did not vote, while the share that did is not above the threshold.
    pub fn missing(tracker: &Tracker, voted: &Users, validators: &&Users) -> Option<Vec<Address>> {
        if tracker.threshold == 0.0 {
            return None;
        }
        let n = validators.len();
        if n == 0 {
            return None;
        }
        let missing: Vec<Address> = validators.iter().cloned().filter(|user| !voted.contains(user)).collect();
        (tracker.threshold >= 1.0 - missing.len() as f64 / n as f64).then_some(missing)
    }

    /// The result is dropped in the node too.
    fn report(tracker: &Tracker, votes: Votes, validators: &&Users) {
        let Some(claim) = votes.agreed.as_ref().ok() else { return };
        let Some(voted) = voters(&votes, claim) else { return };
        missing(tracker, &voted, validators);
    }

    /// Who voted for the agreed claim.
    pub fn finish(tracker: &mut Tracker, event: Event, validators: &&Users) -> Option<Users> {
        let votes = steps::remove(&mut tracker.votes, &event)?;
        let voted = votes.agreed.as_ref().ok().and_then(|claim| voters(&votes, claim));
        report(tracker, votes, validators);
        voted
    }
}

/// Forget the statistics of validators that left the set. For each expired event
/// that reached agreement, take two off the pending count of every voter and
/// record for every active validator whether it voted.
#[inline(never)]
pub fn settle_expired<const N: usize>(
    bridge: &mut Bridge,
    now: &Time,
    active: &&BTreeSet<Address>,
    context: &mut Context<N>,
) {
    let current: &BTreeSet<Address> = active;
    steps::retain(&mut bridge.stats, current);
    while let Some((time, event)) = steps::pop_expired(&mut bridge.queue, &bridge.delay, now) {
        let voters = votes::finish(&mut bridge.votes, event, active);
        bridge.last = time;
        if let Some(voters) = voters {
            for &address in &voters {
                if let Some(validator) = context.validators.get_mut(&address) {
                    validator.pending = validator.pending.saturating_sub(2);
                }
            }
            for &address in active.iter() {
                let stats = steps::or_default(steps::entry(&mut bridge.stats, address));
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

pub type Step = fn(&mut Bridge, &Time, &&BTreeSet<Address>, &mut Context<0x12d>);

/// The caller is in another crate in the node, so the step keeps its arguments
/// as written. A direct call here would let the compiler change them.
#[unsafe(no_mangle)]
pub fn step_address() -> Step {
    settle_expired::<0x12d>
}

mixers! {
    mix_a0 0 3 1,
    mix_a1 1 5 2,
    mix_a2 2 7 3,
    mix_a3 3 9 4,
}

pub mod users;

#[cfg(test)]
mod tests;
