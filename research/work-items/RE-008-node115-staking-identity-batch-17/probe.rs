//! One node #115 function from `l1/src/exchange/stake_requirement.rs`: how many
//! items of one category count towards a user's stake requirement. Names are ours. "Contract" marks
//! a stand-in for a routine this packet does not match.
#![allow(dead_code, improper_ctypes)]
use std::alloc::{GlobalAlloc, Layout};
unsafe extern "C" {
    fn _rjem_malloc(size: usize) -> *mut u8;
    fn _rjem_mallocx(size: usize, flags: i32) -> *mut u8;
    fn _rjem_sdallocx(ptr: *mut u8, size: usize, flags: i32);
}
fn flags(layout: Layout) -> i32 {
    let natural = layout.align() <= 16 && layout.align() <= layout.size();
    if natural { 0 } else { layout.align().trailing_zeros() as i32 }
}
struct Jemalloc;
unsafe impl GlobalAlloc for Jemalloc {
    #[inline]
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let f = flags(layout);
        if f == 0 {
            unsafe { _rjem_malloc(layout.size()) }
        } else {
            unsafe { _rjem_mallocx(layout.size(), f) }
        }
    }
    #[inline]
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { _rjem_sdallocx(ptr, layout.size(), flags(layout)) }
    }
}
#[global_allocator]
static ALLOCATOR: Jemalloc = Jemalloc;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[repr(transparent)]
pub struct Address([u8; 20]);
/// The node's map: a sorted ring while small, a B-tree once large.
pub mod l1_map {
    use std::collections::{BTreeMap, VecDeque};
    pub enum L1Map<K, V> {
        Small(VecDeque<(K, V)>),
        Large(BTreeMap<K, V>),
    }
    pub fn position<K: Ord, V>(ring: &VecDeque<(K, V)>, key: &K) -> Result<usize, usize> {
        ring.binary_search_by(|(k, _)| k.cmp(key))
    }
    impl<K: Ord, V> L1Map<K, V> {
        #[inline]
        pub fn get(&self, key: &K) -> Option<&V> {
            match self {
                Self::Small(ring) => match position(ring, key) {
                    Ok(i) => ring.get(i).map(|(_, v)| v),
                    Err(_) => None,
                },
                Self::Large(tree) => tree.get(key),
            }
        }
        #[inline]
        pub fn contains_key(&self, key: &K) -> bool {
            match self {
                Self::Small(ring) => position(ring, key).is_ok(),
                Self::Large(tree) => tree.contains_key(key),
            }
        }
    }
}
pub mod time {
    use std::{num::NonZeroI32, time::Duration};
    #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
    pub struct Date(NonZeroI32);
    #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
    pub struct Time {
        secs: u32,
        frac: u32,
    }
    #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
    pub struct Moment {
        date: Date,
        time: Time,
    }
    pub struct Delta {
        secs: i64,
        nanos: i32,
    }
    unsafe extern "Rust" {
        safe fn secs_f64(s: f64) -> Duration;
        safe fn time_add(t: &Time, d: Delta) -> (Time, i64);
        safe fn date_add(d: Date, n: i32) -> Option<Date>;
    }
    const MAX: Moment = Moment {
        date: Date(NonZeroI32::new(262_142 << 13 | 365 << 4 | 14).unwrap()),
        time: Time { secs: 86399, frac: 999_999_999 },
    };
    impl Delta {
        const MAX: Delta = Delta { secs: i64::MAX / 1000, nanos: 807_000_000 };
        const MIN: Delta = Delta { secs: -i64::MAX / 1000 - 1, nanos: 193_000_000 };
        #[inline]
        fn new(secs: i64, nanos: u32) -> Option<Self> {
            if secs < Self::MIN.secs
                || secs > Self::MAX.secs
                || nanos >= 1_000_000_000
                || (secs == Self::MAX.secs && nanos > Self::MAX.nanos as u32)
                || (secs == Self::MIN.secs && nanos < Self::MIN.nanos as u32)
            {
                return None;
            }
            Some(Delta { secs, nanos: nanos as i32 })
        }
        #[inline]
        fn try_seconds(s: i64) -> Option<Self> {
            Delta::new(s, 0)
        }
        #[inline]
        fn seconds(s: i64) -> Self {
            Delta::try_seconds(s).unwrap()
        }
        #[inline]
        fn nanoseconds(n: i64) -> Self {
            Delta { secs: n.div_euclid(1_000_000_000), nanos: n.rem_euclid(1_000_000_000) as i32 }
        }
        #[inline]
        fn from_secs_f64(s: f64) -> Self {
            Delta::nanoseconds(secs_f64(s).as_nanos().min(i64::MAX as u128) as i64)
        }
        #[inline]
        fn num_seconds(&self) -> i64 {
            if self.secs < 0 && self.nanos > 0 { self.secs + 1 } else { self.secs }
        }
        #[inline]
        fn num_days(&self) -> i64 {
            self.num_seconds() / 86400
        }
    }
    impl Date {
        #[inline]
        fn checked_add(self, d: Delta) -> Option<Date> {
            let days = d.num_days();
            if days < i32::MIN as i64 || days > i32::MAX as i64 {
                return None;
            }
            date_add(self, days as i32)
        }
    }
    impl Moment {
        fn checked_add(self, d: Delta) -> Option<Moment> {
            let (time, rest) = time_add(&self.time, d);
            let rest = Delta::try_seconds(rest)?;
            let date = self.date.checked_add(rest)?;
            Some(Moment { date, time })
        }
        /// Saturates at `MAX`.
        pub fn plus_secs(&self, s: i64) -> Moment {
            let sum = self.checked_add(Delta::seconds(s));
            *sum.as_ref().unwrap_or(&MAX)
        }
    }
}

pub mod stake_requirement {
    use super::{Address, l1_map::L1Map, time::Moment};
    use std::{cell::Cell, collections::BTreeSet, hint::black_box, panic::Location};

    /// 183 days.
    const GRACE_SECS: i64 = 15_811_200;

    #[repr(u8)]
    #[derive(Clone, Copy)]
    pub enum Category {
        C0,
        C1,
        C2,
        C3,
    }
    /// Per-asset state. Only "is it zero" is observed.
    #[derive(Clone, Copy, PartialEq, Eq)]
    pub enum Phase {
        P0,
        P1,
    }
    #[repr(C)]
    pub struct Dex([u64; 162]);
    #[repr(C)]
    pub struct Spot {
        rows: Vec<[u64; 4]>,
    }
    #[repr(u16)]
    pub enum UserError {
        Wide([u128; 6]) = 0,
        Last = 0x1a1,
    }
    /// Contract: the node's error drop glue.
    impl Drop for UserError {
        #[inline(never)]
        fn drop(&mut self) {
            black_box(self);
        }
    }
    #[repr(C)]
    pub struct Outcomes([u64; 0x50]);
    /// Only the named fields are observed. `gap3` has a `Cell` because the node
    /// reloads fields inside the loop, as it would for a struct with one.
    #[repr(C)]
    pub struct Exchange {
        gap0: [u64; 12],
        now: Moment,
        gap1: [u64; 4],
        spot: Spot,
        gap2: [u64; 6],
        outcomes: Outcomes,
        times: L1Map<u64, Moment>,
        phases: L1Map<u64, Phase>,
        gap3: Cell<[u64; 0x85]>,
        dexs: Vec<Dex>,
        gap4: [u64; 0x78],
        gap5: [u8; 2],
        chain: u8,
        gap6: [u64; 0x5b9],
        roles: L1Map<Address, [u64; 2]>,
    }

    /// Contract: collect the first filtered set.
    #[inline(never)]
    fn collect_tokens(tokens: impl Iterator<Item = usize>) -> BTreeSet<u64> {
        black_box(&tokens);
        black_box(BTreeSet::new())
    }
    /// Contract: collect the second filtered set.
    #[inline(never)]
    fn collect_held(tokens: impl Iterator<Item = u64>) -> BTreeSet<u64> {
        black_box(&tokens);
        black_box(BTreeSet::new())
    }
    /// Contract: sum the counts.
    #[inline(never)]
    #[track_caller]
    fn total(counts: impl Iterator<Item = usize>) -> usize {
        black_box(&counts);
        black_box(Location::caller());
        black_box(0)
    }
    /// Contracts: the predicates and the per-dex count run inside those three.
    fn keep(spot: &Spot, chain: &u8, token: usize) -> bool {
        black_box((spot, chain, token));
        true
    }
    fn holds(exchange: &Exchange, user: &Address, token: u64) -> bool {
        black_box((exchange, user, token));
        true
    }
    fn dex_count(dex: &Dex, user: &Address, flag: &bool, exchange: &Exchange) -> usize {
        black_box((dex, user, flag, exchange));
        1
    }
    /// Contract: is the user an active outcome deployer.
    #[inline(never)]
    fn outcome_deployer(user: &Address, outcomes: &Outcomes) -> Result<(), UserError> {
        black_box((user, outcomes));
        black_box(Ok(()))
    }

    impl Spot {
        #[inline]
        fn tokens(&self, chain: u8) -> BTreeSet<u64> {
            collect_tokens((0..self.rows.len()).filter(|&token| keep(self, &chain, token)))
        }
    }

    fn dex_counts<'a>(
        exchange: &'a Exchange,
        user: &'a Address,
        flag: &'a bool,
    ) -> impl Iterator<Item = usize> + 'a {
        exchange.dexs.iter().map(move |dex| dex_count(dex, user, flag, exchange))
    }

    fn user_tokens(exchange: &Exchange, user: Address) -> BTreeSet<u64> {
        collect_held(
            exchange.spot.tokens(exchange.chain).into_iter().filter(|&token| holds(exchange, &user, token)),
        )
    }

    /// A second user of `total`, so that it stays a function.
    #[unsafe(no_mangle)]
    pub fn keep_total(exchange: &Exchange, user: &Address, flag: bool) -> usize {
        total(dex_counts(exchange, user, &flag))
    }

    /// 0x2c58c70
    #[unsafe(no_mangle)]
    pub fn category_count(category: Category, exchange: &Exchange, user: &Address, flag: bool) -> usize {
        match category {
            Category::C0 => total(dex_counts(exchange, user, &flag)),
            Category::C1 => user_tokens(exchange, *user)
                .into_iter()
                .filter(|token| {
                    exchange.phases.get(token) == Some(&Phase::P0)
                        || match exchange.times.get(token) {
                            None => true,
                            Some(&time) => {
                                let now = exchange.now;
                                now <= time.plus_secs(GRACE_SECS)
                            }
                        }
                })
                .count(),
            Category::C2 => exchange.roles.contains_key(user) as usize,
            Category::C3 => {
                let found = outcome_deployer(user, &exchange.outcomes).is_ok();
                found as usize
            }
        }
    }
}
