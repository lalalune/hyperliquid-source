//! Two timed bucket guards: stake decay and validator reward staging.
//! Names are ours. Functions marked "contract" have opaque or stand-in bodies.
//!
//! The modules compile in their own codegen units and are inlined at ThinLTO
//! time, as they appear to be in the node.
#![allow(dead_code, improper_ctypes)]
use std::alloc::{GlobalAlloc, Layout};
use std::hint::black_box;
unsafe extern "C" {
    fn _rjem_malloc(size: usize) -> *mut u8;
    fn _rjem_mallocx(size: usize, flags: i32) -> *mut u8;
    fn _rjem_sdallocx(ptr: *mut u8, size: usize, flags: i32);
}
fn flags(layout: Layout) -> i32 {
    let natural = layout.align() <= 16 && layout.align() <= layout.size();
    if natural {
        0
    } else {
        layout.align().trailing_zeros() as i32
    }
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
pub mod l1_map {
    use super::black_box;
    use std::collections::{BTreeMap, VecDeque, btree_map, vec_deque};
    pub enum L1Map<K, V> {
        Small(VecDeque<(K, V)>),
        Large(BTreeMap<K, V>),
    }
    pub enum Iter<'a, K, V> {
        Small(vec_deque::Iter<'a, (K, V)>),
        Large(btree_map::Iter<'a, K, V>),
    }
    impl<'a, K, V> Iterator for Iter<'a, K, V> {
        type Item = (&'a K, &'a V);
        fn next(&mut self) -> Option<Self::Item> {
            match self {
                Self::Small(r) => r.next().map(|(k, v)| (k, v)),
                Self::Large(r) => tree_step(r),
            }
        }
    }
    /// Contract.
    #[inline(never)]
    pub fn tree_step<'a, K, V>(r: &mut btree_map::Iter<'a, K, V>) -> Option<(&'a K, &'a V)> {
        r.next()
    }
    /// Contract.
    #[inline(never)]
    pub fn position<K: Ord, V>(d: &VecDeque<(K, V)>, k: &K) -> Result<usize, usize> {
        black_box((d, k));
        black_box(Ok(0))
    }
    pub enum Occupied<'a, K, V> {
        Large(btree_map::OccupiedEntry<'a, K, V>),
        Small {
            rows: &'a mut VecDeque<(K, V)>,
            at: usize,
        },
    }
    pub enum Vacant<'a, K, V> {
        Large(btree_map::VacantEntry<'a, K, V>),
        Small {
            key: K,
            rows: &'a mut VecDeque<(K, V)>,
            at: usize,
        },
    }
    pub enum Entry<'a, K, V> {
        Vacant(Vacant<'a, K, V>),
        Occupied(Occupied<'a, K, V>),
    }
    pub enum IterMut<'a, K, V> {
        Small(vec_deque::IterMut<'a, (K, V)>),
        Large(btree_map::IterMut<'a, K, V>),
    }
    impl<'a, K, V> Iterator for IterMut<'a, K, V> {
        type Item = (&'a K, &'a mut V);
        /// Contract.
        #[inline(never)]
        fn next(&mut self) -> Option<Self::Item> {
            match self {
                Self::Small(r) => r.next().map(|(k, v)| (&*k, v)),
                Self::Large(r) => r.next(),
            }
        }
    }
    impl<K: Ord, V> L1Map<K, V> {
        #[inline]
        pub fn iter(&self) -> Iter<'_, K, V> {
            match self {
                Self::Small(d) => Iter::Small(d.iter()),
                Self::Large(m) => Iter::Large(m.iter()),
            }
        }
        #[inline]
        pub fn get(&self, k: &K) -> Option<&V> {
            match self {
                Self::Small(d) => {
                    let i = position(d, k).ok()?;
                    d.get(i).map(|(_, v)| v)
                }
                Self::Large(m) => m.get(k),
            }
        }
        #[inline]
        pub fn contains_key(&self, k: &K) -> bool {
            match self {
                Self::Small(d) => position(d, k).is_ok(),
                Self::Large(m) => m.contains_key(k),
            }
        }
        /// Contract.
        #[inline(never)]
        pub fn entry(&mut self, mut k: K) -> Entry<'_, K, V> {
            black_box(&mut k);
            match self {
                Self::Large(m) => match m.entry(k) {
                    btree_map::Entry::Vacant(e) => Entry::Vacant(Vacant::Large(e)),
                    btree_map::Entry::Occupied(e) => Entry::Occupied(Occupied::Large(e)),
                },
                Self::Small(d) => match position(d, &k) {
                    Ok(at) => Entry::Occupied(Occupied::Small { rows: d, at }),
                    Err(at) => Entry::Vacant(Vacant::Small { key: k, rows: d, at }),
                },
            }
        }

        #[inline]
        pub fn iter_mut(&mut self) -> IterMut<'_, K, V> {
            match self {
                Self::Small(d) => IterMut::Small(d.iter_mut()),
                Self::Large(m) => IterMut::Large(m.iter_mut()),
            }
        }
    }
    impl<'a, K: Ord, V: Default> Entry<'a, K, V> {
        /// Contract.
        #[inline(never)]
        pub fn or_default(self) -> &'a mut V {
            match self {
                Entry::Occupied(Occupied::Large(e)) => e.into_mut(),
                Entry::Occupied(Occupied::Small { rows, at }) => &mut rows[at].1,
                Entry::Vacant(Vacant::Large(e)) => e.insert(V::default()),
                Entry::Vacant(Vacant::Small { key, rows, at }) => {
                    rows.insert(at, (key, V::default()));
                    &mut rows[at].1
                }
            }
        }
    }

    impl<K: Ord, V> FromIterator<(K, V)> for L1Map<K, V> {
        /// Contract.
        #[inline(never)]
        fn from_iter<I: IntoIterator<Item = (K, V)>>(i: I) -> Self {
            let mut i = i.into_iter();
            let mut d = VecDeque::new();
            while let Some(x) = i.next() {
                d.push_back(x);
            }
            black_box(Self::Small(d))
        }
    }
}
pub mod float {
    /// 2^64.
    pub const TOP: f64 = 18446744073709551616.0;
    pub fn to_u64(x: f64) -> u64 {
        bound(x) as u64
    }
    pub fn bound(x: f64) -> f64 {
        if !x.is_finite() {
            return 0.0;
        }
        if x < 0.0 || x > TOP {
            return x.clamp(0.0, TOP);
        }
        x
    }
}
pub mod wei {
    use super::float::to_u64;
    #[repr(C)]
    pub struct CodeLine {
        file: &'static str,
        line: u32,
    }
    unsafe extern "Rust" {
        fn report(severity: u8, at: &CodeLine);
    }
    #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
    pub struct Wei(pub u64);
    impl Wei {
        pub fn add(&mut self, r: Wei) {
            *self = self.plus(r);
        }
        pub fn minus(self, r: Wei) -> Wei {
            match self.0.checked_sub(r.0) {
                Some(x) => Wei(x),
                None => {
                    unsafe {
                        report(
                            0,
                            &CodeLine {
                                file: "l1/src/qtys/impl_wei.rs",
                                line: 6,
                            },
                        )
                    };
                    Wei(0)
                }
            }
        }
        pub fn plus(self, r: Wei) -> Wei {
            match self.0.checked_add(r.0) {
                Some(x) => Wei(x),
                None => {
                    unsafe {
                        report(
                            0,
                            &CodeLine {
                                file: "l1/src/qtys/mod.rs",
                                line: 835,
                            },
                        )
                    };
                    Wei(self.0.saturating_add(r.0))
                }
            }
        }
        pub fn times(self, f: f64) -> Wei {
            if !(0.0..=1.01).contains(&f) {
                return Wei(0);
            }
            Wei(to_u64(self.0 as f64 * f))
        }
    }
}
pub mod raw_mutex {
    use std::sync::atomic::{AtomicU8, Ordering::*};
    use std::{
        cell::UnsafeCell,
        ops::{Deref, DerefMut},
        time::Instant,
    };
    /// Contract: the contended paths of the byte lock.
    unsafe extern "Rust" {
        #[cold]
        fn lock_slow(m: &AtomicU8, t: Option<Instant>) -> bool;
        #[cold]
        fn unlock_slow(m: &AtomicU8, fair: bool);
    }
    #[repr(C)]
    pub struct Mutex<T> {
        raw: AtomicU8,
        data: UnsafeCell<T>,
    }
    unsafe impl<T: Send> Sync for Mutex<T> {}
    pub struct Guard<'a, T>(&'a Mutex<T>);
    impl<T> Mutex<T> {
        #[inline]
        pub fn lock(&self) -> Guard<'_, T> {
            if self.raw.compare_exchange_weak(0, 1, Acquire, Relaxed).is_err() {
                unsafe {
                    lock_slow(&self.raw, None);
                }
            }
            Guard(self)
        }
    }
    impl<T> Deref for Guard<'_, T> {
        type Target = T;
        #[inline]
        fn deref(&self) -> &T {
            unsafe { &*self.0.data.get() }
        }
    }
    impl<T> DerefMut for Guard<'_, T> {
        #[inline]
        fn deref_mut(&mut self) -> &mut T {
            unsafe { &mut *self.0.data.get() }
        }
    }
    impl<T> Drop for Guard<'_, T> {
        #[inline]
        fn drop(&mut self) {
            if self.0.raw.compare_exchange(1, 0, Release, Relaxed).is_ok() {
                return;
            }
            unsafe { unlock_slow(&self.0.raw, false) }
        }
    }
}
pub mod guard {
    use super::raw_mutex::*;
    use std::{
        collections::{BTreeMap, btree_map::Entry},
        panic::Location,
        sync::LazyLock,
        time::Instant,
    };
    #[repr(C)]
    pub struct Observer {
        limit: Option<f64>,
        rest: [u64; 74],
    }
    /// Contract: the observer registry, the observer constructor and its record call.
    unsafe extern "Rust" {
        static OBSERVERS: LazyLock<Mutex<BTreeMap<String, Observer>>>;
        fn make(a: f64, name: &str) -> Observer;
        fn record_at(o: &mut Observer, n: u64, secs: f64, at: &'static Location<'static>);
    }
    impl Observer {
        #[track_caller]
        pub fn record(&mut self, n: u64, s: f64) {
            unsafe { record_at(self, n, s, Location::caller()) }
        }
    }
    #[repr(C)]
    pub struct BucketGuard {
        name: &'static str,
        a: f64,
        b: f64,
        due: bool,
    }
    pub trait OrMake<'a> {
        fn or_make<F: FnOnce() -> Observer>(self, f: F) -> &'a mut Observer;
    }
    impl<'a> OrMake<'a> for Entry<'a, String, Observer> {
        /// Contract.
        #[inline(never)]
        fn or_make<F: FnOnce() -> Observer>(self, f: F) -> &'a mut Observer {
            self.or_insert_with(f)
        }
    }
    pub fn secs(t: Instant) -> f64 {
        let s = t.elapsed().as_secs_f64();
        if s.is_finite() { s } else { 0.0 }
    }
    impl BucketGuard {
        /// Run the work if the period is due, and record how long it took.
        pub fn run<R>(self, f: impl FnOnce() -> R) -> Option<R> {
            if !self.due {
                return None;
            }
            let start = Instant::now();
            let out = f();
            let s = secs(start);
            {
                let mut m = unsafe { &OBSERVERS }.lock();
                m.entry(self.name.to_string())
                    .or_make(|| {
                        let mut o = unsafe { make(self.a, &format!("bucket_guard/{}", self.name)) };
                        o.limit = Some(self.b);
                        o
                    })
                    .record(1, s);
            }
            Some(out)
        }
    }
}
pub mod staking {
    use super::{float::*, guard::*, l1_map::*, *};
    #[repr(C)]
    pub struct Row {
        decayed: u64,
        raw: u64,
    }
    /// Decayed and raw stake per user.
    #[repr(C)]
    pub struct Decay {
        a: [u64; 2],
        rows: L1Map<Address, Row>,
    }
    #[unsafe(no_mangle)]
    pub fn decay_stakes(g: BucketGuard, d: &mut Decay) -> bool {
        g.run(|| d.step()).is_some()
    }
    impl Decay {
        #[inline]
        fn step(&mut self) {
            for (_, r) in self.rows.iter_mut() {
                r.decayed = match r.raw.checked_sub(r.decayed) {
                    None => r.raw,
                    Some(gap) => r
                        .decayed
                        .checked_add(to_u64(gap as f64 * 0.99))
                        .unwrap_or(r.decayed),
                };
            }
        }
    }
}
pub mod reward {
    use super::{guard::*, l1_map::*, wei::*, *};
    use std::collections::BTreeSet;
    #[repr(C)]
    pub struct Stake {
        wei: Wei,
        other: Wei,
    }
    #[repr(C)]
    pub struct Round {
        a: [u64; 2],
        stakes: L1Map<Address, Stake>,
    }
    #[repr(C)]
    pub struct Profile {
        name: String,
        description: String,
        commission: u64,
        ip: [u8; 4],
        signer: Address,
        tail: [u8; 8],
    }
    impl Round {
        pub fn weis(&self) -> impl Iterator<Item = (Address, Wei)> {
            self.stakes.iter().map(|(u, s)| (*u, s.wei))
        }
    }
    pub struct Rounds([u64; 7]);
    impl Rounds {
        pub fn current(&self, r: u64) -> Option<&Round> {
            self.at(r).map(|(_, r)| r)
        }
        /// Contract.
        #[inline(never)]
        pub fn at(&self, r: u64) -> Option<(&u64, &Round)> {
            black_box((self, r));
            black_box(None)
        }
    }
    /// The node's closure captures the fields as profiles, jailed, reserve and
    /// staged, but the reserve has the lowest offset. So the real struct is not
    /// laid out in declaration order. These groups give that order and those
    /// offsets; the grouping and the alignment are ours.
    pub struct Staking {
        validators: Validators,
        rewards: Rewards,
        pending: Pending,
    }
    /// At offset 0xd0.
    #[repr(C)]
    struct Validators {
        profiles: L1Map<Address, Profile>,
        c: [u64; 18],
        jailed: BTreeSet<Address>,
    }
    /// At offset 0; the alignment puts it first.
    #[repr(C, align(16))]
    struct Rewards {
        a: [u64; 9],
        rounds: Rounds,
        round: u64,
        reserve: Option<Wei>,
        b: [u64; 7],
    }
    /// At offset 0x198.
    #[repr(C)]
    struct Pending {
        d: [u64; 14],
        staged: L1Map<Address, Wei>,
        e: u64,
    }
    /// Contract: the validators active in this round.
    unsafe extern "Rust" {
        fn active_set(r: &Round, chain: u8, s: &Staking) -> L1Map<Address, u64>;
    }
    impl Staking {
        /// Contract.
        #[inline(never)]
        pub fn reward_rate(&self, supply: Option<u64>) -> Option<f64> {
            black_box((self, supply));
            black_box(None)
        }
        pub fn stage(
            &mut self,
            g: BucketGuard,
            supply: Option<u64>,
            chain: u8,
        ) -> Option<Option<L1Map<Address, Option<Wei>>>> {
            g.run(|| {
                let rate = self.reward_rate(supply)?;
                let round = self.rewards.rounds.current(self.rewards.round)?;
                let active = unsafe { active_set(round, chain, self) };
                Some(
                    round
                        .weis()
                        .map(|(user, wei)| {
                            let Some(p) = self.validators.profiles.get(&user) else {
                                return (user, None);
                            };
                            let signer = p.signer;
                            if !active.contains_key(&signer) || self.validators.jailed.contains(&signer) {
                                return (user, None);
                            }
                            let reward = wei.times(rate);
                            if reward != Wei(0) {
                                if let Some(reserve) = self.rewards.reserve.as_mut() {
                                    let row = self.pending.staged.entry(user).or_default();
                                    let before = *reserve;
                                    *reserve = before.minus(reward);
                                    row.add(Wei(before.0 - reserve.0));
                                }
                            }
                            (user, Some(reward))
                        })
                        .collect(),
                )
            })
        }
    }
    #[unsafe(no_mangle)]
    pub fn stage_rewards(
        g: BucketGuard,
        s: &mut Staking,
        supply: Option<u64>,
        chain: u8,
    ) -> Option<Option<L1Map<Address, Option<Wei>>>> {
        s.stage(g, supply, chain)
    }
}
