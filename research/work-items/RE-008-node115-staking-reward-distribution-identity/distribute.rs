//! One node #115 function: the timed distribution of the staged validator rewards.
//!
//! Names are ours. "Contract" marks a stand-in for a routine this packet does not match, and
//! "Scaffolding" marks code that only sets the codegen-unit split or the import decisions.
#![allow(dead_code, improper_ctypes)]
use std::alloc::{GlobalAlloc, Layout};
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
/// Scaffolding: bulk that keeps a module in a codegen unit of its own.
macro_rules! bulk { ($($name:ident)*) => { $(
    pub fn $name(x: u64) {
        std::hint::black_box(x); std::hint::black_box(x); std::hint::black_box(x); std::hint::black_box(x); std::hint::black_box(x); std::hint::black_box(x); std::hint::black_box(x); std::hint::black_box(x); std::hint::black_box(x); std::hint::black_box(x); std::hint::black_box(x); std::hint::black_box(x); std::hint::black_box(x); std::hint::black_box(x); std::hint::black_box(x); std::hint::black_box(x); std::hint::black_box(x); std::hint::black_box(x); std::hint::black_box(x); std::hint::black_box(x); std::hint::black_box(x); std::hint::black_box(x); std::hint::black_box(x); std::hint::black_box(x); std::hint::black_box(x); std::hint::black_box(x); std::hint::black_box(x); std::hint::black_box(x); std::hint::black_box(x); std::hint::black_box(x); std::hint::black_box(x); std::hint::black_box(x); std::hint::black_box(x); std::hint::black_box(x); std::hint::black_box(x); std::hint::black_box(x); std::hint::black_box(x); std::hint::black_box(x); std::hint::black_box(x); std::hint::black_box(x);
    }
)* } }
pub(crate) use bulk;
/// Scaffolding: makes a stand-in too large for ThinLTO to import, as the node's callee is.
macro_rules! big { () => { big!(@ 0 0 0 0 0 0 0 0 0 0) }; (@ $($n:literal)*) => { $(
    big!(# $n);
)* }; (# $n:literal) => {
    std::hint::black_box(0u64);     std::hint::black_box(0u64);     std::hint::black_box(0u64);     std::hint::black_box(0u64);     std::hint::black_box(0u64);     std::hint::black_box(0u64);     std::hint::black_box(0u64);     std::hint::black_box(0u64);     std::hint::black_box(0u64);     std::hint::black_box(0u64);     std::hint::black_box(0u64);
} }
pub(crate) use big;

pub mod time {
    use std::num::NonZeroI32;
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
}
pub mod l1_map {
    super::bulk!(m0 m1 m2 m3 m4 m5 m6 m7 m8 m9 m10 m11 m12 m13 m14 m15 m16 m17 m18 m19 m20 m21 m22 m23 m24 m25 m26 m27 m28 m29 m30 m31 m32 m33 m34 m35 m36 m37 m38 m39 m40 m41 m42 m43 m44 m45 m46 m47 m48 m49 m50 m51 m52 m53 m54 m55 m56 m57 m58 m59);
    use std::collections::{BTreeMap, VecDeque, btree_map, vec_deque};
    pub enum L1Map<K, V> {
        Small(VecDeque<(K, V)>),
        Large(BTreeMap<K, V>),
    }
    pub enum Entry<'a, K, V> {
        Vacant(Vacant<'a, K, V>),
        Occupied(Occupied<'a, K, V>),
    }
    pub enum Vacant<'a, K, V> {
        Small {
            map: &'a mut VecDeque<(K, V)>,
            idx: usize,
            key: K,
        },
        Large(btree_map::VacantEntry<'a, K, V>),
    }
    pub enum Occupied<'a, K, V> {
        Small {
            map: &'a mut VecDeque<(K, V)>,
            idx: usize,
        },
        Large(btree_map::OccupiedEntry<'a, K, V>),
    }
    fn position<K: Ord, V>(d: &VecDeque<(K, V)>, k: &K) -> Result<usize, usize> {
        d.binary_search_by(|(x, _)| x.cmp(k))
    }
    impl<K: Ord, V> L1Map<K, V> {
        #[inline]
        pub fn contains_key(&self, k: &K) -> bool {
            match self {
                Self::Small(d) => position(d, k).is_ok(),
                Self::Large(m) => m.contains_key(k),
            }
        }
        pub fn get_mut(&mut self, k: &K) -> Option<&mut V> {
            match self {
                Self::Small(d) => match position(d, k) {
                    Ok(i) => d.get_mut(i).map(|(_, v)| v),
                    Err(_) => None,
                },
                Self::Large(m) => m.get_mut(k),
            }
        }
        #[inline]
        pub fn insert(&mut self, key: K, value: V) -> Option<V> {
            let put = |entry: Entry<'_, K, V>| match entry {
                Entry::Vacant(entry) => {
                    entry.insert(value);
                    None
                }
                Entry::Occupied(entry) => Some(std::mem::replace(entry.into_mut(), value)),
            };
            put(self.entry(key))
        }
        /// Back to a ring when a tree has become small.
        #[inline]
        fn demote(&mut self, n: usize) {
            if let Self::Large(tree) = self
                && tree.len() < n
            {
                *self = Self::Small(std::mem::take(tree).into_iter().collect());
            }
        }
        pub fn entry(&mut self, key: K) -> Entry<'_, K, V> {
            self.demote(32);
            let position = if let Self::Small(rows) = self {
                let position = position(rows, &key);
                if position.is_err() && rows.len() >= 64 {
                    *self = Self::Large(std::mem::take(rows).into_iter().collect());
                }
                Some(position)
            } else {
                None
            };
            match self {
                Self::Small(rows) => match position.expect("compact map was searched") {
                    Ok(idx) => Entry::Occupied(Occupied::Small { map: rows, idx }),
                    Err(idx) => Entry::Vacant(Vacant::Small {
                        map: rows,
                        idx,
                        key,
                    }),
                },
                Self::Large(tree) => match tree.entry(key) {
                    btree_map::Entry::Vacant(entry) => Entry::Vacant(Vacant::Large(entry)),
                    btree_map::Entry::Occupied(entry) => Entry::Occupied(Occupied::Large(entry)),
                },
            }
        }
    }
    impl<K, V> Default for L1Map<K, V> {
        fn default() -> Self {
            Self::Small(VecDeque::new())
        }
    }
    impl<'a, K: Ord, V> Entry<'a, K, V> {
        pub fn or_default(self) -> &'a mut V
        where
            V: Default,
        {
            match self {
                Self::Occupied(entry) => entry.into_mut(),
                Self::Vacant(entry) => entry.insert_entry(V::default()).into_mut(),
            }
        }
    }
    impl<'a, K: Ord, V> Occupied<'a, K, V> {
        #[inline(always)]
        pub fn into_mut(self) -> &'a mut V {
            match self {
                Self::Small { map, idx } => row_value(map, idx),
                Self::Large(entry) => entry.into_mut(),
            }
        }
    }
    /// The one bounds check that all ring borrows share (`entry.rs:64:17`).
    #[inline]
    fn row_value<'a, K, V>(map: &'a mut VecDeque<(K, V)>, idx: usize) -> &'a mut V {
        &mut map.get_mut(idx).expect("Out of bounds access").1
    }
    impl<'a, K: Ord, V> Vacant<'a, K, V> {
        #[inline(always)]
        pub fn insert(self, value: V) -> &'a mut V {
            match self.insert_entry(value) {
                Occupied::Small { map, idx } => row_value(map, idx),
                Occupied::Large(entry) => entry.into_mut(),
            }
        }
        #[inline(always)]
        pub fn insert_entry(self, value: V) -> Occupied<'a, K, V> {
            if let Self::Small { map, idx, key } = self {
                map.insert(idx, (key, value));
                return Occupied::Small { map, idx };
            }
            let Self::Large(entry) = self else {
                unreachable!()
            };
            Occupied::Large(entry.insert_entry(value))
        }
    }

    pub enum Iter<'a, K, V> {
        Small(vec_deque::Iter<'a, (K, V)>),
        Large(btree_map::Iter<'a, K, V>),
    }
    impl<'a, K, V> Iterator for Iter<'a, K, V> {
        type Item = (&'a K, &'a V);
        #[inline]
        fn next(&mut self) -> Option<Self::Item> {
            match self {
                Self::Small(r) => r.next().map(|(k, v)| (k, v)),
                Self::Large(r) => tree_step(r),
            }
        }
    }
    /// Contract: 0x37c3960, the tree iterator's step.
    pub fn tree_step<'a, K, V>(r: &mut btree_map::Iter<'a, K, V>) -> Option<(&'a K, &'a V)> {
        super::big!();
        r.next()
    }
    pub enum IntoIter<K, V> {
        Small(vec_deque::IntoIter<(K, V)>),
        Large(btree_map::IntoIter<K, V>),
    }
    impl<K, V> Iterator for IntoIter<K, V> {
        type Item = (K, V);
        #[inline]
        fn next(&mut self) -> Option<Self::Item> {
            match self {
                Self::Small(r) => r.next(),
                Self::Large(r) => r.next(),
            }
        }
    }
    impl<K, V> IntoIterator for L1Map<K, V> {
        type Item = (K, V);
        type IntoIter = IntoIter<K, V>;
        #[inline]
        fn into_iter(self) -> IntoIter<K, V> {
            match self {
                Self::Large(m) => IntoIter::Large(m.into_iter()),
                Self::Small(d) => IntoIter::Small(d.into_iter()),
            }
        }
    }
    impl<K: Ord, V> L1Map<K, V> {
        #[inline]
        fn rows(&self) -> Iter<'_, K, V> {
            match self {
                Self::Small(d) => Iter::Small(d.iter()),
                Self::Large(m) => Iter::Large(m.iter()),
            }
        }
        pub fn iter(&self) -> impl Iterator<Item = (&K, &V)> {
            self.rows().map(|(k, v)| (k, v))
        }
        pub fn get(&self, k: &K) -> Option<&V> {
            match self {
                Self::Small(d) => {
                    let i = position(d, k).ok()?;
                    d.get(i).map(|(_, v)| v)
                }
                Self::Large(m) => m.get(k),
            }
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
        /// Subtract `r`, at most down to zero, and return what was taken.
        pub fn take(&mut self, r: Wei) -> Wei {
            let before = *self;
            *self = before.minus(r);
            Wei(before.0 - self.0)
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
            if self
                .raw
                .compare_exchange_weak(0, 1, Acquire, Relaxed)
                .is_err()
            {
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
        fn or_make<F: FnOnce() -> Observer>(self, f: F) -> &'a mut Observer {
            super::big!();
            self.or_insert_with(f)
        }
    }
    pub fn secs(t: Instant) -> f64 {
        let s = t.elapsed().as_secs_f64();
        if s.is_finite() { s } else { 0.0 }
    }
    impl BucketGuard {
        /// Run the work if the period is due, and record how long it took.
        #[inline(never)]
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
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[repr(transparent)]
pub struct Address([u8; 20]);
pub mod staking {
    use super::{Address, guard::BucketGuard, l1_map::L1Map, time::Moment, wei::Wei};
    use std::collections::BTreeMap;
    use std::hint::black_box;
    use std::sync::LazyLock;
    use std::time::Instant;
    /// 0x70 bytes; `Ok(())` is 0x1a2. The payloads only make the drop glue large enough to stay a call.
    #[repr(u16)]
    pub enum UserError {
        First = 0,
        ReserveOverflow = 0xc3,
        A(Box<dyn Fn()>) = 0x3d,
        Wide([u128; 6]) = 0x50,
        B(String, Vec<[u64; 2]>) = 0x5a,
        C(Vec<u8>) = 0x77,
        D(String, String) = 0x94,
        E(Vec<u64>, String) = 0xb1,
        F(BTreeMap<u64, u64>) = 0xce,
        G(Vec<String>) = 0xeb,
        H(Box<dyn Fn(u8)>, String) = 0x108,
        I(BTreeMap<u32, String>) = 0x125,
        J(Vec<Vec<u8>>) = 0x142,
        K(String, u8, Vec<u32>) = 0x15f,
        L(std::sync::Arc<u64>) = 0x17c,
        M(std::io::Error) = 0x181,
        N(Vec<Box<dyn Fn(u16)>>, String, Vec<u16>) = 0x182,
        O(BTreeMap<u8, Vec<u8>>, String) = 0x183,
        P(std::rc::Rc<String>, Vec<u128>) = 0x184,
        Last = 0x1a1,
    }

    #[derive(Clone, Copy, Default)]
    #[repr(C)]
    pub struct Balance {
        wei: Wei,
        locked_until: Option<Moment>,
    }
    #[repr(C)]
    pub struct Profile {
        strings: [u64; 6],
        commission_bps: u64,
        tail: [u64; 4],
    }
    #[repr(C)]
    pub struct EpochStake {
        wei: Wei,
        min_wei: Wei,
        epoch: u64,
    }
    impl EpochStake {
        #[inline]
        fn at(&self, epoch: u64) -> Wei {
            if epoch == self.epoch {
                self.min_wei
            } else {
                self.wei
            }
        }
    }
    #[repr(C)]
    pub struct Stakes {
        by_user: L1Map<Address, EpochStake>,
        other: u64,
    }
    pub struct Reward {
        pub wei: Wei,
        pub user: Address,
        pub validator: Address,
        pub delegator: bool,
    }
    pub struct Context([u64; 16]);
    unsafe extern "Rust" {
        safe fn touch();
    }
    #[repr(C)]
    pub struct History {
        rows: L1Map<u64, [u64; 9]>,
        anchor: u64,
        b: [u64; 2],
    }
    impl History {
        /// Contract: 0x3be6f50.
        fn row(&self, round: u64) -> Option<(&u64, &[u64; 9])> {
            super::big!();
            black_box((self, round));
            touch();
            black_box(None)
        }
    }
    #[repr(C)]
    pub struct Staking {
        a: [u64; 9],
        history: History,
        round: u64,
        reserve: Option<Wei>,
        b: [u64; 7],
        profiles: L1Map<Address, Profile>,
        c: [u64; 4],
        stakes: L1Map<Address, Stakes>,
        d: [u64; 27],
        staged: L1Map<Address, Wei>,
        balances: L1Map<Address, Balance>,
    }
    /// Forced and not read by this body.
    static TRACE: LazyLock<Vec<Address>> = LazyLock::new(|| vec![Address([black_box(1); 20])]);
    /// Contract: 0x434f290 on this iterator.
    pub fn checked_sum<I: Iterator<Item = Wei>>(iter: I) -> Option<Wei> {
        super::big!();
        let mut sum = 0u64;
        for x in iter {
            sum = sum.checked_add(x.0)?;
        }
        Some(Wei(sum))
    }
    #[inline]
    fn stakes_of(stakes: &L1Map<Address, Stakes>, validator: Address) -> Option<&Stakes> {
        stakes.get(&validator)
    }
    /// Whether the balance is still locked; an expired lock is cleared.
    #[inline]
    fn locked(balances: &mut L1Map<Address, Balance>, user: &Address, now: &Moment) -> bool {
        if let Some(balance) = balances.get_mut(user) {
            if balance.locked_until.is_some_and(|until| *now < until) {
                return true;
            }
            balance.locked_until = None;
        }
        false
    }
    pub type Totals = L1Map<(Address, bool), Wei>;
    impl Staking {
        /// Contract: 0x3c37ae0.
        fn delegate_rewards(
            &mut self,
            chain: u8,
            context: &Context,
            rewards: Vec<Reward>,
        ) -> Totals {
            super::big!();
            black_box((self, chain, context));
            touch();
            black_box(&rewards);
            drop(rewards);
            black_box(L1Map::default())
        }
        fn credit_reserve(&mut self, wei: Wei) -> Result<(), UserError> {
            match &mut self.reserve {
                Some(reserve) => match reserve.0.checked_add(wei.0) {
                    Some(sum) => reserve.0 = sum,
                    None => return Err(UserError::ReserveOverflow),
                },
                None => self.reserve = Some(wei),
            }
            Ok(())
        }
        pub fn distribute(
            &mut self,
            g: BucketGuard,
            now: Moment,
            chain: u8,
            context: &Context,
        ) -> Option<Option<Totals>> {
            g.run(|| {
                let Some((&epoch, _)) = self.history.row(self.round) else {
                    self.staged = L1Map::default();
                    return None;
                };
                let reserve = self.reserve.as_mut()?;
                LazyLock::force(&TRACE);
                let start = Instant::now();
                let mut rewards = Vec::new();
                let mut returned = Wei(0);
                for (validator, amount) in std::mem::take(&mut self.staged) {
                    let mut left = amount;
                    'pay: {
                        let Some(profile) = self.profiles.get(&validator) else {
                            break 'pay;
                        };
                        let commission = amount.times(profile.commission_bps as f64 * 0.0001);
                        self.balances
                            .entry(validator)
                            .or_default()
                            .wei
                            .add(left.take(commission));
                        if commission != Wei(0) {
                            rewards.push(Reward {
                                wei: commission,
                                user: validator,
                                validator,
                                delegator: false,
                            });
                        }
                        let Some(stakes) = stakes_of(&self.stakes, validator) else {
                            break 'pay;
                        };
                        let Some(sum) =
                            checked_sum(stakes.by_user.iter().map(move |(_, s)| s.at(epoch)))
                        else {
                            break 'pay;
                        };
                        if sum == Wei(0) {
                            break 'pay;
                        }
                        let pool = left;
                        for (user, wei) in
                            stakes.by_user.iter().map(move |(u, s)| (*u, s.at(epoch)))
                        {
                            let payout = pool.times(wei.0 as f64 / sum.0 as f64);
                            self.balances
                                .entry(user)
                                .or_default()
                                .wei
                                .add(left.take(payout));
                            let mut wei = payout;
                            if locked(&mut self.balances, &user, &now) {
                                let bonus = Wei(payout.0 / 2);
                                self.balances
                                    .entry(user)
                                    .or_default()
                                    .wei
                                    .add(reserve.take(bonus));
                                wei = bonus.plus(payout);
                            }
                            if wei != Wei(0) {
                                rewards.push(Reward {
                                    wei,
                                    user,
                                    validator,
                                    delegator: true,
                                });
                            }
                        }
                    }
                    returned = returned.plus(left);
                }
                if let Err(error) = self.credit_reserve(returned) {
                    drop(error);
                }
                let totals = self.delegate_rewards(chain, context, rewards);
                let _ = start.elapsed();
                LazyLock::force(&TRACE);
                Some(totals)
            })
        }
    }
    /// Scaffolding: other users of the shared callees.
    #[unsafe(no_mangle)]
    pub fn users(
        e: UserError,
        f: UserError,
        m: &BTreeMap<Address, EpochStake>,
        n: &BTreeMap<Address, EpochStake>,
        o: BTreeMap<Address, Wei>,
    ) {
        drop(e);
        black_box(1);
        drop(f);
        let (mut a, mut b) = (m.iter(), n.iter());
        while let (Some(x), Some(y)) = (a.next(), b.next()) {
            black_box((x, y));
            black_box(a.next());
        }
        for x in o {
            black_box(x);
        }
    }
    #[unsafe(no_mangle)]
    pub fn distribute_rewards(
        g: BucketGuard,
        s: &mut Staking,
        now: Moment,
        chain: u8,
        context: &Context,
    ) -> Option<Option<Totals>> {
        s.distribute(g, now, chain, context)
    }
}
/// Scaffolding: more sorts, so that the sort code gets a codegen unit of its own.
pub mod sorts {
    macro_rules! sort { ($($name:ident $words:literal)*) => { $(
        #[unsafe(no_mangle)]
        pub fn $name(v: &mut Vec<[u64; $words]>) { v.sort_by_key(|x| (x[0] ^ $words, x[$words % 3])); }
    )* } }
    sort! { s3 3 s4 4 s5 5 s6 6 s7 7 s8 8 s9 9 s10 10 s11 11 s12 12 s13 13 s14 14 s15 15 s16 16 s17 17 s18 18 s19 19 s20 20 s21 21 s22 22 s23 23 s24 24 s25 25 s26 26 s27 27 }
}

/// Scaffolding: more vectors, so that `RawVec` code gets a codegen unit of its own.
pub mod vecs {
    macro_rules! vecs { ($($name:ident $n:literal)*) => { $(
        #[unsafe(no_mangle)]
        pub fn $name(mut v: Vec<[u16; $n]>, k: [u16; $n]) {
            v.push(k);
            v.shrink_to_fit();
        }
    )* } }
    vecs! { vec0 33 vec1 34 vec2 35 vec3 36 vec4 37 vec5 38 vec6 39 vec7 40 vec8 41 vec9 42 vec10 43 vec11 44 vec12 45 vec13 46 vec14 47 vec15 48 vec16 49 vec17 50 vec18 51 vec19 52 vec20 53 vec21 54 vec22 55 vec23 56 vec24 57 vec25 58 vec26 59 vec27 60 vec28 61 vec29 62 vec30 63 vec31 64 vec32 65 vec33 66 vec34 67 vec35 68 vec36 69 vec37 70 vec38 71 vec39 72 }
}
