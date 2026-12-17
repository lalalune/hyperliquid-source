//! One node #115 function from the staking module: the staking part of the end of a block. Names are
//! ours. "Contract" marks a stand-in for a routine this packet does not match. Each stand-in calls an
//! external function, because the routine it stands for can unwind.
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
/// Filler for the rest of a module. The node is built with cargo's default codegen units, where rustc
/// merges small modules into one unit. This keeps `guard` and `staking` apart, as in the node.
macro_rules! rest {
    ($name:ident: $($i:literal)*) => {
        #[unsafe(no_mangle)]
        pub fn $name(v: &mut [u64]) {
            $(v[$i] = v[$i + 1].wrapping_mul($i + 3) ^ v[$i + 2];)*
        }
    };
}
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
    impl Date {
        fn year(self) -> i32 {
            self.0.get() >> 13
        }
        fn ordinal(self) -> u32 {
            ((self.0.get() & 0x1ff0) >> 4) as u32
        }
        /// As in chrono.
        fn days(self) -> i32 {
            let mut year = self.year() - 1;
            let mut days = 0;
            if year < 0 {
                let excess = 1 + (-year) / 400;
                year += excess * 400;
                days -= excess * 146_097;
            }
            let div_100 = year / 100;
            days += ((year * 1461) >> 2) - div_100 + (div_100 >> 2);
            days + self.ordinal() as i32
        }
    }
    impl Moment {
        #[inline]
        fn timestamp(&self) -> i64 {
            (self.date.days() as i64 - 719_163) * 86_400 + self.time.secs as i64
        }
        #[inline]
        fn subsec(&self) -> u32 {
            self.time.frac / 1_000_000
        }
        #[inline]
        pub fn millis(&self) -> i64 {
            let as_ms = self.timestamp() * 1000;
            as_ms + self.subsec() as i64
        }
    }
}
/// The node's map: a sorted ring while small, a B-tree once large. Method forms
/// follow RE-001-node115-alt-l1map-rows.
pub mod l1_map {
    use std::collections::{BTreeMap, VecDeque, btree_map, vec_deque};
    pub enum L1Map<K, V> {
        Small(VecDeque<(K, V)>),
        Large(BTreeMap<K, V>),
    }
    impl<K, V> Default for L1Map<K, V> {
        fn default() -> Self {
            Self::Small(VecDeque::new())
        }
    }
    /// Contract.
    #[inline(never)]
    fn tree_step<'a, K, V>(r: &mut btree_map::Iter<'a, K, V>) -> Option<(&'a K, &'a V)> {
        r.next()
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
        #[inline]
        fn size_hint(&self) -> (usize, Option<usize>) {
            match self {
                Self::Small(r) => r.size_hint(),
                Self::Large(r) => r.size_hint(),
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
        /// Back to a ring when a tree has become small.
        #[inline]
        fn demote(&mut self, n: usize) {
            if let Self::Large(tree) = self
                && tree.len() < n
            {
                *self = Self::Small(std::mem::take(tree).into_iter().collect());
            }
        }
        /// A ring without the key returns before the size check.
        #[inline]
        pub fn remove(&mut self, key: &K) -> Option<V> {
            let removed = match self {
                Self::Small(rows) => {
                    let idx = rows.binary_search_by(|(k, _)| k.cmp(key)).ok()?;
                    rows.remove(idx).map(|(_, value)| value)
                }
                Self::Large(tree) => tree.remove(key),
            };
            self.demote(32);
            removed
        }
        #[inline]
        pub fn last(&self) -> Option<(&K, &V)> {
            match self {
                Self::Small(d) => d.back().map(|(k, v)| (k, v)),
                Self::Large(m) => m.last_key_value(),
            }
        }
    }
}

/// A process-wide value, forced on first use. It is not read here.
pub mod settings {
    use std::sync::LazyLock;
    unsafe extern "Rust" {
        safe fn initial() -> [u64; 3];
    }
    static FLAG: LazyLock<[u64; 3]> = LazyLock::new(|| initial());
    pub fn load() {
        LazyLock::force(&FLAG);
    }
}
pub mod wei {
    #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
    pub struct Wei(pub u64);
}
pub mod guard {
    rest!(rest_of_guard: 0 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29);
    use super::time::Moment;
    use std::{hint::black_box, num::NonZeroU64};
    #[repr(C)]
    pub struct BucketGuard {
        name: &'static str,
        a: f64,
        b: f64,
        due: bool,
    }
    #[repr(C)]
    pub struct Timer {
        period: NonZeroU64,
        last: u64,
    }
    impl Timer {
        pub fn guard(&mut self, now: Moment, name: &'static str) -> BucketGuard {
            let bucket = now.millis().max(0) as u64 / self.period;
            let due = bucket > self.last;
            if due {
                self.last = bucket;
            }
            BucketGuard { name, a: 0.01, b: 0.05, due }
        }
    }
    impl BucketGuard {
        /// Contract.
        #[inline(never)]
        pub fn run<R>(self, f: impl FnOnce() -> R) -> Option<R> {
            if black_box(self).due { Some(f()) } else { None }
        }
    }
}
pub mod staking {
    rest!(rest_of_staking: 0 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31 32 33 34 35 36 37 38 39 40 41 42 43 44 45 46 47 48 49 50 51 52 53 54 55 56 57 58 59 60 61 62 63 64 65 66 67 68 69 70 71 72 73 74 75 76 77 78 79 80 81 82 83 84 85 86 87 88 89 90 91 92 93 94 95 96 97 98 99 100 101 102 103 104 105 106 107 108 109 110 111 112 113 114 115 116 117 118 119);
    use super::{Address, guard::*, l1_map::L1Map, settings, time::Moment, wei::Wei};
    use std::{collections::BTreeSet, hint::black_box};
    pub type Staged = L1Map<Address, Option<Wei>>;
    pub type Paid = L1Map<Address, Option<u128>>;
    #[repr(C)]
    pub struct Context {
        a: [u64; 6],
        round: u64,
        b: [u64; 5],
        now: Moment,
    }
    #[repr(C)]
    pub struct Epochs {
        rows: L1Map<u64, [u64; 9]>,
        other: u64,
        period: u64,
        keep: u64,
    }
    pub struct Pending([u64; 6]);
    pub struct Runtime {
        retired: u64,
        rest: [u64; 3],
    }
    #[repr(C)]
    pub struct Staking {
        a: [u64; 9],
        epochs: Epochs,
        round: u64,
        b: [u64; 25],
        pending: Pending,
        jailed: BTreeSet<Address>,
        c: [u64; 10],
        leaving: L1Map<Address, Runtime>,
        d: [u64; 20],
        decay: Timer,
        stage: Timer,
        distribute: Timer,
    }
    impl Staking {
        #[inline]
        fn decay_stakes(&mut self, now: Moment) {
            let g = self.decay.guard(now, "decay_staking");
            g.run(|| decay(self));
        }

        /// Drop the leaving signers whose last epoch is before the current one.
        #[inline]
        fn forget_leaving(&mut self) {
            if let Some((&epoch, _)) = self.epochs.at(self.round) {
                let gone: Vec<Address> =
                    self.leaving.iter().filter_map(|(k, v)| (v.retired < epoch).then_some(*k)).collect();
                for id in gone {
                    settings::load();
                    self.leaving.remove(&id);
                    self.jailed.remove(&id);
                }
            }
        }
    }
    impl Epochs {
        /// Contract.
        #[inline(never)]
        fn at(&self, round: u64) -> Option<(&u64, &[u64; 9])> {
            find(black_box(self), round)
        }
        fn due(&self, round: u64) -> bool {
            match self.rows.last() {
                Some((&last, _)) => {
                    let (next, wrapped) = self.period.overflowing_add(last);
                    round >= if wrapped { self.period.saturating_add(last) } else { next }
                }
                None => true,
            }
        }
    }
    impl Pending {
        /// Contract.
        #[inline(never)]
        fn release(&mut self, round: u64) {
            free(black_box(self), round);
        }
    }
    unsafe extern "Rust" {
        safe fn find(e: &Epochs, round: u64) -> Option<(&u64, &[u64; 9])>;
        safe fn free(p: &mut Pending, round: u64);
        safe fn take(s: &mut Staking, round: u64);
        safe fn stage(s: &mut Staking, supply: Option<u64>, chain: u8) -> Option<Staged>;
        safe fn pay(s: &mut Staking, now: Moment, chain: u8, at: &Context) -> Option<Paid>;
        safe fn decay(s: &mut Staking);
    }
    impl Staking {
        /// Contract.
        #[inline(never)]
        fn snapshot(&mut self, round: u64) {
            take(black_box(self), round);
        }
        #[inline]
        fn stage_rewards(&mut self, now: Moment, chain: u8, supply: Option<u64>) -> Option<Staged> {
            let g = self.stage.guard(now, "c_staking_stage_reward");
            g.run(|| stage(self, supply, chain)).flatten()
        }
        #[inline]
        fn pay_rewards(&mut self, chain: u8, at: &Context) -> Option<Paid> {
            let now = at.now;
            let g = self.distribute.guard(now, "c_staking_distribute_staged_rewards");
            g.run(|| pay(self, now, chain, at)).flatten()
        }
        #[unsafe(no_mangle)]
        pub fn end_block(
            &mut self,
            chain: u8,
            at: &Context,
            supply: Option<u64>,
        ) -> (Option<Staged>, Option<Paid>) {
            let now = at.now;
            let round = at.round;
            let staged = self.stage_rewards(now, chain, supply);
            let paid = self.pay_rewards(chain, at);
            self.pending.release(round);
            if self.epochs.due(round) {
                self.snapshot(round);
            }
            self.forget_leaving();
            self.decay_stakes(now);
            (staged, paid)
        }
    }
}
