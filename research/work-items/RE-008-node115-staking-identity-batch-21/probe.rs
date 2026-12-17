//! One node #115 function from `l1/src/c_staking/jailing.rs`: drop the jail votes, jail
//! deadlines and manual unjails whose time has passed. Names are ours. "Contract" marks a stand-in
//! for a routine this packet does not match.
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
        #[inline]
        pub fn retain(&mut self, mut f: impl FnMut(&K, &mut V) -> bool) {
            match self {
                Self::Small(rows) => rows.retain_mut(|(k, v)| f(k, v)),
                Self::Large(tree) => tree.retain(f),
            }
            self.demote(32);
        }
    }
}

/// A process-wide value, forced on first use. It is not read here. The small
/// function in its own module is inlined late, as in the node.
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
pub mod jailing {
    use super::{Address, l1_map::L1Map, settings, time::Moment};
    use std::{collections::BTreeMap, hint::black_box, panic::Location};
    unsafe extern "Rust" {
        /// Contract: every proposed time has passed (0x4230410).
        safe fn all_passed(votes: &Votes, now: &Moment) -> bool;
        /// Contract: 300 seconds after `at` have passed (inside 0x454f870 and 0x3878630).
        safe fn cooled(at: &Moment, now: &Moment) -> bool;
    }
    /// What `take` gives back. Only the tag and the drop are constrained.
    pub enum Took {
        None,
        Some(BTreeMap<u64, u64>),
    }
    /// The votes against one validator. Only the size is constrained here.
    pub struct Votes {
        rows: L1Map<Address, Moment>,
        other: u64,
    }
    #[repr(C)]
    pub struct Tracker {
        a: [u64; 3],
        votes: L1Map<Address, Votes>,
    }
    #[repr(C)]
    pub struct Staking {
        a: [u64; 19],
        tracker: Tracker,
        b: [u64; 27],
        jailed_until: L1Map<Address, Moment>,
        unjailed_at: L1Map<Address, Moment>,
    }
    impl Tracker {
        /// Contract: take one validator's votes out.
        #[inline(never)]
        #[track_caller]
        fn take(&mut self, id: Address, n: usize) -> Took {
            black_box((&mut *self, &id, n, Location::caller()));
            black_box(Took::None)
        }
    }
    /// Keeps a tree drop out of line.
    #[unsafe(no_mangle)]
    pub fn keep_drop(x: BTreeMap<u64, u64>, y: BTreeMap<u64, u64>) {
        black_box(1);
        drop(x);
        black_box(2);
        drop(y);
    }
    /// Keeps `take`'s count and location as arguments.
    #[unsafe(no_mangle)]
    pub fn keep_take(t: &mut Tracker, id: Address) -> Took {
        t.take(id, 7)
    }
    impl Staking {
        /// 0x3c35fe0
        #[unsafe(no_mangle)]
        pub fn expire(&mut self, now: &Moment) {
            let expired: Vec<Address> =
                self.tracker.votes.iter().filter_map(|(k, v)| all_passed(v, now).then_some(*k)).collect();
            if !expired.is_empty() {
                settings::load();
            }
            for id in expired {
                self.tracker.take(id, 1);
            }
            self.jailed_until.retain(|_, until| {
                let keep = *now < *until;
                if !keep {
                    settings::load();
                }
                keep
            });
            self.unjailed_at.retain(|_, at| {
                let keep = !cooled(at, now);
                if !keep {
                    settings::load();
                }
                keep
            });
        }
    }
}
