//! One node #115 function from `l1/src/staking.rs`: take the governance proposals
//! whose end has come out of the map. Names are ours. "Contract" marks a stand-in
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
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[repr(transparent)]
pub struct ProposalId([u8; 32]);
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
    }
}
pub mod wei {
    #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
    pub struct Wei(pub u64);
}
pub mod governance {
    use super::{Address, ProposalId, l1_map::L1Map, time::Moment, wei::Wei};
    use std::{collections::BTreeMap, hint::black_box};
    unsafe extern "Rust" {
        /// Contract.
        safe fn grow_one(rows: &mut Vec<ProposalId>);
    }
    #[derive(Clone, Copy)]
    pub struct Vote {
        weight: Wei,
        choice: u8,
    }
    pub struct Proposal {
        title: String,
        description: String,
        end: Moment,
        votes: L1Map<Address, Vote>,
        user: Address,
        quorum: Wei,
        kind: u8,
    }
    #[repr(C)]
    pub struct Staking {
        a: [u64; 38],
        proposals: L1Map<ProposalId, Proposal>,
    }
    impl L1Map<ProposalId, Proposal> {
        /// Contract. Here, not in `l1_map`, so that the caller sees the key is only read.
        #[inline(never)]
        fn put(&mut self, id: ProposalId, p: Proposal) -> Option<Proposal> {
            let row = black_box((id.0, p));
            black_box(&mut *self);
            black_box(Some(row.1))
        }
    }
    /// Keeps the proposal's drop glue out of line.
    #[unsafe(no_mangle)]
    pub fn keep_drop_set(x: &mut Proposal, y: Proposal) {
        *x = y
    }
    /// Keeps the vote tree's iterator step out of line.
    #[unsafe(no_mangle)]
    pub fn keep_steps(x: BTreeMap<Address, Vote>) {
        for y in x {
            black_box(y);
        }
    }
    /// `Vec::push` with its growth path as a contract.
    #[inline]
    fn push_id(rows: &mut Vec<ProposalId>, id: ProposalId) {
        let n = rows.len();
        if n == rows.capacity() {
            grow_one(rows);
        }
        unsafe {
            rows.as_mut_ptr().add(n).write(id);
            rows.set_len(n + 1);
        }
    }
    impl Staking {
        /// 0x3c33520
        #[unsafe(no_mangle)]
        pub fn prune(&mut self, now: &Moment) -> L1Map<ProposalId, Proposal> {
            let mut expired = Vec::new();
            for (&id, proposal) in self.proposals.iter() {
                if *now >= proposal.end {
                    push_id(&mut expired, id);
                }
            }
            let mut out = L1Map::default();
            for id in expired {
                if let Some(proposal) = self.proposals.remove(&id) {
                    out.put(id, proposal);
                }
            }
            out
        }
    }
}
