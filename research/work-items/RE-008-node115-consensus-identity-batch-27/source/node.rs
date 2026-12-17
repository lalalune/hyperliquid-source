//! Model of node #115 `consensus/latency_samplers.rs`. MIT. Names are descriptive.
use rules::*;
use std::alloc::{GlobalAlloc, Layout};
use std::collections::{btree_map, BTreeMap, VecDeque};
use std::hint::black_box;

/// Sized jemalloc entry points under their prefixed names. Alignments of at most
/// sixteen bytes that do not exceed the size need no flags.
struct SizedAlloc;

extern "C" {
    fn _rjem_malloc(size: usize) -> *mut u8;
    fn _rjem_mallocx(size: usize, flags: i32) -> *mut u8;
    fn _rjem_realloc(ptr: *mut u8, size: usize) -> *mut u8;
    fn _rjem_rallocx(ptr: *mut u8, size: usize, flags: i32) -> *mut u8;
    fn _rjem_sdallocx(ptr: *mut u8, size: usize, flags: i32);
}

#[inline(always)]
fn align_flags(layout: &Layout) -> i32 {
    if layout.align() <= 16 && layout.align() <= layout.size() {
        0
    } else {
        layout.align().trailing_zeros() as i32
    }
}

unsafe impl GlobalAlloc for SizedAlloc {
    #[inline]
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        match align_flags(&layout) {
            0 => _rjem_malloc(layout.size()),
            flags => _rjem_mallocx(layout.size(), flags),
        }
    }
    #[inline]
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        _rjem_sdallocx(ptr, layout.size(), align_flags(&layout))
    }
    #[inline]
    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, size: usize) -> *mut u8 {
        match align_flags(&Layout::from_size_align_unchecked(size, layout.align())) {
            0 => _rjem_realloc(ptr, size),
            flags => _rjem_rallocx(ptr, size, flags),
        }
    }
}

#[global_allocator]
static ALLOC: SizedAlloc = SizedAlloc;

pub mod map {
    use super::*;

    /// A map kept as a sorted ring while it is small, 32 bytes.
    pub enum L1Map<K, V> {
        Small(VecDeque<(K, V)>),
        Large(BTreeMap<K, V>),
    }
    pub enum Occupied<'a, K, V> {
        Small(&'a mut VecDeque<(K, V)>, usize),
        Large(btree_map::OccupiedEntry<'a, K, V>),
    }
    pub enum Vacant<'a, K, V> {
        Small(&'a mut VecDeque<(K, V)>, usize, K),
        Large(btree_map::VacantEntry<'a, K, V>),
    }
    /// A place in the map, 40 bytes.
    pub enum Entry<'a, K, V> {
        Occupied(Occupied<'a, K, V>),
        Vacant(Vacant<'a, K, V>),
    }
    impl<K: Ord + Copy, V> L1Map<K, V> {
        /// Finds the place of a key. The target first turns a full ring into a tree, which is left out.
        #[inline(never)]
        pub fn entry(&mut self, key: K) -> Entry<'_, K, V> {
            match self {
                L1Map::Small(ring) => match ring.binary_search_by(|(k, _)| k.cmp(&key)) {
                    Ok(at) => Entry::Occupied(Occupied::Small(ring, at)),
                    Err(at) => Entry::Vacant(Vacant::Small(ring, at, key)),
                },
                L1Map::Large(tree) => match tree.entry(key) {
                    btree_map::Entry::Occupied(entry) => Entry::Occupied(Occupied::Large(entry)),
                    btree_map::Entry::Vacant(entry) => Entry::Vacant(Vacant::Large(entry)),
                },
            }
        }
    }
    impl<'a, K: Ord, V> Entry<'a, K, V> {
        /// The value at this place, made first if there is none.
        #[inline(never)]
        pub fn or_insert_with(self, value: impl FnOnce() -> V) -> &'a mut V {
            match self {
                Entry::Occupied(Occupied::Small(ring, at)) => &mut ring[at].1,
                Entry::Occupied(Occupied::Large(entry)) => entry.into_mut(),
                Entry::Vacant(entry) => {
                    let value = value();
                    match entry {
                        Vacant::Small(ring, at, key) => {
                            ring.insert(at, (key, value));
                            &mut ring[at].1
                        }
                        Vacant::Large(entry) => entry.insert(value),
                    }
                }
            }
        }
    }
}

pub mod latency_samplers {
    use super::map::L1Map;
    use super::*;

    #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
    pub enum Sample {
        HandleStateInput(Input),
        HandleAllStateInputs,
        BlockGap,
        WallClockBlockGap,
        TxCommit,
        ExpensiveStatus,
    }
    pub struct LatencySamplers {
        samplers: L1Map<Sample, Sampler>,
    }
    impl LatencySamplers {
        #[inline(never)]
        pub fn record(&mut self, sample: Sample, seconds: f64) {
            let (name, fine, rare) = match &sample {
                Sample::HandleStateInput(input) => (format!("HandleStateInput::{input:?}"), true, false),
                Sample::HandleAllStateInputs => ("HandleAllStateInputs".to_string(), true, true),
                Sample::BlockGap => ("BlockGap".to_string(), false, false),
                Sample::WallClockBlockGap => ("WallClockBlockGap".to_string(), false, false),
                Sample::TxCommit => ("TxCommit".to_string(), false, false),
                Sample::ExpensiveStatus => ("ExpensiveStatus".to_string(), true, false),
            };
            let name = format!("consensus/{name}");
            let sampler = self.samplers.entry(sample).or_insert_with(|| Sampler::new(&name, fine, rare));
            if !rare || one_in(50) {
                sampler.record(seconds, 1);
            }
        }
    }
}

fn main() {
    black_box(latency_samplers::LatencySamplers::record as fn(_, _, _));
}
