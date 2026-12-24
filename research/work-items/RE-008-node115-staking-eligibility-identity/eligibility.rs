//! One node #115 staking function: walk validators in order and keep the
//! eligible ones, up to a limit. Names are ours.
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
pub struct Wei(u64);

/// The node's map: a sorted ring while small, a B-tree once large.
pub mod l1_map {
    use std::collections::{BTreeMap, VecDeque};
    pub enum L1Map<K, V> {
        Small(VecDeque<(K, V)>),
        Large(BTreeMap<K, V>),
    }
    fn position<K: Ord, V>(rows: &VecDeque<(K, V)>, key: &K) -> Result<usize, usize> {
        rows.binary_search_by(|(k, _)| k.cmp(key))
    }
    impl<K: Ord, V> L1Map<K, V> {
        pub fn get(&self, key: &K) -> Option<&V> {
            match self {
                Self::Small(rows) => match position(rows, key) {
                    Ok(at) => rows.get(at).map(|(_, value)| value),
                    Err(_) => None,
                },
                Self::Large(tree) => tree.get(key),
            }
        }
        #[inline]
        pub fn contains_key(&self, key: &K) -> bool {
            match self {
                Self::Small(rows) => position(rows, key).is_ok(),
                Self::Large(tree) => tree.contains_key(key),
            }
        }
    }
}

/// Stake by owner, then by validator.
pub mod delegations {
    use super::{Address, l1_map::L1Map};
    pub type Row = L1Map<Address, [u64; 3]>;
    pub fn find(rows: &L1Map<Address, Row>, owner: Address) -> Option<&Row> {
        rows.get(&owner)
    }
    // Scaffolding: other users that keep the tree search a shared function.
    #[unsafe(no_mangle)]
    pub fn has_owner(rows: &L1Map<Address, Row>, owner: &Address) -> bool {
        rows.contains_key(owner)
    }
    #[unsafe(no_mangle)]
    pub fn has_owners(rows: &L1Map<Address, Row>, a: &Address, b: &Address) -> bool {
        rows.get(a).is_some() && rows.get(b).is_some()
    }
}

pub mod eligibility {
    use super::{Address, Wei, delegations, l1_map::L1Map};
    use std::collections::BTreeSet;
    #[repr(C)]
    pub struct State {
        before: [u64; 26],
        profiles: L1Map<Address, [u64; 11]>,
        delegations: L1Map<Address, delegations::Row>,
        between: [u64; 63],
        min_self_stake: Wei,
    }
    #[unsafe(no_mangle)]
    pub fn eligible(
        rows: Vec<(Address, Wei)>,
        state: &State,
        exempt: &BTreeSet<Address>,
        any_stake: &mut bool,
        limit: usize,
    ) -> Vec<(Address, Wei)> {
        rows.into_iter()
            .filter_map(|mut row| {
                let (validator, stake) = row;
                if !state.profiles.contains_key(&validator) {
                    return None;
                }
                if !exempt.contains(&validator) && state.min_self_stake != Wei(0) {
                    let own = delegations::find(&state.delegations, row.0)?.get(&validator)?;
                    if Wei(own[0]) < state.min_self_stake {
                        return None;
                    }
                }
                if stake != Wei(0) {
                    *any_stake = true;
                }
                // Writing the key back gives the node's separate output tuple.
                row.0 = validator;
                Some((row.0, stake))
            })
            .take(limit)
            .collect()
    }
}

/// Scaffolding: unrelated ring users that set the codegen-unit split.
pub mod padding {
    use std::{collections::VecDeque, hint::black_box};
    macro_rules! rings {
        ($($name:ident $n:literal),*) => { $(
            #[unsafe(no_mangle)]
            pub fn $name(rows: &mut VecDeque<([u8; $n], u64)>, key: &[u8; $n]) -> usize {
                let at = rows.binary_search_by(|row| row.0.cmp(key));
                rows.make_contiguous();
                rows.rotate_left(3);
                rows.insert(1, black_box((*key, 2)));
                rows.remove(2);
                match at { Ok(at) | Err(at) => at }
            }
        )* };
    }
    rings!(
        q0 3, q1 4, q2 5, q3 6, q4 7, q5 8, q6 9, q7 10, q8 11, q9 12,
        q10 13, q11 14, q12 15, q13 16, q14 17, q15 18, q16 19, q17 20, q18 21, q19 22
    );
}
