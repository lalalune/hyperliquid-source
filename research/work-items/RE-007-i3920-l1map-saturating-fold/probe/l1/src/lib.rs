//! Saturating sum of one u64 field over all values of an L1Map (node 115, issue 3920). Clean-room, MIT.
//!
//! Node 115 keeps five out-of-line copies of this fold, one per caller:
//!   0x294ab40, 0x294b390 (24-byte key, 32-byte value, field at value+24, tree step 0x2385b20)
//!   0x543d4c0, 0x543d630 (same layout, tree step 0x51356d0)
//!   0x294b500 (u64 key, 24-byte value, field at value+16, tree step 0x2388be0)
//! In node 115 the out-of-line function is the fold of Map<Iter, F> (it copies the iterator into its
//! own frame before folding). Here sum_values is the never-inlined function that holds the same body.
//! The key and value types are layout stand-ins: only the sizes and the summed field offset are known.
use base::{Iter, L1Map};
use std::collections::BTreeMap;

pub struct KeyA(pub [u64; 3]);
pub struct ValA { pub other: [u64; 3], pub amount: u64 }
pub struct KeyB(pub [u64; 3]);
pub struct ValB { pub other: [u64; 3], pub amount: u64 }
pub struct ValC { pub other: [u64; 2], pub amount: u64 }

/// The overflow idiom also used in src/node115-consensus/src/proposer/history.rs and
/// RE-008-node115-validator-weight-folds: it keeps two cmovb on the same carry.
#[inline]
fn add(sum: u64, n: u64) -> u64 {
    #[cfg(plain_sat)]
    {
        sum.saturating_add(n)
    }
    #[cfg(not(plain_sat))]
    {
        let (next, overflow) = sum.overflowing_add(n);
        if overflow { sum.saturating_add(n) } else { next }
    }
}

#[cfg(not(direct_iter))]
#[inline(never)]
pub fn sum_values<'a, K, V, F: FnMut((&'a K, &'a V)) -> u64>(rows: std::iter::Map<Iter<'a, K, V>, F>, init: u64) -> u64 {
    rows.fold(init, add)
}

/// Control: fold the map iterator itself (no Map adapter, so no copy of the iterator): 280 bytes.
#[cfg(direct_iter)]
#[inline(never)]
pub fn sum_values<'a, K, V, F: FnMut((&'a K, &'a V)) -> u64>(rows: Iter<'a, K, V>, mut f: F, init: u64) -> u64 {
    rows.fold(init, |acc, x| add(acc, f(x)))
}

#[cfg(not(direct_iter))]
macro_rules! total {
    ($m:expr, $init:expr) => { sum_values($m.iter().map(|(_, v)| v.amount), $init) };
}
#[cfg(direct_iter)]
macro_rules! total {
    ($m:expr, $init:expr) => { sum_values($m.iter(), |(_, v)| v.amount, $init) };
}

#[inline(never)]
pub fn total_a1(m: &L1Map<KeyA, ValA>, init: u64) -> u64 { total!(m, init) }
#[inline(never)]
pub fn total_a2(m: &L1Map<KeyA, ValA>, init: u64) -> u64 { total!(m, init) }
#[inline(never)]
pub fn total_b1(m: &L1Map<KeyB, ValB>, init: u64) -> u64 { total!(m, init) }
#[inline(never)]
pub fn total_b2(m: &L1Map<KeyB, ValB>, init: u64) -> u64 { total!(m, init) }
#[inline(never)]
pub fn total_c(m: &L1Map<u64, ValC>, init: u64) -> u64 { total!(m, init) }

/// Other users of the tree steps (build device: node 115 calls them from many functions).
#[inline(never)]
pub fn first_two_a(m: &BTreeMap<KeyA, ValA>) -> Option<u64> { let mut i = m.iter(); let a = i.next()?; let b = i.next()?; Some(a.1.amount ^ b.1.other[0]) }
#[inline(never)]
pub fn first_two_b(m: &BTreeMap<KeyB, ValB>) -> Option<u64> { let mut i = m.iter(); let a = i.next()?; let b = i.next()?; Some(a.1.amount ^ b.1.other[0]) }
#[inline(never)]
pub fn first_two_c(m: &BTreeMap<u64, ValC>) -> Option<u64> { let mut i = m.iter(); let a = i.next()?; let b = i.next()?; Some(a.1.amount ^ b.1.other[0]) }
