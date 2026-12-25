//! All (user, id) pairs of two maps of maps.
use crate::map::{Address, L1Map};
use std::hint::black_box;
pub type A = L1Map<Address, L1Map<u64, [u64; 11]>>;
pub type B = L1Map<Address, L1Map<u64, [u64; 13]>>;
#[inline(never)]
pub fn weight(mut x: u64) -> u64 { filler!(x); filler!(x); filler!(x); filler!(x); x }
#[inline(never)]
pub fn all(a: &A, b: &B) -> Vec<(Address, u64)> {
    a.iter()
        .flat_map(|(user, m)| { let user = *user; m.iter().map(move |(k, _)| (user, *k)) })
        .chain(b.iter().flat_map(|(user, m)| { let user = *user; m.iter().map(move |(k, _)| (user, *k)) }))
        .collect()
}
