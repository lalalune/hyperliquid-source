//! RE-009 #3923. Independent model of the collectors 0x2357040 and 0x5b7a830 of node #115. MIT.
//! Only machine code is compared; names are descriptive. The library code comes from rustc's own std.
#![allow(dead_code)]
#[macro_use]
mod other;
mod l1_map;
mod second;

use l1_map::Rows;
use registry::{Address, Error, Key, Registry};
use std::collections::btree_map;

#[global_allocator]
static ALLOC: allocator::Jemalloc = allocator::Jemalloc;

/// The 72-byte value of a signer.
pub type Vote = [u64; 9];

/// Signers by address instead of by signing key. A key that the registry does not know at this epoch is left out.
#[inline(always)]
pub fn by_address(rows: Rows<Key, Vote>, registry: &Registry, epoch: &u64) -> Vec<(Address, Vote)> {
    rows.filter_map(|row| registry.address(row.0, *epoch).map(|address| (address, row.1))).collect()
}

#[inline(never)]
pub fn first(rows: Rows<Key, Vote>, registry: &Registry, epoch: &u64) -> Vec<(Address, Vote)> {
    by_address(rows, registry, epoch)
}

/// Other users of the vector growth and of the error's destructor, so that both stay general functions.
#[inline(never)]
fn reserve(n: usize, a: &mut Vec<u32>, b: &mut Vec<[u16; 3]>) {
    a.reserve(n);
    b.reserve(n);
}
#[inline(never)]
fn clear(e: &mut Option<Error>) {
    *e = None;
}

#[cfg(not(feature = "second_set"))]
#[inline(never)]
fn unrelated(x: &mut [u64]) -> u64 {
    let mut s = 0u64;
    ten_steps!(x, s);
    ten_steps!(x, s);
    ten_steps!(x, s);
    ten_steps!(x, s);
    ten_steps!(x, s);
    ten_steps!(x, s);
    s
}

fn main() {
    use std::hint::black_box as keep;
    keep(first as fn(_, _, _) -> _);
    keep(second::second as fn(_, _, _, _) -> _);
    keep(reserve as fn(_, _, _));
    keep(clear as fn(_));
    keep(l1_map::unrelated as fn(_) -> _);
    #[cfg(feature = "second_set")]
    keep(second::unrelated as fn(_) -> _);
    #[cfg(not(feature = "second_set"))]
    keep(unrelated as fn(_) -> _);
    keep(btree_map::IntoIter::<Key, Vote>::next as fn(&mut _) -> _);
    keep(std::ptr::drop_in_place::<Rows<Key, Vote>> as unsafe fn(_));
    keep(std::ptr::drop_in_place::<Error> as unsafe fn(_));
}
