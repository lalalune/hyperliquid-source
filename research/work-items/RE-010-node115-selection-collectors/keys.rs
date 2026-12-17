//! Admission-key sets. `collect` and `insert` are the standard library's own generics.
#![allow(dead_code, improper_ctypes)]
use std::collections::{BTreeMap, BTreeSet};
use std::hint::black_box;

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[derive(Copy, Clone, Eq, PartialEq, Ord, PartialOrd)]
pub enum Market { Perp(usize), Spot(usize) }
#[derive(Copy, Clone, Eq, PartialEq, Ord, PartialOrd)]
pub enum Key { Dex(usize), Market(Market), Token(usize), Outcome, Explicit(bool) }

/// 112 bytes. The owned variants make the drop glue large enough to stay a call.
#[repr(u16)]
pub enum Error {
    Other([u128; 6]),
    Texts(Vec<String>) = 1,
    Table(BTreeMap<u64, String>) = 2,
    Boxed(Box<String>, String) = 3,
    Last = 0x1a1,
}
pub type Keys = Result<BTreeSet<Key>, Error>;

unsafe extern "Rust" {
    fn market(asset: u32, context: &u64) -> Result<Market, Error>;
}
#[repr(C)]
pub struct Row<const A: usize, const B: usize> { a: [u64; A], asset: u32, b: [u64; B] }

fn markets<'a, const A: usize, const B: usize>(
    rows: &'a [Row<A, B>], context: &'a u64,
) -> impl Iterator<Item = Result<Key, Error>> + 'a {
    rows.iter().map(move |r| unsafe { market(r.asset, context) }.map(Key::Market))
}
#[inline(never)]
fn select<const A: usize, const B: usize>(rows: &[Row<A, B>], context: &u64) -> Keys {
    markets(rows, context).collect()
}
#[inline(never)]
fn select_more<const A: usize, const B: usize>(rows: &[Row<A, B>], context: &u64) -> Keys {
    let set: Keys = markets(rows, context).collect();
    let mut set = set?;
    set.insert(Key::Outcome);
    Ok(set)
}
#[inline(always)]
fn users<const A: usize, const B: usize>() {
    black_box((select::<A, B> as *const (), select_more::<A, B> as *const ()));
}
// Further users, so that the shared helpers are not folded into a single caller.
#[inline(never)]
fn extend(set: &mut BTreeSet<Key>, other: BTreeSet<Key>) { set.extend(other) }
#[inline(never)]
fn mix(set: BTreeSet<Key>) -> usize {
    set.into_iter().fold(0, |n, k| if let Key::Dex(d) = k { n ^ d } else { n })
}
#[inline(never)]
fn release(set: BTreeSet<Key>) { drop(set) }

fn main() {
    // Each request type has its own row size, so each one gets its own collector.
    users::<7, 2>();
    users::<6, 2>();
    users::<5, 2>();
    users::<4, 2>();
    users::<8, 2>();
    users::<9, 2>();
    users::<10, 2>();
    users::<11, 2>();
    black_box((extend as *const (), mix as *const (), release as *const ()));
}
