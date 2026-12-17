//! Key sets for actions that use one optional token index, and a four-word collector.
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
    NoToken = 0x10a,
    Last = 0x1a1,
}
pub type Keys = Result<BTreeSet<Key>, Error>;

#[repr(C)]
pub struct State { head: [u8; 0x80], token: Option<usize> }

#[inline(never)]
pub fn keys_inline(_: &u64, s: &State) -> Keys {
    let mut keys = BTreeSet::new();
    let token = s.token.ok_or(Error::NoToken)?;
    keys.insert(Key::Token(token));
    Ok(keys)
}

/// The same selector with the set insert left as a call.
#[inline(never)]
pub fn keys_call(_: &u64, s: &State) -> Keys {
    let mut keys = BTreeSet::new();
    insert(&mut keys, Key::Token(s.token.ok_or(Error::NoToken)?));
    Ok(keys)
}
#[inline(never)]
fn insert(keys: &mut BTreeSet<Key>, key: Key) -> bool { keys.insert(key) }

unsafe extern "Rust" {
    fn market(asset: u32, first: &u64, second: &u64) -> Result<Market, Error>;
}
#[repr(C)]
pub struct Row<const A: usize, const B: usize> { a: [u64; A], asset: u32, b: [u64; B] }
fn markets<'a, const A: usize, const B: usize>(
    rows: &'a [Row<A, B>], first: &'a u64, second: &'a u64,
) -> impl Iterator<Item = Result<Key, Error>> + 'a {
    rows.iter().map(move |r| unsafe { market(r.asset, first, second) }.map(Key::Market))
}
#[inline(never)]
fn select<const A: usize, const B: usize>(rows: &[Row<A, B>], first: &u64, second: &u64) -> Keys { markets(rows, first, second).collect() }

// Further users, so that the shared helpers are not folded into a single caller.
#[inline(never)]
fn select_more<const A: usize, const B: usize>(rows: &[Row<A, B>], first: &u64, second: &u64) -> Keys {
    let set: Keys = markets(rows, first, second).collect();
    let mut set = set?;
    insert(&mut set, Key::Outcome);
    Ok(set)
}
#[inline(never)]
fn extend(set: &mut BTreeSet<Key>, other: BTreeSet<Key>) { set.extend(other) }
#[inline(never)]
fn release(set: BTreeSet<Key>) { drop(set) }
#[inline(never)]
fn three(set: &mut BTreeSet<Key>, a: usize) {
    set.insert(Key::Token(a));
    set.insert(Key::Dex(a));
    set.insert(Key::Outcome);
}
#[inline(never)]
fn mix(set: BTreeSet<Key>) -> usize {
    set.into_iter().fold(0, |n, k| if let Key::Dex(d) = k { n ^ d } else { n })
}
#[inline(never)]
fn drop_error(e: Error) { drop(e) }

fn main() {
    black_box((keys_inline as *const (), keys_call as *const (), insert as *const ()));
    black_box((select::<7, 2> as *const (), select_more::<7, 2> as *const ()));
    black_box((select::<6, 2> as *const (), select_more::<6, 2> as *const ()));
    black_box((extend as *const (), release as *const ()));
    black_box((three as *const (), mix as *const (), drop_error as *const ()));
}
