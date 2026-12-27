//! Rows of one user over a nested L1 map, collected into a Vec: function 0x235f5f0 of node #115. MIT.
//!
//! All names are ours. Two parts are build devices and say nothing about the node, see the README:
//! `Watched` with its empty `watch::item`, and the other users of the tree iterator in `other_users`.
#![allow(unsafe_op_in_unsafe_fn)]
mod jem;
#[allow(dead_code)]
#[path = "../../../../src/node115-base/src/l1_map.rs"]
mod l1_map;
mod map_iter;
mod watch;

use l1_map::L1Map;
use std::collections::BTreeMap;
use std::hint::black_box;

#[global_allocator]
static ALLOCATOR: jem::Jem = jem::Jem;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Address(pub [u8; 20]);

/// Twelve bytes with the alignment of a u32; the meaning is unknown.
pub type Payload = [u32; 3];
/// The value of the inner one-key map: rows by user, then 32 bytes that this function does not read.
pub type Table = (L1Map<Address, Payload>, [u64; 4]);
/// A 40-byte value of the outer map; the last word is not read here.
pub type Entry = (L1Map<(), Table>, u64);
/// An outer key and the user's row below it.
pub type Row<'a> = (Address, &'a Payload);

/// Every outer key whose table has a row for `user`, with a reference to that row.
#[inline(never)]
pub fn rows_of<'a>(map: &'a L1Map<Address, Entry>, user: &Address) -> Vec<Row<'a>> {
    let rows = map_iter::iter(map).filter_map(|(key, entry)| {
        let payload = entry.0.get(&())?.0.get(user)?;
        Some((*key, payload))
    });
    watch::Watched(rows).collect()
}

/// More users of the B-tree iterator, so that its `next` stays a function of its own.
mod other_users {
    use super::*;

    #[inline(never)]
    pub fn a(m: &BTreeMap<Address, Entry>) -> usize {
        m.iter().filter(|(k, _)| k.0[0] == 1).count()
    }

    #[inline(never)]
    pub fn b(m: &BTreeMap<Address, Entry>) -> usize {
        m.iter().filter(|(_, e)| e.1 == 1).count()
    }
}

fn main() {
    black_box(rows_of as for<'a, 'b> fn(&'a L1Map<Address, Entry>, &'b Address) -> Vec<Row<'a>>);
    black_box((other_users::a as fn(&_) -> _, other_users::b as fn(&_) -> _));
}
