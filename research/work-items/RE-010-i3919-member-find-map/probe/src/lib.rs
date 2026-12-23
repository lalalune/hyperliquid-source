//! RE-010 probe: Iterator::find_map over a SmallMapIter of 112-byte rows (24-byte key, 88-byte value) that returns
//! the first value whose 20-byte user (value +0x3c) is in a BTreeSet (node 115 0x543f480). SmallMapIter and
//! force_find_map follow RE-008-i3926-unjailed-stake-find-map. K24 and V88 are stand-in types: only the sizes and
//! the user offset are observed.

use std::collections::{btree_map, vec_deque, BTreeSet};
use std::hint::black_box;

pub type Address = [u8; 20];

#[repr(C)]
pub struct K24 {
    pub a: [u64; 3],
}

#[repr(C)]
pub struct V88 {
    pub pad0: [u64; 7],
    pub pad1: u32,
    pub user: Address,
    pub pad2: u64,
}

pub enum SmallMapIter<'a, K, V> {
    BTree(btree_map::Iter<'a, K, V>),
    VecDeque(vec_deque::Iter<'a, (K, V)>),
}

impl<'a, K, V> SmallMapIter<'a, K, V> {
    #[inline(never)]
    fn next_slow(&mut self) -> Option<(&'a K, &'a V)> {
        match self {
            SmallMapIter::BTree(it) => it.next(),
            _ => None,
        }
    }
}

impl<'a, K, V> Iterator for SmallMapIter<'a, K, V> {
    type Item = (&'a K, &'a V);
    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        match self {
            SmallMapIter::VecDeque(it) => it.next().map(|(k, v)| (k, v)),
            _ => self.next_slow(),
        }
    }
}

fn force_find_map<'f, I: Iterator, B, F: FnMut(I::Item) -> Option<B>>(it: &mut I, f: &'f mut F) -> Option<B> {
    let fptr: fn(&mut I, &'f mut F) -> Option<B> = Iterator::find_map;
    black_box(fptr)(it, f)
}

#[inline(never)]
pub fn find_member<'a>(it: &mut SmallMapIter<'a, K24, V88>, set: &'a BTreeSet<Address>) -> Option<&'a V88> {
    let mut f = move |(_, v): (&'a K24, &'a V88)| if set.contains(&v.user) { Some(v) } else { None };
    force_find_map(it, &mut f)
}

#[unsafe(no_mangle)]
pub extern "C" fn probe_find_member() -> usize {
    black_box(find_member as fn(_, _) -> _) as usize
}
