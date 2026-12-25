// SPDX-License-Identifier: MIT
//! Node #115 static projection of the two L4 side collectors.
#![allow(dead_code, improper_ctypes)]
mod rows {
    include!("row.rs");
}
use rows::Row;
use std::collections::{BTreeMap, VecDeque, btree_map, vec_deque};

pub enum SmallMap<K, V> {
    Tree(BTreeMap<K, V>),
    Ring(VecDeque<(K, V)>),
}

enum Inner<'a, K, V> {
    Tree(btree_map::Iter<'a, K, V>),
    Ring(vec_deque::Iter<'a, (K, V)>),
}
pub struct Iter<'a, K, V>(Inner<'a, K, V>);

/// The target calls an out-of-line BTree iterator step.
#[inline(never)]
fn tree_next<'a>(it: &mut btree_map::Iter<'a, i64, Level>) -> Option<(&'a i64, &'a Level)> {
    it.next()
}

impl<'a> Iterator for Iter<'a, i64, Level> {
    type Item = (&'a i64, &'a Level);
    fn next(&mut self) -> Option<Self::Item> {
        match &mut self.0 {
            Inner::Tree(it) => tree_next(it),
            Inner::Ring(it) => it.next().map(|(k, v)| (k, v)),
        }
    }
}

impl<K, V> SmallMap<K, V> {
    #[inline]
    pub fn iter(&self) -> Iter<'_, K, V> {
        Iter(match self {
            SmallMap::Tree(m) => Inner::Tree(m.iter()),
            SmallMap::Ring(d) => Inner::Ring(d.iter()),
        })
    }
}
#[repr(C)]
pub struct Level {
    tag: u32,
    pad: u32,
    first: usize,
    rest: [u64; 14],
}
#[repr(C)]
pub struct Slot {
    tag: u32,
    pad: [u32; 3],
    next: Option<usize>,
    rest: [u64; 27],
    user: [u8; 20],
}
type Side = SmallMap<i64, Level>;
#[repr(C)]
pub struct Book {
    pad: std::cell::UnsafeCell<[u64; 16]>,
    slots: Vec<Slot>,
    gap: [u64; 2],
    sides: [Side; 2],
}
type Entry = ([u8; 20], (Row, Option<u32>));
const _: () = {
    use std::mem::offset_of;
    assert!(size_of::<Level>() == 128 && size_of::<Slot>() == 272);
    assert!(offset_of!(Slot, next) == 16 && offset_of!(Slot, user) == 248);
    assert!(size_of::<Entry>() == 200 && offset_of!(Entry, 1) == 24);
    assert!(offset_of!(Book, slots) == 128 && offset_of!(Book, sides) == 168);
    assert!(size_of::<Side>() == 32 && size_of::<Iter<i64, Level>>() == 72);
};

// The caller passes the renderer only live slots. The unlinked external
// returns an owned row. No probe code is invoked.
unsafe extern "Rust" {
    fn external(book: &Book, slot: &Slot, meta: &u64) -> (Row, Option<u32>);
}
#[inline(never)]
fn levels(b: &Book, m: &u64, s: &Side) -> Vec<Entry> {
    let mut out = Vec::new();
    for (_, level) in s.iter() {
        if level.tag != 1 {
            continue;
        }
        let mut i = Some(level.first);
        while let Some(index) = i {
            let Some(slot) = b.slots.get(index) else {
                break;
            };
            if slot.tag == 2 {
                break;
            }
            i = slot.next;
            out.push((slot.user, unsafe { render(b, slot, m) }));
        }
    }
    out
}
#[unsafe(no_mangle)]
pub fn both(b: &Book, m: &u64) -> [Vec<Entry>; 2] {
    [levels(b, m, &b.sides[0]), levels(b, m, &b.sides[1])]
}
#[inline(never)]
unsafe fn render(b: &Book, t: &Slot, m: &u64) -> (Row, Option<u32>) {
    unsafe { external(b, t, m) }
}
