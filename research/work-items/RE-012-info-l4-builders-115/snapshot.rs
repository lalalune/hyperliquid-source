// SPDX-License-Identifier: MIT
//! Node #115 static projection of the two L4 snapshot builders.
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

impl<'a, K, V> Iterator for Iter<'a, K, V> {
    type Item = (&'a K, &'a V);
    #[inline(always)]
    fn next(&mut self) -> Option<Self::Item> {
        match &mut self.0 {
            Inner::Tree(it) => it.next(),
            Inner::Ring(it) => it.next().map(|(k, v)| (k, v)),
        }
    }
}

impl<K, V> SmallMap<K, V> {
    #[cfg_attr(not(split), inline)]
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
    pad: [u64; 16],
    slots: Vec<Slot>,
    gap: [u64; 2],
    sides: [Side; 2],
    accounts: SmallMap<User, Account>,
    padding: u64,
    market: usize,
    tail: u64,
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

type User = [u8; 20];
#[repr(C)]
struct Account {
    prefix: [u64; 4],
    orders: SmallMap<u64, Order>,
    suffix: [u64; 3],
}
#[repr(C)]
struct Order {
    tag: u32,
    data: [u64; 26],
}
const _: () = {
    use std::mem::offset_of;
    assert!(size_of::<Book>() == 288 && offset_of!(Book, accounts) == 232);
    assert!(offset_of!(Book, market) == 272);
    assert!(size_of::<Account>() == 88 && offset_of!(Account, orders) == 32);
    assert!(size_of::<(User, Account)>() == 112 && offset_of!((User, Account), 1) == 24);
    assert!(size_of::<Order>() == 216 && offset_of!(Order, data) == 8);
    assert!(size_of::<(u64, Order)>() == 224 && offset_of!((u64, Order), 1) == 8);
    assert!(size_of::<Row>() == 168 && size_of::<([Vec<Entry>; 2], Vec<Entry>)>() == 72);
};

// These declarations model call boundaries only. The probe is never linked.
unsafe extern "Rust" {
    fn collect(b: &Book, m: &u64, side: &Side) -> Vec<Entry>;
    fn spot_row(b: &Book, t: &Order, u: User, id: u64, m: &u64) -> Row;
    fn regular(b: &Book, t: &[u64; 26], u: User, id: u64, m: &u64) -> Row;
    fn trigger(i: usize, t: &Order, id: u64, m: &u64) -> Row;
}
#[inline(never)]
fn levels(b: &Book, m: &u64, s: &Side) -> Vec<Entry> {
    unsafe { collect(b, m, s) }
}
#[inline(never)]
fn render(b: &Book, t: &Order, u: User, id: u64, m: &u64) -> Row {
    unsafe { spot_row(b, t, u, id, m) }
}
#[inline(never)]
fn normal(b: &Book, t: &[u64; 26], u: User, id: u64, m: &u64) -> Row {
    unsafe { regular(b, t, u, id, m) }
}
#[inline(never)]
fn active(i: usize, t: &Order, id: u64, m: &u64) -> Row {
    unsafe { trigger(i, t, id, m) }
}
#[inline(always)]
fn snapshot<const PERP: bool>(b: &Book, m: &u64) -> ([Vec<Entry>; 2], Vec<Entry>) {
    #[cfg(split)]
    let sides = sides(b, m);
    #[cfg(not(split))]
    let sides = [levels(b, m, &b.sides[0]), levels(b, m, &b.sides[1])];
    let mut out = Vec::new();
    for (&u, a) in b.accounts.iter() {
        for (&id, t) in a.orders.iter() {
            out.push((
                u,
                (
                    if PERP {
                        #[cfg(split)]
                        {
                            project(b, t, u, id, m)
                        }
                        #[cfg(not(split))]
                        {
                            if t.tag == if cfg!(control) { 1 } else { 2 } {
                                normal(b, &t.data, u, id, m)
                            } else {
                                active(b.market, t, id, m)
                            }
                        }
                    } else {
                        render(b, t, u, id, m)
                    },
                    None,
                ),
            ));
        }
    }
    (sides, out)
}
#[unsafe(no_mangle)]
pub fn spot(b: &Book, m: &u64) -> ([Vec<Entry>; 2], Vec<Entry>) {
    snapshot::<false>(b, m)
}
#[unsafe(no_mangle)]
pub fn perp(b: &Book, m: &u64) -> ([Vec<Entry>; 2], Vec<Entry>) {
    snapshot::<true>(b, m)
}

// Separate, non-generic entry points. LLVM can inline both.
#[cfg(split)]
fn project(b: &Book, t: &Order, u: User, id: u64, m: &u64) -> Row {
    if t.tag == if cfg!(control) { 1 } else { 2 } {
        normal(b, &t.data, u, id, m)
    } else {
        active(b.market, t, id, m)
    }
}

#[cfg(split)]
fn sides(b: &Book, m: &u64) -> [Vec<Entry>; 2] {
    [levels(b, m, &b.sides[0]), levels(b, m, &b.sides[1])]
}
