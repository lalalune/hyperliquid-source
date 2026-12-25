// SPDX-License-Identifier: MIT
//! Layout projections used by insert.rs, built as an upstream crate (the target grows the event vector through a GOT
//! slot, so its element type comes from another crate). Unread fields are opaque words.
#![allow(dead_code, improper_ctypes)]
use std::collections::{BTreeMap, VecDeque};
use std::marker::PhantomData;
use std::ptr::NonNull;
pub type User = [u8; 20];
#[repr(C)] pub struct Linked { pub legs: Option<Vec<[u64; 4]>>, pub w: std::mem::MaybeUninit<[u64; 4]> }
#[derive(Clone)]
pub enum Group { None, Peer(u64), Other(u64) }
#[derive(Clone)]
#[repr(C)] pub struct Links { pub parent: Option<u64>, pub group: Group, pub children: Vec<u64> }
#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Side { A = 0, B = 1 }
#[repr(C)]
pub struct Terms {
    pub w00: Option<u64>, pub links: Links, pub w48: Option<u64>, pub linked: Linked,
    pub limit_px: i64, pub b98: u64, pub reduce_only: bool, pub cloid: Option<[u8; 16]>, pub side: Side,
}
#[repr(C)] pub struct Trig { pub terms: Terms, pub rest: [u64; 4] }
#[repr(C)] pub struct Child { pub terms: Terms, pub rest: [u64; 3] }
pub enum Waiting { Trig(Trig), Child(Child) }
pub enum L1Map<K, V> { Small(VecDeque<(K, V)>), Tree(BTreeMap<K, V>) }
#[repr(C)] pub struct UserState { pub w0: [u64; 4], pub waiting: L1Map<u64, Waiting>, pub w40: [u64; 3] }
#[repr(C)]
pub struct Book { pub head: [u64; 29], pub users: L1Map<User, UserState>, pub w108: u64, pub market: u64, pub w118: u64 }

pub struct Coin(pub String);
pub struct Row {
    pub coin: Coin, pub side: bool, pub price: f64, pub amount: f64, pub id: u64, pub time: u64, pub trigger: String,
    pub active: bool, pub px: f64, pub children: Vec<Row>, pub position: bool, pub reduce: bool, pub name: String,
    pub orig: f64, pub tif: u8, pub cloid: Option<[u8; 16]>,
}
#[derive(Clone, Copy)]
#[repr(C)] pub struct Clock { pub time: (u32, u32), pub date: std::num::NonZeroI32 }
pub struct Placement { pub row: Row, pub linked: Linked, pub user: User, pub clock: Clock, pub hash: Option<[u8; 32]>, pub done: bool }
pub enum Change { Placed(Placement), Removed, Moved, Flush }
#[repr(C, u64)]
pub enum Event { E0([u64; 86]) = 0, Change(Change) = 3, Opaque([u64; 86]) = 10 }

#[derive(Debug)]
#[repr(u16)]
pub enum L1Err { E0 = 0, WrongMarket = 0x67, Gate { asset: u32, why: Why } = 0xc8, TooMany = 0xdf, UserTooMany = 0xe0, NoDex = 0x156, Text(String) = 0x150, Rows(Vec<String>) = 0x151, Pair(Vec<Vec<String>>) = 0x152, Opt(Option<String>) = 0x153, Many(Vec<Vec<u8>>) = 0x1a1, Op(Op) = 0x1a0, Wide(Wide) = 0x19f }
#[derive(Debug)]
pub enum Why { Text(String, u64), W0, W1, W2, W3, W4, W5, W6, W7, W8, W9, W10, W11, W12, W13, W14, W15, W16, W17, W18, W19, W20, W21, W22, W23, W24, W25, W26 }
pub enum Scope { All, Asset(u32), User { user: User, reduce_only: bool }, Span(u64, u64, u64) }

#[repr(C)] pub struct Dex(pub [u64; 162]);
#[derive(Clone, Copy)] #[repr(C)] pub struct Hasher(pub u64, pub u64);
#[repr(C)] pub struct Table(pub [u64; 4]);
#[repr(C)] pub struct Stats { pub w: [u64; 4], pub orders: u64 }
#[repr(C)] pub struct Entries { pub cap: usize, pub ptr: *mut u8, pub len: usize }
#[repr(C)] pub struct IndexMap { pub entries: Entries, pub table: Table, pub hasher: Hasher }
#[repr(C)] pub struct Occ<'a> { pub entries: &'a mut Entries, pub bucket: NonNull<usize>, pub table: &'a mut Table, pub hash: u64 }
#[repr(C)] pub struct Vac<'a> { pub table: &'a mut Table, pub entries: &'a mut Entries, pub hash: u64, pub key: User }
pub enum SEntry<'a> { Occupied(Occ<'a>), Vacant(Vac<'a>) }
#[repr(C, u32)] pub enum Src { Off, On { a: u64, m: [u64; 3], b: u64 } }
#[repr(C)]
pub struct Exch<const N: usize> {
    pub src: Src, pub w30: u64, pub next_id: u64, pub w40: [u64; 4], pub clock: Clock, pub w6c: u32,
    pub w70: [u64; N], pub dexes: Vec<Dex>, pub w1348: [u64; 50], pub stats: IndexMap, pub w1520: [u64; 17],
    pub counts: L1Map<User, u64>, pub w15c8: u64, pub limit: u64, pub total: u64, pub w15e0: [u8; 298], pub flag: u8,
}
pub struct UEntry<'a>(pub [u64; 5], pub PhantomData<&'a mut ()>);
pub struct CEntry<'a>(pub [u64; 5], pub PhantomData<&'a mut ()>);
pub struct Eq<'a>(pub &'a User, pub *mut u8, pub usize);
pub fn put(e: &mut Vec<Event>, c: Change) { e.push(Event::Change(c)) }
#[inline] pub fn push(e: &mut Vec<Event>, c: Event) { e.push(c) }
/// Stand-in for the error payloads whose drop can unwind; the target keeps a cleanup pad for the drop at 0x44e0810.
#[derive(Debug)] pub struct Op(pub u64);
impl Drop for Op { fn drop(&mut self) { if self.0 == 7 { panic!() } } }
/// Opaque 0x60-byte payload. The Debug vtable at 0x648c5f8 gives the error 112 bytes, alignment 16.
#[derive(Debug)] #[repr(C)] pub struct Wide(pub u128, pub [u64; 10]);
