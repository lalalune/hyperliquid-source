//! Order record, slab, book and per-side values.
use hl_re006_ob_ext::Side;
use std::num::NonZeroI64;
use crate::l1_map::L1Map;
use crate::level::Level;

/// Parent link of a triggered order.
#[derive(Clone)]
pub struct Linked {
    pub w18: u64,
    pub legs: Vec<[u64; 4]>,
    pub user: [u8; 20],
}
/// Linked children.
#[derive(Clone)]
pub struct Links {
    pub children: Vec<u64>,
    pub w10: Option<u64>,
    pub w20: Option<u64>,
}
/// Terms of an order.
#[repr(C)]
pub struct Terms {
    pub w00: Option<u64>,
    pub links: Links,
    pub w48: Option<u64>,
    pub linked: Option<Linked>,
    pub limit_px: i64,
    pub b98: u64,
    pub reduce_only: bool,
    pub cloid: Option<[u8; 16]>,
    pub side: Side,
}
impl Clone for Terms {
    #[inline]
    fn clone(&self) -> Self {
        Terms {
            b98: self.b98.clone(),
            w00: self.w00.clone(),
            reduce_only: self.reduce_only.clone(),
            links: self.links.clone(),
            cloid: self.cloid.clone(),
            w48: self.w48.clone(),
            linked: self.linked.clone(),
            side: self.side.clone(),
            limit_px: self.limit_px.clone(),
        }
    }
}
const _: [(); 0xb8] = [(); std::mem::size_of::<Terms>()];
/// 20-byte account address.
#[derive(Clone, Copy)]
pub struct User(pub [u8; 20]);
/// Resting order with its level links.
#[derive(Clone)]
pub struct BookOrder {
    pub prev: Option<usize>,
    pub next: Option<usize>,
    pub bec: bool,
    pub sz: u64,
    pub wc8: u64,
    pub priority: Option<u32>,
    pub user: User,
    pub bed: bool,
    pub terms: Terms,
    pub oid: u64,
}
const _: [(); 0x0] = [(); std::mem::offset_of!(BookOrder, prev)];
const _: [(); 0x10] = [(); std::mem::offset_of!(BookOrder, next)];
const _: [(); 0x20] = [(); std::mem::offset_of!(BookOrder, terms)];
const _: [(); 0xd8] = [(); std::mem::offset_of!(BookOrder, priority)];
const _: [(); 0xe0] = [(); std::mem::offset_of!(BookOrder, sz)];
const _: [(); 0xe8] = [(); std::mem::offset_of!(BookOrder, wc8)];
const _: [(); 0xf0] = [(); std::mem::offset_of!(BookOrder, oid)];
const _: [(); 0xf8] = [(); std::mem::offset_of!(BookOrder, user)];
const _: [(); 0x10c] = [(); std::mem::offset_of!(BookOrder, bec)];
const _: [(); 0x10d] = [(); std::mem::offset_of!(BookOrder, bed)];
const _: [(); 0x110] = [(); std::mem::size_of::<BookOrder>()];
impl BookOrder {
    #[inline]
    pub fn is_of(&self, user: User) -> bool { self.user.0 == user.0 }
}
pub enum Entry<T> {
    Occupied(T),
    Vacant(usize),
}
pub struct Slab<T> {
    pub entries: Vec<Entry<T>>,
    pub free: [u64; 2],
}
impl<T> Slab<T> {
    pub fn get(&self, i: usize) -> Option<&T> {
        match self.entries.get(i) {
            Some(Entry::Occupied(t)) => Some(t),
            _ => None,
        }
    }
}
/// Price levels of both sides.
pub struct Sides([L1Map<NonZeroI64, Level>; 2]);
impl Sides {
    #[inline]
    pub fn get(&self, side: Side) -> &L1Map<NonZeroI64, Level> {
        match side {
            Side::A => &self.0[0],
            Side::B => &self.0[1],
        }
    }
}
#[repr(C)]
pub struct Book {
    _p0: [u64; 16],
    pub slab: Slab<BookOrder>,
    pub sides: Sides,
    _p1: [u64; 7],
}
const _: [(); 0x120] = [(); std::mem::size_of::<Book>()];
const _: [(); 0xa8] = [(); std::mem::offset_of!(Book, sides)];
#[inline]
pub fn flip(s: Side) -> Side { match s { Side::A => Side::B, Side::B => Side::A } }
