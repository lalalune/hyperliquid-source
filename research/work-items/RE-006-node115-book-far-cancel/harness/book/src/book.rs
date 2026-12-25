//! Stand-in order book. Offsets, strides and tag values follow the code of node #115; `wNN` is a word at offset 0xNN whose
//! use these functions do not show.
use indexmap::IndexMap;
use l1_map::L1Map;
use rustc_hash::FxBuildHasher;
use std::collections::BTreeSet;
use std::hint::black_box;
use std::marker::PhantomData;

pub type User = [u8; 20];
#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Side { A = 0, B = 1 }
#[repr(C)]
pub struct BookOrder {
    pub prev: Option<u32>, pub w08: [u64; 21], pub limit_px: u64, pub w98: u64, pub reduce_only: bool, pub cloid: [u8; 17], pub side: Side,
    pub wd8: [u64; 3], pub oid: u64, pub user: User, pub b10c: bool,
}
pub enum Entry<T> { Vacant(usize), Occupied(T) }
pub struct Slab<T> { pub entries: Vec<Entry<T>>, pub free: [u64; 2] }
impl<T> Slab<T> {
    pub fn get(&self, i: usize) -> Option<&T> { match self.entries.get(i) { Some(Entry::Occupied(t)) => Some(t), _ => None } }
}
pub struct Waiting(pub [u64; 27]);
#[repr(C)]
pub struct UserState { pub w0: [u64; 4], pub waiting: L1Map<u64, Waiting>, pub resting: BTreeSet<usize> }
impl UserState {
    /// Ids of the resting orders of the user, and of the waiting ones when `all` is set.
    #[inline]
    pub fn ids(&self, slab: &Slab<BookOrder>, all: bool) -> BTreeSet<u64> {
        if all {
            let ids = self.live(slab).map(|o| &o.oid).chain(self.waiting.keys());
            ids.copied().collect()
        } else {
            self.resting.iter().filter_map(|&i| slab.get(i)).filter(|o| !o.reduce_only).map(|o| o.oid).collect()
        }
    }
    /// The resting orders of the user.
    pub fn live<'a>(&'a self, slab: &'a Slab<BookOrder>) -> impl Iterator<Item = &'a BookOrder> { self.resting.iter().filter_map(|&i| slab.get(i)) }
    // Build device: two functions over the same iterators. They only shift the split of this crate into codegen units.
    pub fn every<'a>(&'a self, slab: &'a Slab<BookOrder>) -> impl Iterator<Item = u64> { self.live(slab).map(|o| o.oid).chain(self.waiting.keys().copied()) }
    pub fn every_ref<'a>(&'a self, slab: &'a Slab<BookOrder>) -> impl Iterator<Item = &'a u64> { self.live(slab).map(|o| &o.oid).chain(self.waiting.keys()) }
}
/// Markers for the two compiled copies of the perpetual book code; the names are arbitrary.
pub struct CopyA;
pub struct CopyB;
pub trait Market { const N: u64; }
impl Market for CopyA { const N: u64 = 1; }
impl Market for CopyB { const N: u64 = 2; }
#[repr(C)]
pub struct Book<M> {
    pub m: PhantomData<M>, pub by_oid: IndexMap<u64, usize, FxBuildHasher>, pub w38: [u64; 9], pub slab: Slab<BookOrder>, pub sides: [u64; 8],
    pub users: L1Map<User, UserState>, pub tail: [u64; 3],
}
pub struct Exchange(pub [u64; 8]);
pub type Events = Vec<u64>;
impl<M: Market> Book<M> {
    /// Placeholder for 0x58e0280 / 0x58e0fa0: cancel an order and its child orders. Large, so that it stays a function without
    /// `inline(never)`: a generic function with that attribute would be shared between crates and be called through a slot.
    pub fn cancel(&mut self, user: User, oid: u64, ex: &Exchange, ev: &mut Events, why: u8) -> Result<(), u8> {
        if black_box(why) == 99 { panic!() }
        black_box((self as *mut Self, &user, oid, ex, ev, M::N));
        macro_rules! t { ($($n:literal)*) => { $(black_box((oid, $n));)* } }
        t!(1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31 32 33 34 35 36 37 38 39 40);
        black_box(Ok(()))
    }
}

const fn same(a: usize, b: usize) { if a != b { panic!("layout") } }
const _: () = {
    same(size_of::<(u64, Waiting)>(), 0xe0); same(size_of::<Entry<BookOrder>>(), 0x110); same(size_of::<UserState>(), 0x58);
    same(std::mem::offset_of!(Book<CopyA>, users), 0xe8); same(std::mem::offset_of!(Book<CopyA>, slab), 0x80);
    same(std::mem::offset_of!(BookOrder, limit_px), 0xb0); same(std::mem::offset_of!(BookOrder, reduce_only), 0xc0);
    same(std::mem::offset_of!(BookOrder, side), 0xd2); same(std::mem::offset_of!(BookOrder, oid), 0xf0);
};
