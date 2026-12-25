//! Stand-in order book: a resting order is found by id through an index map and a slab, a waiting order through the state
//! of its user. Offsets, strides and tag values follow the code of node #115; names are descriptive, `wNN` is a word at
//! offset 0xNN whose use these functions do not show.
use indexmap::IndexMap;
pub use order_ids::Oid;
use rustc_hash::FxBuildHasher;
use std::collections::{BTreeMap, VecDeque};
use std::marker::PhantomData;

pub type User = [u8; 20];

/// Ordered map: a sorted ring while small, a tree when large.
pub enum L1Map<K, V> { Small(VecDeque<(K, V)>), Large(BTreeMap<K, V>) }
impl<K: Ord, V> L1Map<K, V> {
    pub fn get(&self, key: &K) -> Option<&V> {
        match self {
            Self::Small(rows) => rows.binary_search_by(|(k, _)| k.cmp(key)).ok().and_then(|i| rows.get(i).map(|(_, v)| v)),
            Self::Large(tree) => tree.get(key),
        }
    }
    pub fn get_mut(&mut self, key: &K) -> Option<&mut V> {
        match self {
            Self::Small(rows) => rows.binary_search_by(|(k, _)| k.cmp(key)).ok().and_then(|i| rows.get_mut(i).map(|(_, v)| v)),
            Self::Large(tree) => tree.get_mut(key),
        }
    }
}

pub struct Linked { pub w18: u64, pub user: User, pub legs: Vec<[u64; 4]> }
/// Tagged word pair at terms +0x20; the code tests the tag as a full word, so there are at least three variants.
pub enum Group { None, Peer(u64), Other(u64) }
#[repr(C)]
pub struct Links { pub parent: Option<u64>, pub group: Group, pub children: Vec<Oid> }
#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Side { A = 0, B = 1 }
#[repr(C)]
pub struct Terms {
    pub w00: Option<u64>, pub links: Links, pub w48: Option<u64>, pub linked: Option<Linked>,
    pub limit_px: i64, pub w98: u64, pub reduce_only: bool, pub cloid: Option<[u8; 16]>, pub side: Side,
}
#[repr(C)]
pub struct BookOrder {
    pub prev: Option<usize>, pub next: Option<usize>, pub terms: Terms, pub wd8: u64, pub sz: u64, pub we8: u64, pub oid: u64,
    pub user: User, pub b10c: bool,
}
pub enum Entry<T> { Occupied(T), Vacant(usize) }
pub struct Slab<T> { pub entries: Vec<Entry<T>>, pub free: [u64; 2] }
impl<T> Slab<T> {
    #[inline]
    pub fn get(&self, i: usize) -> Option<&T> { match self.entries.get(i) { Some(Entry::Occupied(t)) => Some(t), _ => None } }
    #[inline]
    pub fn get_mut(&mut self, i: usize) -> Option<&mut T> { match self.entries.get_mut(i) { Some(Entry::Occupied(t)) => Some(t), _ => None } }
}

#[repr(C)]
pub struct Trig<M> { pub terms: Terms, pub rest: [u64; 4], pub m: PhantomData<M> }
#[repr(C)]
pub struct Child { pub terms: Terms, pub rest: [u64; 3] }
pub enum Waiting<M> { Trig(Trig<M>), Child(Child) }
impl<M> Waiting<M> {
    #[inline]
    pub fn terms(&self) -> &Terms { match self { Waiting::Trig(t) => &t.terms, Waiting::Child(t) => &t.terms } }
    #[inline]
    pub fn terms_mut(&mut self) -> &mut Terms { match self { Waiting::Trig(t) => &mut t.terms, Waiting::Child(t) => &mut t.terms } }
}
#[repr(C)]
pub struct UserState<M> { pub w0: [u64; 4], pub waiting: L1Map<u64, Waiting<M>>, pub w40: [u64; 3] }

#[repr(C)]
pub struct Book<M> {
    pub m: PhantomData<M>, pub by_oid: IndexMap<u64, usize, FxBuildHasher>, pub pad: [u64; 9], pub slab: Slab<BookOrder>, pub sides: [u64; 8],
    pub users: L1Map<User, UserState<M>>, pub tail: [u64; 3],
}
#[derive(Clone, Copy)]
pub enum Kind { Resting, Waiting }
impl<M> Book<M> {
    #[inline(always)]
    pub fn find(&self, user: &User, oid: u64) -> Option<(&Terms, Kind)> {
        match self.by_oid.get(&oid) {
            Some(&i) => { let o = self.slab.get(i)?; if o.user == *user { Some((&o.terms, Kind::Resting)) } else { None } }
            None => { let w = self.users.get(user)?.waiting.get(&oid)?; Some((w.terms(), Kind::Waiting)) }
        }
    }
    /// The same lookup with the user passed by value.
    #[inline(always)]
    pub fn find_by(&self, user: User, oid: u64) -> Option<(&Terms, Kind)> {
        match self.by_oid.get(&oid) {
            Some(&i) => { let o = self.slab.get(i)?; if o.user == user { Some((&o.terms, Kind::Resting)) } else { None } }
            None => { let w = self.users.get(&user)?.waiting.get(&oid)?; Some((w.terms(), Kind::Waiting)) }
        }
    }
    #[inline(always)]
    pub fn find_mut(&mut self, user: User, oid: u64) -> Option<&mut Terms> {
        match self.by_oid.get(&oid).copied() {
            Some(i) => match self.slab.get_mut(i) { Some(o) if o.user == user => Some(&mut o.terms), _ => None },
            None => match self.users.get_mut(&user) { Some(s) => match s.waiting.get_mut(&oid) { Some(w) => Some(w.terms_mut()), None => None }, None => None },
        }
    }
}

const fn same(a: usize, b: usize) { if a != b { panic!("layout") } }
const _: () = {
    same(size_of::<Waiting<u8>>(), 0xd8); same(size_of::<Book<u8>>(), 0x120); same(size_of::<BookOrder>(), 0x110);
    same(std::mem::offset_of!(Book<u8>, users), 0xe8); same(std::mem::offset_of!(Book<u8>, slab), 0x80);
    same(std::mem::offset_of!(BookOrder, terms), 0x20); same(std::mem::offset_of!(BookOrder, user), 0xf8);
    same(size_of::<UserState<u8>>(), 0x58); same(size_of::<Terms>(), 0xb8);
    same(std::mem::offset_of!(UserState<u8>, waiting), 0x20);
};
