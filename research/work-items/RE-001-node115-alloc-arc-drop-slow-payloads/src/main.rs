//! Layout-equivalent probe for seven node 115 Arc<T>::drop_slow bodies (project-authored, MIT).
//! Payload types are stand-ins sized and shaped from the node code: ArcInner size, offsets of the dropped fields,
//! the order of the drops and which drops are out-of-line calls. They are not the node types.
#![allow(dead_code)]
use core::hint::black_box;
use std::collections::{BTreeMap, VecDeque};
use std::sync::{Arc, Mutex};
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
/// Same shape as the ring/tree map of src/node115-base (niche in the ring capacity, tree tag i64::MIN).
pub enum L1Map<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}
/// 0x5a8e750: ArcInner 0x218, Mutex<X200>, one out-of-line drop of the 0x200-byte payload.
pub struct X200(pub [u64; 64]);
impl Drop for X200 {
    #[inline(never)]
    fn drop(&mut self) {
        black_box(&self.0);
    }
}
/// 0x5a8e530: ArcInner 0x40, (Option<String>, Y18): inline byte-buffer free, then an out-of-line drop.
pub struct Y18(pub [u64; 3]);
impl Drop for Y18 {
    #[inline(never)]
    fn drop(&mut self) {
        black_box(&self.0);
    }
}
pub struct B40(pub Option<String>, pub Y18);
/// 0x5a8ea90: ArcInner 0x78, a Drop type whose fields are an Option<Arc<_>> of another crate and a 0x60-byte part.
pub struct Z60(pub [u64; 12]);
impl Drop for Z60 {
    #[inline(never)]
    fn drop(&mut self) {
        black_box(&self.0);
    }
}
pub struct E78(pub Option<Arc<adl::Inner>>, pub Z60);
impl Drop for E78 {
    #[inline(never)]
    fn drop(&mut self) {
        black_box(&self.1 .0);
    }
}
/// 0x5a8c320: ArcInner 0x38, Mutex<L1Map<u64, V>> with 0xb0-byte rows (the row type of the registered 0x524c6b0).
pub type Vb0 = (L1Map<u64, u64>, L1Map<u64, u64>, L1Map<u64, u64>, [u64; 9]);
/// 0x5a8f070: ArcInner 0x28, a Drop type with an Option<Arc<_>> of another crate and an Option<Box<dyn _>>.
pub struct F28(pub Option<Arc<adl::Inner>>, pub Option<Box<dyn core::any::Any + Send>>);
impl Drop for F28 {
    #[inline(never)]
    fn drop(&mut self) {
        black_box(&self.0);
    }
}
/// 0x5a8eef0: ArcInner 0x80, Mutex<C70>: the client block cache layout of RE-012-node115-client-cache-map
/// (rows (u64, Client), two Arcs of another crate) with 0x18 more bytes after the map.
pub struct Client(pub Arc<adl::Block>, pub Arc<adl::Commits>);
#[repr(C)]
pub struct C70(pub [u64; 6], pub L1Map<u64, Client>, pub [u64; 3]);
/// 0x5a8eb50: ArcInner 0x38, Mutex<L1Map<Nine, Vf8>>, 0xf8-byte rows: the CASE006 row layout of
/// RE-001-node115-foundation-map-wide (whose IntoIter::drop 0x5255cd0 and VecDeque::drop 0x585c100 it calls).
#[derive(PartialEq, Eq, PartialOrd, Ord)]
pub enum Nine {
    A,
    B,
    C,
    D,
    E,
    F,
    G,
    H,
    I,
}
pub struct Pair19(pub L1Map<u64, u64>, pub L1Map<u64, u64>, pub [u64; 19]);
#[repr(C)]
pub struct Vf8(pub Vec<u8>, pub Pair19);
// Extra users (a build device, not a claim about the node): they keep the slice, ring and tree-iterator drops of
// these rows out of line, as the node calls them.
#[inline(never)]
pub fn truncate_a(v: &mut VecDeque<(u64, Client)>, n: usize) {
    v.truncate(n)
}
#[inline(never)]
pub fn truncate_b(v: &mut VecDeque<(u64, Client)>, n: usize) {
    v.truncate(n + 1)
}
#[inline(never)]
pub fn front(m: BTreeMap<u64, Client>) -> usize {
    let mut it = m.into_iter();
    black_box(it.next().is_some() as usize)
}
#[inline(never)]
pub fn back(m: BTreeMap<u64, Client>) -> usize {
    let mut it = m.into_iter();
    black_box(it.next_back().is_some() as usize)
}
#[inline(never)]
pub fn front9(m: BTreeMap<Nine, Vf8>, k: usize) -> usize {
    let mut it = m.into_iter();
    black_box(it.next().is_some() as usize ^ k)
}
#[inline(never)]
pub fn release<T>(a: Arc<T>) {
    black_box(&a);
    drop(a)
}
fn main() {
    black_box(adl::hold(adl::mk()));
    release(black_box(Arc::new(Mutex::new(X200([0; 64])))));
    release(black_box(Arc::new(B40(None, Y18([0; 3])))));
    release(black_box(Arc::new(Mutex::new(L1Map::<u64, Vb0>::Small(VecDeque::new())))));
    release(black_box(Arc::new(E78(Some(adl::mk()), Z60([0; 12])))));
    release(black_box(Arc::new(F28(None, Some(Box::new(1u32))))));
    release(black_box(Arc::new(Mutex::new(C70([0; 6], L1Map::Small(VecDeque::new()), [0; 3])))));
    release(black_box(Arc::new(Mutex::new(L1Map::<Nine, Vf8>::Small(VecDeque::new())))));
    truncate_a(black_box(&mut VecDeque::new()), 1);
    truncate_b(black_box(&mut VecDeque::new()), 1);
    black_box(front(black_box(BTreeMap::new())) + back(black_box(BTreeMap::new())));
    black_box(front9(black_box(BTreeMap::new()), 1) + front9(black_box(BTreeMap::new()), 2));
}
