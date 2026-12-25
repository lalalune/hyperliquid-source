pub mod allocator {
    use std::alloc::{GlobalAlloc, Layout};
    unsafe extern "C" {
        fn _rjem_malloc(size: usize) -> *mut u8;
        fn _rjem_mallocx(size: usize, flags: i32) -> *mut u8;
        fn _rjem_sdallocx(p: *mut u8, size: usize, flags: i32);
    }
    struct Jem;
    #[global_allocator]
    static ALLOC: Jem = Jem;
    // Same alignment policy as RE-006-node115-orderbook-fde-rebuild.
    fn flags(l: Layout) -> i32 {
        if l.align() <= 16 && l.align() <= l.size() {
            0
        } else {
            l.align().trailing_zeros() as i32
        }
    }
    // SAFETY: static archive only. Requires the matching prefixed jemalloc
    // ABI at final link. Tests use the platform allocator instead.
    unsafe impl GlobalAlloc for Jem {
        unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
            if flags(layout) == 0 {
                _rjem_malloc(layout.size())
            } else {
                _rjem_mallocx(layout.size(), flags(layout))
            }
        }
        unsafe fn dealloc(&self, p: *mut u8, layout: Layout) {
            _rjem_sdallocx(p, layout.size(), flags(layout));
        }
    }
}
use std::hint::black_box;
use std::collections::{BTreeMap, BTreeSet, VecDeque, btree_map, vec_deque};
pub type User = [u8; 20];
#[repr(C)]
pub struct Slot { pub tag: u32, pub p0: [u8; 172], pub px: u64, pub p1: [u8; 8], pub skip: bool, pub p2: [u8; 17], pub side: bool, pub p3: [u8; 29], pub id: u64, pub tail: [u8; 24] }
const _: () = assert!(std::mem::size_of::<Slot>() == 0x110);
#[repr(C)] pub struct Bucket<V> { pub hash: u64, pub key: u64, pub value: V }
#[repr(C)] pub struct OidMap<V> { pub entries: Vec<Bucket<V>>, pub rest: [u64; 13] }
impl<V> OidMap<V> {
    #[inline(never)]
    fn index_of(&self, k: u64) -> Option<usize> { if black_box(k) == 99 { panic!() } black_box((self, k)); black_box(None) }
    #[inline]
    fn get(&self, k: u64) -> Option<&V> { match self.index_of(k) { Some(i) => Some(&self.entries[i].value), None => None } }
}
pub type Row = [u64; 27];
pub enum Map { Small(VecDeque<(u64, Row)>), Tree(BTreeMap<u64, Row>) }
#[repr(C)] pub struct UserState { pub w0: [u64; 4], pub waiting: Map, pub set: BTreeSet<usize> }
pub enum L1Map<K, V> { Small(VecDeque<(K, V)>), Tree(BTreeMap<K, V>) }
pub enum Iter<'a, K, V> { Tree(btree_map::Iter<'a, K, V>), Small(vec_deque::Iter<'a, (K, V)>) }
impl<'a, K, V> Iterator for Iter<'a, K, V> {
    type Item = (&'a K, &'a V);
    fn next(&mut self) -> Option<(&'a K, &'a V)> {
        match self { Self::Tree(i) => i.next(), Self::Small(i) => i.next().map(|(k, v)| (k, v)) }
    }
}
impl<K, V> L1Map<K, V> {
    #[inline]
    pub fn iter(&self) -> Iter<'_, K, V> { match self { L1Map::Tree(m) => Iter::Tree(m.iter()), L1Map::Small(d) => Iter::Small(d.iter()) } }
}
#[repr(C)]
pub struct Book { pub by_oid: OidMap<usize>, pub slab: Vec<Slot>, pub mid: [u64; 10], pub users: L1Map<User, UserState>, pub tail: [u64; 3] }
const _: () = assert!(std::mem::offset_of!(Book, users) == 0xe8);
const _: () = assert!(std::mem::size_of::<(User, UserState)>() == 0x70);
enum Secondary<'a> { Tree(btree_map::Iter<'a, u64, Row>), Small(vec_deque::Iter<'a, (u64, Row)>) }
impl<'a> Iterator for Secondary<'a> {
    type Item = &'a u64;
    fn next(&mut self) -> Option<&'a u64> {
        match self { Self::Tree(i) => i.next().map(|(k, _)| k), Self::Small(i) => i.next().map(|(k, _)| k) }
    }
}
struct Both<A, B> { second: Option<B>, first: Option<A> }
impl<T, A: Iterator<Item = T>, B: Iterator<Item = T>> Iterator for Both<A, B> {
    type Item = T;
    fn next(&mut self) -> Option<T> {
        if let Some(a) = &mut self.first { if let Some(v) = a.next() { return Some(v); } self.first = None; }
        self.second.as_mut()?.next()
    }
}
#[inline(always)]
fn select(s: &UserState, slab: &Vec<Slot>, all: bool) -> BTreeSet<u64> {
    if all {
        let a = s.set.iter().filter_map(|&i| slab.get(i).filter(|r| r.tag != 2).map(|r| r.id));
        Both { second: Some(match &s.waiting { Map::Tree(t) => Secondary::Tree(t.iter()), Map::Small(d) => Secondary::Small(d.iter()) }.copied()), first: Some(a) }.collect()
    } else {
        s.set.iter().filter_map(|&i| slab.get(i).filter(|r| r.tag != 2 && !r.skip).map(|r| r.id)).collect()
    }
}
pub fn select_pub(s: &UserState, slab: &Vec<Slot>, all: bool) -> BTreeSet<u64> { select(s, slab, all) }
pub struct Ex(pub [u64; 8]);
pub type Ev = Vec<u64>;
#[inline(never)]
fn cancel(b: &mut Book, user: &User, oid: u64, ex: &Ex, ev: &mut Ev, why: u8) -> Result<(), u8> {
    if black_box(why) == 99 { panic!() } black_box((b, user, oid, ex, ev)); black_box(Ok(()))
}
#[inline(never)]
pub fn nusers(b: &Book) -> usize { let mut n = 0; for (u, s) in b.users.iter() { if u[0] == 1 && s.w0[0] == 2 { n += 1 } } n }
pub mod book {
use super::*;
#[inline(never)]
pub fn far(b: &mut Book, px: u64, ex: &Ex, ev: &mut Ev) {
    let mut out: Vec<(u64, User)> = Vec::new();
    for (&user, st) in b.users.iter() {
        for oid in select(st, &b.slab, true) {
            let Some(&i) = b.by_oid.get(oid) else { continue };
            let Some(o) = b.slab.get(i) else { continue };
            if o.tag == 2 { continue }
            let mut d = o.px as f64 / px as f64 - 1.0;
            if o.side { d = -d; }
            if d > 0.01 { out.push((oid, user)); }
        }
    }
    for (oid, user) in out { let _ = cancel(b, &user, oid, ex, ev, 8); }
}
}
