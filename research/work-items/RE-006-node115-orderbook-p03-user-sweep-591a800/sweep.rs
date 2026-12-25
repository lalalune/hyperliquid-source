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
pub struct Slot { pub tag: u32, pub p0: [u8; 100], pub status: u32, pub p1: [u8; 132], pub id: u64, pub user: User, pub tail: [u8; 4] }
const _: () = assert!(std::mem::size_of::<Slot>() == 0x110);
const _: () = assert!(std::mem::offset_of!(Slot, user) == 0xf8);
#[repr(C)] pub struct Bucket<V> { pub hash: u64, pub key: u64, pub value: V }
#[repr(C)] pub struct OidMap<V> { pub entries: Vec<Bucket<V>>, pub rest: [u64; 13] }
#[repr(C)]
pub struct Value { pub tag: u32, pub pad: u32, pub words: [u64; 26] }
impl Value {
    pub fn status(&self) -> u32 { self.words[8 + (self.tag == 2) as usize] as u32 }
}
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
#[repr(C)] pub struct UserState { pub w0: [u64; 4], pub waiting: L1Map<u64, Value>, pub set: BTreeSet<usize> }
#[repr(C)]
pub struct Book { pub by_oid: OidMap<usize>, pub slab: Vec<Slot>, pub mid: [u64; 10], pub users: L1Map<User, UserState>, pub tail: [u64; 3] }
const _: () = assert!(std::mem::offset_of!(Book, users) == 0xe8);
const _: () = assert!(std::mem::size_of::<(User, UserState)>() == 0x70);
pub struct UnwindDrop(pub u64);
impl Drop for UnwindDrop {
    #[inline(never)]
    fn drop(&mut self) { if black_box(self.0) == 0xdead_beef { panic!("drop") } }
}
pub enum SpotNiche { Data(Vec<u8>, UnwindDrop), N0, N1, N2 }
#[repr(C, u64)]
pub enum Ev { A(UnwindDrop) = 0, B(UnwindDrop) = 1, C([u8; 0x2a8], UnwindDrop) = 2, Marker(SpotNiche) = 3 }
const _: [(); 0x2b8] = [(); core::mem::size_of::<Ev>()];
pub struct Ex(pub [u64; 8]);
#[repr(C)] pub struct Row(pub User, pub u64);
#[inline(never)]
fn unlink_a(b: &mut Book, oid: u64, user: &User, ex: &Ex, ev: &mut Vec<Ev>, why: u8) {
    if black_box(why) == 99 { panic!() } black_box((b, user, oid, ex, ev));
}
#[inline(never)]
fn unlink_b(b: &mut Book, oid: u64, user: &User, ex: &Ex, ev: &mut Vec<Ev>, why: u8) {
    if black_box(why) == 98 { panic!() } black_box((b, user, oid, ex, ev));
}
#[inline(always)]
pub fn user_rows(out: &mut Vec<Row>, map: &L1Map<u64, Value>, user: &User) {
    out.extend(map.iter().filter_map(|(id, v)| (v.status() == 10).then(|| Row(*user, *id))));
}
pub mod book {
use super::*;
macro_rules! sweep { ($n:ident, $u:ident) => {
#[inline(never)]
pub fn $n(b: &mut Book, ex: &Ex, ev: &mut Vec<Ev>) {
    let mut rows: Vec<Row> = Vec::new();
    for (&user, st) in b.users.iter() { user_rows(&mut rows, &st.waiting, &user); }
    rows.extend(b.slab.iter().enumerate().filter(|(_, o)| o.tag != 2).filter_map(|(_, o)| (o.status == 10).then(|| Row(o.user, o.id))));
    for &Row(user, oid) in rows.iter() { $u(b, oid, &user, ex, ev, 2); }
    ev.push(Ev::Marker(SpotNiche::N2));
}
} }
sweep!(sweep_t591a800, unlink_a);
sweep!(sweep_t591ad20, unlink_b);
}
