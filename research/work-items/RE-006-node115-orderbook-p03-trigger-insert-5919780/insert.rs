// SPDX-License-Identifier: MIT
//! RE-006 #3915. Book insertion of a waiting trigger order: 0x5919780 (exchange layout N = 600)
//! and 0x5919fc0 (N = 234). Static comparison only; nothing built is linked or run.
//! Callees are opaque local stubs standing in for the #115 functions named in README.md.
//! Types are layout projections; the asserts in LAY pin every offset the target reads.
#![allow(dead_code, improper_ctypes)]
use std::collections::{BTreeMap, VecDeque};
use std::marker::PhantomData;
use std::ptr::NonNull;
#[cfg(not(test))]
mod allocator {
    use std::alloc::{GlobalAlloc, Layout};
    unsafe extern "C" {
        fn _rjem_malloc(size: usize) -> *mut u8;
        fn _rjem_mallocx(size: usize, flags: i32) -> *mut u8;
        fn _rjem_sdallocx(p: *mut u8, size: usize, flags: i32);
    }
    struct Jem;
    #[global_allocator]
    static ALLOC: Jem = Jem;
    fn flags(l: Layout) -> i32 { if l.align() <= 16 && l.align() <= l.size() { 0 } else { l.align().trailing_zeros() as i32 } }
    unsafe impl GlobalAlloc for Jem {
        unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
            if flags(layout) == 0 { unsafe { _rjem_malloc(layout.size()) } } else { unsafe { _rjem_mallocx(layout.size(), flags(layout)) } }
        }
        unsafe fn dealloc(&self, p: *mut u8, layout: Layout) { unsafe { _rjem_sdallocx(p, layout.size(), flags(layout)) } }
    }
}
pub type User = [u8; 20];
#[derive(Clone)]
pub struct Linked { pub w18: u64, pub user: User, pub legs: Vec<[u64; 4]> }
#[derive(Clone)]
pub enum Group { None, Peer(u64), Other(u64) }
#[derive(Clone)]
#[repr(C)] pub struct Links { pub parent: Option<u64>, pub group: Group, pub children: Vec<u64> }
#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Side { A = 0, B = 1 }
#[repr(C)]
pub struct Terms {
    pub w00: Option<u64>, pub links: Links, pub w48: Option<u64>, pub linked: Option<Linked>,
    pub limit_px: i64, pub b98: u64, pub reduce_only: bool, pub cloid: Option<[u8; 16]>, pub side: Side,
}
#[repr(C)] pub struct Trig { pub terms: Terms, pub rest: [u64; 4] }
#[repr(C)] pub struct Child { pub terms: Terms, pub rest: [u64; 3] }
pub enum Waiting { Trig(Trig), Child(Child) }
pub enum L1Map<K, V> { Small(VecDeque<(K, V)>), Tree(BTreeMap<K, V>) }
#[repr(C)] pub struct UserState { pub w0: [u64; 4], pub waiting: L1Map<u64, Waiting>, pub w40: [u64; 3] }
#[repr(C)]
pub struct Book { pub head: [u64; 29], pub users: L1Map<User, UserState>, pub w108: u64, pub market: u64, pub w118: u64 }

pub struct Coin(String);
pub struct Row {
    pub coin: Coin, pub side: bool, pub price: f64, pub amount: f64, pub id: u64, pub time: u64, pub trigger: String,
    pub active: bool, pub px: f64, pub children: Vec<Row>, pub position: bool, pub reduce: bool, pub name: String,
    pub orig: f64, pub tif: u8, pub cloid: Option<[u8; 16]>,
}
#[derive(Clone, Copy)]
pub struct Clock(i32, u32, u32);
#[repr(C)]
pub struct Placement { pub row: Row, pub linked: Option<Linked>, pub clock: Clock, pub user: User, pub trigger: bool, pub hash: [u8; 32], pub done: bool }
pub enum Change { Placed(Placement), Removed, Moved, Flush }
#[repr(C, u64)]
pub enum Event { E0([u64; 86]) = 0, Change(Change) = 3, Opaque([u64; 86]) = 10 }

#[derive(Debug)]
#[repr(u16)]
pub enum L1Err { E0 = 0, WrongMarket = 0x67, Gate { asset: u32, why: Why } = 0xc8, TooMany = 0xdf, UserTooMany = 0xe0, NoDex = 0x156, Text(String) = 0x150, Rows(Vec<String>) = 0x151, Pair(Vec<Vec<String>>) = 0x152, Opt(Option<String>) = 0x153, Many(Vec<Vec<u8>>) = 0x1a1 }
#[derive(Debug)]
pub enum Why { Text(String, u64), W0, W1, W2, W3, W4, W5, W6, W7, W8, W9, W10, W11, W12, W13, W14, W15, W16, W17, W18, W19, W20, W21, W22, W23, W24, W25, W26 }
pub enum Scope { All, Asset(u32), User { user: User, reduce_only: bool } }

#[repr(C)] pub struct Dex(pub [u64; 162]);
#[derive(Clone, Copy)] #[repr(C)] pub struct Hasher(pub u64, pub u64);
#[repr(C)] pub struct Table(pub [u64; 4]);
#[repr(C)] pub struct Stats { pub w: [u64; 4], pub orders: u64 }
#[repr(C)] pub struct Entries { pub cap: usize, pub ptr: *mut u8, pub len: usize }
#[repr(C)] pub struct IndexMap { pub entries: Entries, pub table: Table, pub hasher: Hasher }
pub enum SEntry<'a> {
    Occupied { entries: &'a mut Entries, bucket: NonNull<usize>, table: &'a mut Table, hash: u64 },
    Vacant { table: &'a mut Table, entries: &'a mut Entries, hash: u64, key: User },
}
#[repr(C, u32)] pub enum Src { Off, On { a: u64, m: [u64; 3], b: u64 } }
#[repr(C)]
pub struct Exch<const N: usize> {
    pub src: Src, pub w30: u64, pub next_id: u64, pub w40: [u64; 4], pub clock: Clock, pub w6c: u32,
    pub w70: [u64; N], pub dexes: Vec<Dex>, pub w1348: [u64; 50], pub stats: IndexMap, pub w1520: [u64; 17],
    pub counts: L1Map<User, u64>, pub w15c8: u64, pub limit: u64, pub total: u64, pub w15e0: [u8; 298], pub flag: u8,
}
pub struct UEntry<'a>([u64; 5], PhantomData<&'a mut ()>);
pub struct CEntry<'a>([u64; 5], PhantomData<&'a mut ()>);
pub struct Eq<'a>(&'a User, *mut u8, usize);
#[inline(always)]
fn opaque<T>() -> T {
    if core::hint::black_box(false) { panic!() }
    unsafe { core::ptr::read(core::hint::black_box(core::ptr::NonNull::<T>::dangling().as_ptr())) }
}
macro_rules! stub { ($(fn $n:ident$(<$l:lifetime>)?($($a:ident: $t:ty),*) -> $r:ty;)*) => { $(#[inline(never)] unsafe fn $n$(<$l>)?($($a: $t),*) -> $r { core::hint::black_box(($(&$a,)*)); opaque() })* } }
stub! {
    fn count_search(d: &VecDeque<(User, u64)>, k: &User) -> Result<usize, usize>;
    fn row(market: u64, o: &Trig, id: u64, dex: &Dex) -> Row;
    fn user_entry<'a>(m: &'a mut L1Map<User, UserState>, k: User) -> UEntry<'a>;
    fn user_or_default<'a>(e: UEntry<'a>) -> &'a mut UserState;
    fn wait_insert(m: &mut L1Map<u64, Waiting>, k: u64, v: Waiting) -> Option<Waiting>;
    fn hash_user(h: Hasher, k: &User) -> u64;
    fn find(t: &mut Table, hash: u64, eq: &Eq) -> Option<NonNull<usize>>;
    fn stats_or_default<'a>(e: SEntry<'a>) -> &'a mut Stats;
    fn count_entry<'a>(m: &'a mut L1Map<User, u64>, k: User) -> CEntry<'a>;
    fn count_or_default<'a>(e: CEntry<'a>) -> &'a mut u64;
    fn digest(flag: u8, b: u64, a: u64, z: u64) -> [u8; 32];
}
impl L1Map<User, u64> {
    #[inline]
    fn get(&self, k: &User) -> Option<&u64> {
        match self { L1Map::Small(d) => match unsafe { count_search(d, k) } { Ok(i) => d.get(i).map(|e| &e.1), Err(_) => None }, L1Map::Tree(m) => m.get(k) }
    }
}
impl IndexMap {
    #[inline]
    fn entry(&mut self, key: User) -> SEntry<'_> {
        let hash = unsafe { hash_user(self.hasher, &key) };
        let eq = Eq(&key, self.entries.ptr, self.entries.len);
        match unsafe { find(&mut self.table, hash, &eq) } {
            Some(bucket) => SEntry::Occupied { entries: &mut self.entries, bucket, table: &mut self.table, hash },
            None => SEntry::Vacant { table: &mut self.table, entries: &mut self.entries, hash, key },
        }
    }
}
fn asset(market: u64) -> u32 {
    if market < 10_000 { market as u32 } else if market < 99_900_000 { (market + 100_000) as u32 } else { u32::MAX }
}
#[inline(never)]
unsafe fn gate<const N: usize>(ex: &Exch<N>, s: &Scope) -> Result<(), Why> { core::hint::black_box((ex, s)); opaque() }
/// One body for both exchange layouts: N = 600 words gives 0x5919780, N = 234 gives 0x5919fc0.
pub fn insert<const N: usize>(book: &mut Book, market: u64, order: Trig, user: &User, ex: &mut Exch<N>, events: &mut Vec<Event>) -> Result<u64, L1Err> {
    if book.market != market {
        return Err(L1Err::WrongMarket);
    }
    let total = ex.total;
    let limit = ex.limit;
    if let Some(&n) = ex.counts.get(user) {
        if n > 9 {
            return Err(L1Err::UserTooMany);
        }
    }
    if total >= limit {
        return Err(L1Err::TooMany);
    }
    if let Err(why) = unsafe { gate(ex, &Scope::User { user: *user, reduce_only: order.terms.reduce_only }) } {
        return Err(L1Err::Gate { asset: asset(market), why });
    }
    let clock = ex.clock;
    let id = ex.next_id;
    ex.next_id = id.saturating_add(1);
    let dex = ex.dexes.get((market / 10_000) as usize).ok_or(L1Err::NoDex).unwrap();
    let row = unsafe { row(market, &order, id, dex) };
    let state = unsafe { user_or_default(user_entry(&mut book.users, *user)) };
    drop(unsafe { wait_insert(&mut state.waiting, id, Waiting::Trig(order)) });
    let s = unsafe { stats_or_default(ex.stats.entry(*user)) };
    s.orders = s.orders.saturating_add(1);
    ex.total = ex.total.saturating_add(1);
    let c = unsafe { count_or_default(count_entry(&mut ex.counts, *user)) };
    *c = c.saturating_add(1);
    let hash = match &ex.src { Src::On { a, b, .. } => unsafe { digest(ex.flag, *b, *a, 0) }, Src::Off => [0; 32] };
    events.push(Event::Change(Change::Placed(Placement { row, linked: None, clock, user: *user, trigger: true, hash, done: false })));
    events.push(Event::Change(Change::Flush));
    Ok(id)
}
#[unsafe(no_mangle)]
pub fn insert_600(book: &mut Book, market: u64, order: Trig, user: &User, ex: &mut Exch<600>, events: &mut Vec<Event>) -> Result<u64, L1Err> {
    insert(book, market, order, user, ex, events)
}
#[unsafe(no_mangle)]
pub fn insert_234(book: &mut Book, market: u64, order: Trig, user: &User, ex: &mut Exch<234>, events: &mut Vec<Event>) -> Result<u64, L1Err> {
    insert(book, market, order, user, ex, events)
}
pub const fn same(a: usize, b: usize) { if a != b { panic!("layout") } }
pub const LAY: () = {
    same(size_of::<Trig>(), 0xd8); same(size_of::<Waiting>(), 0xd8); same(size_of::<Row>(), 0xa8); same(size_of::<Event>(), 0x2b8);
    same(std::mem::offset_of!(Book, users), 0xe8); same(std::mem::offset_of!(Book, market), 0x110);
    same(std::mem::offset_of!(Exch<600>, next_id), 0x38); same(std::mem::offset_of!(Exch<600>, clock), 0x60);
    same(std::mem::offset_of!(Exch<600>, dexes), 0x1330); same(std::mem::offset_of!(Exch<600>, stats), 0x14d8);
    same(std::mem::offset_of!(Exch<600>, counts), 0x15a8); same(std::mem::offset_of!(Exch<234>, counts), 0xa38); same(std::mem::offset_of!(Exch<600>, limit), 0x15d0);
    same(std::mem::offset_of!(Exch<600>, flag), 0x170a); same(std::mem::offset_of!(Placement, clock), 0xe0);
    same(std::mem::offset_of!(Placement, user), 0xec); same(std::mem::offset_of!(Placement, hash), 0x101);
    same(std::mem::offset_of!(Terms, reduce_only), 0xa0); same(size_of::<Result<u64, L1Err>>(), 0x28);
};
