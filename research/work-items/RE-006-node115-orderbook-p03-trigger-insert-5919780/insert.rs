// SPDX-License-Identifier: MIT
//! RE-006 #3915. Book insertion of a waiting trigger order: 0x5919780 (exchange layout N = 600)
//! and 0x5919fc0 (N = 234). Static comparison only; nothing built is linked or run.
//! Callees are opaque local stubs standing in for the #115 functions named in README.md.
//! Types are layout projections (types.rs); the asserts in LAY pin the offsets the target reads.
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
pub use types::*;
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
    fn find(t: &mut Table, hash: u64, eq: &Eq) -> Option<NonNull<usize>>;
    fn stats_or_default<'a>(e: SEntry<'a>) -> &'a mut Stats;
    fn count_entry<'a>(m: &'a mut L1Map<User, u64>, k: User) -> CEntry<'a>;
    fn count_or_default<'a>(e: CEntry<'a>) -> &'a mut u64;
    fn digest(flag: u8, b: u64, a: u64, z: u64) -> [u8; 32];
}
trait Get { fn get(&self, k: &User) -> Option<&u64>; }
impl Get for L1Map<User, u64> {
    #[inline]
    fn get(&self, k: &User) -> Option<&u64> {
        match self { L1Map::Small(d) => match unsafe { count_search(d, k) } { Ok(i) => d.get(i).map(|e| &e.1), Err(_) => None }, L1Map::Tree(m) => m.get(k) }
    }
}
pub mod im {
    use super::*;
    pub trait Im {
        fn entry(&mut self, key: User) -> SEntry<'_>;
        fn core(&mut self, hash: u64, key: User) -> SEntry<'_>;
    }
    impl Im for IndexMap {
        fn entry(&mut self, key: User) -> SEntry<'_> {
            let hash = unsafe { hash_user(self.hasher, &key) };
            self.core(hash, key)
        }
        fn core(&mut self, hash: u64, key: User) -> SEntry<'_> {
            let eq = Eq(&key, self.entries.ptr, self.entries.len);
            match unsafe { find(&mut self.table, hash, &eq) } {
                Some(bucket) => SEntry::Occupied(Occ { entries: &mut self.entries, bucket, table: &mut self.table, hash }),
                None => SEntry::Vacant(Vac { table: &mut self.table, entries: &mut self.entries, hash, key }),
            }
        }
    }
}
use im::Im;
/// Asset code of a market; the spot arm is cold in the target, as in RE-006-node115-i3915-pair-a/admission.rs.
#[inline]
fn asset(market: u64) -> u32 {
    if market / 10_000 == 0 {
        market as u32
    } else if market > 99_899_999 {
        u32::MAX
    } else {
        std::hint::cold_path();
        (market + 100_000) as u32
    }
}
#[inline(never)]
unsafe fn gate<const N: usize>(ex: &Exch<N>, s: &Scope) -> Result<(), Why> { core::hint::black_box((ex, s)); opaque() }
/// Stand-in for the key hash 0x4ef4560: not its algorithm. The caller only depends on it being read-only and nounwind.
#[inline(never)]
unsafe fn hash_user(h: Hasher, k: &User) -> u64 {
    let mut a = h.0;
    for b in k {
        a = (a ^ *b as u64).wrapping_mul(h.1).rotate_left(23);
    }
    a
}
trait Add { fn added(&mut self, user: User); }
impl<const N: usize> Add for Exch<N> {
    #[inline]
    fn added(&mut self, user: User) {
        let stats = unsafe { stats_or_default(self.stats.entry(user)) };
        stats.orders = stats.orders.saturating_add(1);
        self.total = self.total.saturating_add(1);
        let count = unsafe { count_or_default(count_entry(&mut self.counts, user)) };
        *count = count.saturating_add(1);
    }
}
/// One body for both exchange layouts: N = 600 words gives 0x5919780, N = 234 gives 0x5919fc0.
pub fn insert<const N: usize>(book: &mut Book, market: u64, order: Trig, user: &User, ex: &mut Exch<N>, events: &mut Vec<Event>) -> Result<u64, L1Err> {
    if book.market != market {
        return Err(L1Err::WrongMarket);
    }
    let counts = &ex.counts;
    let total = ex.total;
    let limit = ex.limit;
    if counts.get(user).copied().unwrap_or(0) > 9 {
        return Err(L1Err::UserTooMany);
    }
    if total >= limit {
        return Err(L1Err::TooMany);
    }
    let scope = Scope::User { user: *user, reduce_only: order.terms.reduce_only };
    if let Err(why) = unsafe { gate(ex, &scope) } {
        return Err(L1Err::Gate { asset: asset(market), why });
    }
    let clock = ex.clock;
    let id = ex.next_id;
    ex.next_id = id.saturating_add(1);
    let dex = {
        let dexes = &ex.dexes[..];
        let i = (market / 10_000) as usize;
        let i = if i < dexes.len() { Some(i) } else { None }.ok_or(L1Err::NoDex).unwrap();
        // The index was checked on the line above.
        unsafe { dexes.get_unchecked(i) }
    };
    let row = unsafe { row(market, &order, id, dex) };
    let state = unsafe { user_or_default(user_entry(&mut book.users, *user)) };
    if let Some(mut old) = unsafe { wait_insert(&mut state.waiting, id, Waiting::Trig(order)) } {
        let terms = match &mut old {
            Waiting::Trig(t) => &mut t.terms,
            Waiting::Child(c) => &mut c.terms,
        };
        drop(std::mem::take(&mut terms.links.children));
    }
    ex.added(*user);
    push(events, Event::Change(Change::Placed(Placement {
        row,
        linked: Linked { legs: None, w: std::mem::MaybeUninit::uninit() },
        clock,
        user: *user,
        hash: Some(match &ex.src {
            Src::On { a, b, .. } => unsafe { digest(ex.flag, *b, *a, 0) },
            Src::Off => [0; 32],
        }),
        done: false,
    })));
    put(events, Change::Flush);
    Ok(id)
}
type F<const N: usize> = fn(&mut Book, u64, Trig, &User, &mut Exch<N>, &mut Vec<Event>) -> Result<u64, L1Err>;
#[unsafe(no_mangle)] pub static INSERT_600: F<600> = insert::<600>;
#[unsafe(no_mangle)] pub static INSERT_234: F<234> = insert::<234>;
#[unsafe(no_mangle)] pub unsafe fn probe(a: u8, b: u64, c: u64, d: u64) -> [u8; 32] { unsafe { digest(a, b, c, d) } }
pub const fn same(a: usize, b: usize) { if a != b { panic!("layout") } }
pub const LAY: () = {
    same(size_of::<Trig>(), 0xd8); same(size_of::<Waiting>(), 0xd8); same(size_of::<Row>(), 0xa8); same(size_of::<Event>(), 0x2b8);
    same(std::mem::offset_of!(Book, users), 0xe8); same(std::mem::offset_of!(Book, market), 0x110);
    same(std::mem::offset_of!(Exch<600>, next_id), 0x38); same(std::mem::offset_of!(Exch<600>, clock), 0x60);
    same(std::mem::offset_of!(Exch<600>, dexes), 0x1330); same(std::mem::offset_of!(Exch<600>, stats), 0x14d8);
    same(std::mem::offset_of!(Exch<600>, counts), 0x15a8); same(std::mem::offset_of!(Exch<234>, counts), 0xa38); same(std::mem::offset_of!(Exch<600>, limit), 0x15d0);
    same(std::mem::offset_of!(Exch<600>, flag), 0x170a); same(std::mem::offset_of!(Placement, clock), 0xe0);
    same(std::mem::offset_of!(Placement, user), 0xec); same(std::mem::offset_of!(Placement, row), 0); same(std::mem::offset_of!(Placement, linked), 0xa8); same(std::mem::offset_of!(Placement, done), 0x121); same(std::mem::offset_of!(Placement, hash), 0x100);
    same(std::mem::offset_of!(Terms, reduce_only), 0xa0); same(size_of::<Result<u64, L1Err>>(), 0x70);
};

#[cfg(test)]
#[test]
fn asset_code_boundaries() {
    let codes = [0, 9_999, 10_000, 99_899_999, 99_900_000, 1 << 32, u64::MAX].map(asset);
    assert_eq!(codes, [0, 9_999, 110_000, 99_999_999, u32::MAX, u32::MAX, u32::MAX]);
}
