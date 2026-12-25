// SPDX-License-Identifier: MIT
//! RE-006 #3915. Stored-order to frontend-row conversion of node 115: 0x58e9e20 (spot) and 0x58ea8d0 (perp).
//! Layout projections with opaque callees; static comparison only. See README.md.
#![allow(dead_code, clippy::all)]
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
use std::hint::black_box;
pub use types::*;
pub trait Venue {
    type Book;
    /// Reads the time of the entry. The unused copy is a build device, see README.md.
    fn read(t: &DateTime, _copy: DateTime) -> DateTime { *t }
    fn slab(b: &Self::Book, t: &Resting, m: &Meta) -> (Row, Option<u32>);
    fn trigger(b: &Self::Book, t: &Pending, user: User, id: u64, m: &Meta) -> Row;
    fn child(b: &Self::Book, user: &User, m: &Meta, id: &u64, time: &DateTime, linked: &Option<Linked>, c: Child) -> Row;
}
fn millis(t: DateTime) -> u64 { t.millis().max(0) as u64 }
#[inline(never)]
pub(crate) fn convert<V: Venue>(book: &V::Book, e: Entry) -> Row {
    let user = e.user;
    let meta = e.meta;
    let id = e.id;
    let time = e.time;
    let linked = e.linked;
    let children = e.children;
    let mut row = match e.order_type {
        OrderType::Trigger(trigger) => {
            let kind = match (trigger.tpsl, trigger.is_market) {
                (Tpsl::Tp, true) => Kind::TakeProfitMarket,
                (Tpsl::Tp, false) => Kind::TakeProfitLimit,
                (Tpsl::Sl, true) => Kind::StopMarket,
                (Tpsl::Sl, false) => Kind::StopLimit,
            };
            let linked = linked.clone();
            let (at, side, limit_px, lots, reduce_only) = (V::read(&e.time, e.time), e.side, e.limit_px, e.lots, e.reduce_only);
            let links = Links { parent: None, group: Group::None, children: Vec::new() };
            let terms = Terms { lots, limit_px, side, reduce_only, time: millis(at), cloid: e.cloid, linked, links, kind };
            V::trigger(book, &Pending { terms, trigger }, e.user, e.id, meta)
        }
        OrderType::Limit(tif) => {
            let sz = e.lots.unwrap_or(0);
            let kind = if tif == Tif::FrontendMarket { Kind::Market } else { Kind::Limit };
            let linked = linked.clone();
            let (at, side, limit_px, lots, reduce_only) = (V::read(&e.time, e.time), e.side, e.limit_px, e.lots, e.reduce_only);
            let links = Links { parent: None, group: Group::None, children: Vec::new() };
            let terms = Terms { lots, limit_px, side, reduce_only, time: millis(at), cloid: e.cloid, linked, links, kind };
            let r = Resting { head: (None, None), untriggered: e.lots.is_none(), sz, orig: sz, priority: None, user: e.user, tif, terms, id: e.id };
            V::slab(book, &r, meta).0
        }
    };
    let rows = children.into_iter().map(|c| V::child(book, &user, meta, &id, &time, &linked, c));
    row.children = collect_rows(rows);
    row
}
#[inline(never)]
fn collect_rows<I: Iterator<Item = Row>>(i: I) -> Vec<Row> { i.collect() }
#[inline(never)] pub fn drop_terms_a(t: Terms) { black_box(&t); }
#[inline(never)] pub fn drop_terms_b(t: Box<Terms>) { black_box(&t); }
#[inline(never)] pub fn drop_terms_c(t: Vec<Terms>) { black_box(&t); }
#[inline(always)]
fn opaque<T>() -> T {
    if black_box(false) { panic!() }
    unsafe { core::ptr::read(black_box(core::ptr::NonNull::<T>::dangling().as_ptr())) }
}
pub struct Spot; pub struct Perp;
pub struct SpotBook([u64; 35]); pub struct PerpBook([u64; 40]);
#[inline(never)] fn spot_slab(b: &SpotBook, t: &Resting, m: &Meta) -> (Row, Option<u32>) { black_box((b, t, m)); opaque() }
#[inline(never)] fn spot_trigger(b: &SpotBook, t: &Pending, mut u: User, id: u64, m: &Meta) -> Row { black_box((b, t, &mut u, id, m)); opaque() }
#[inline(never)] fn perp_slab(b: &PerpBook, t: &Resting, m: &Meta) -> (Row, Option<u32>) { black_box((b, t, m)); opaque() }
#[inline(never)] fn perp_trigger(b: &PerpBook, t: &Pending, mut u: User, id: u64, m: &Meta) -> Row { black_box((b, t, &mut u, id, m)); opaque() }
#[inline(never)] fn spot_child(b: &SpotBook, u: &User, m: &Meta, id: &u64, t: &DateTime, l: &Option<Linked>, c: Child) -> Row { let e = Entry { lots: None, order_type: OrderType::Limit(Tif::Gtc), limit_px: c[0], w28: 0, side: false, reduce_only: false, cloid: None, children: Vec::new(), linked: l.clone(), meta: unsafe { &*(m as *const Meta) }, id: *id, time: *t, user: *u }; black_box(&e); convert::<Spot>(b, e) }
#[inline(never)] fn perp_child(b: &PerpBook, u: &User, m: &Meta, id: &u64, t: &DateTime, l: &Option<Linked>, c: Child) -> Row { let e = Entry { lots: None, order_type: OrderType::Limit(Tif::Gtc), limit_px: c[0], w28: 0, side: false, reduce_only: false, cloid: None, children: Vec::new(), linked: l.clone(), meta: unsafe { &*(m as *const Meta) }, id: *id, time: *t, user: *u }; black_box(&e); convert::<Perp>(b, e) }
impl Venue for Spot {
    type Book = SpotBook;
    fn slab(b: &SpotBook, t: &Resting, m: &Meta) -> (Row, Option<u32>) { spot_slab(b, t, m) }
    fn trigger(b: &SpotBook, t: &Pending, u: User, id: u64, m: &Meta) -> Row { spot_trigger(b, t, u, id, m) }
    fn child(b: &SpotBook, u: &User, m: &Meta, id: &u64, t: &DateTime, l: &Option<Linked>, c: Child) -> Row { spot_child(b, u, m, id, t, l, c) }
}
impl Venue for Perp {
    type Book = PerpBook;
    fn slab(b: &PerpBook, t: &Resting, m: &Meta) -> (Row, Option<u32>) { perp_slab(b, t, m) }
    fn trigger(b: &PerpBook, t: &Pending, u: User, id: u64, m: &Meta) -> Row { perp_trigger(b, t, u, id, m) }
    fn child(b: &PerpBook, u: &User, m: &Meta, id: &u64, t: &DateTime, l: &Option<Linked>, c: Child) -> Row { perp_child(b, u, m, id, t, l, c) }
}
#[inline(never)] fn seed_spot(b: &SpotBook, e: Entry) -> Row { black_box(&e); convert::<Spot>(b, e) }
#[inline(never)] fn seed_perp(b: &PerpBook, e: Entry) -> Row { black_box(&e); convert::<Perp>(b, e) }
#[unsafe(no_mangle)]
pub fn anchor() {
    black_box(seed_spot as fn(&SpotBook, Entry) -> Row);
    black_box(seed_perp as fn(&PerpBook, Entry) -> Row);
    black_box(drop_terms_a as fn(Terms)); black_box(drop_terms_b as fn(Box<Terms>)); black_box(drop_terms_c as fn(Vec<Terms>));
}
pub const fn same(a: usize, b: usize) { if a != b { panic!("layout") } }
pub const LAY: () = {
    same(std::mem::offset_of!(Entry, order_type), 0x10); same(std::mem::offset_of!(Entry, children), 0x48);
    same(std::mem::offset_of!(Entry, linked), 0x60); same(std::mem::offset_of!(Entry, meta), 0x98);
    same(std::mem::offset_of!(Entry, time), 0xa8); same(std::mem::offset_of!(Entry, user), 0xb4);
    same(std::mem::offset_of!(Terms, kind), 0x48); same(std::mem::offset_of!(Terms, linked), 0x58); same(std::mem::offset_of!(Terms, side), 0xb2);
    same(std::mem::offset_of!(Resting, sz), 0xe0); same(std::mem::offset_of!(Resting, user), 0xf8); same(std::mem::offset_of!(Resting, tif), 0x10d);
    same(std::mem::offset_of!(Pending, trigger), 0xb8); same(size_of::<Row>(), 0xa8); same(std::mem::offset_of!(Row, children), 0x30);
};

/// Eight users of `vec::IntoIter`: they only steer how rustc divides this crate over its two codegen units.
pub mod fill {
    macro_rules! users { ($($name:ident $n:literal)*) => { $(#[inline(never)] #[unsafe(no_mangle)] pub fn $name(x: Vec<[u8; $n]>) { for y in x { std::hint::black_box(&y); } })* } }
    users! { fill_i0 3 fill_i1 4 fill_i2 5 fill_i3 6 fill_i4 7 fill_i5 8 fill_i6 9 fill_i7 10 }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::num::NonZeroI32;
    fn at(year: i32, ordinal: i32, secs: u32, frac: u32) -> DateTime {
        DateTime { date: Date(NonZeroI32::new(year << 13 | ordinal << 4).unwrap()), time: Clock { secs, frac } }
    }
    #[test]
    fn times() {
        assert_eq!(at(1970, 1, 0, 0).millis(), 0);
        assert_eq!(at(2000, 60, 1, 999_999_999).millis(), 951_782_401_999); // 2000-02-29T00:00:01.999
        assert_eq!(at(2025, 359, 86_399, 1_000_000).millis(), 1_766_707_199_001); // 2025-12-25T23:59:59.001
        assert_eq!(at(0, 1, 0, 0).millis(), -62_167_219_200_000); // year 0, the branch for years below 1
        assert_eq!(at(-400, 1, 0, 0).millis(), -62_167_219_200_000 - 146_097 * 86_400_000);
        assert_eq!(millis(at(1969, 365, 86_399, 0)), 0); // clamped
    }
    #[test]
    fn linked_clone_is_exact() {
        let mut legs = Vec::with_capacity(9);
        legs.extend([[1u64, 2, 3, 4], [5, 6, 7, 8]]);
        let a = Linked { w18: 7, user: [9; 20], legs };
        let b = a.clone();
        assert_eq!((b.w18, b.user, b.legs.len(), b.legs.capacity(), b.legs == a.legs), (7, [9; 20], 2, 2, true));
    }
}
