// SPDX-License-Identifier: MIT
//! RE-006 3915. Stored-order to frontend-row conversion of node 115: 0x58e9e20 (spot) and 0x58ea8d0 (perp).
//! Layout projections; static comparison only, nothing built is run.
#![allow(dead_code, clippy::all)]
use std::hint::black_box;
use chrono::NaiveDateTime;
pub type User = [u8; 20];
#[derive(Clone)]
pub struct Linked { pub w18: u64, pub user: User, pub legs: Vec<[u64; 4]> }
pub enum Group { None, Peer(u64), Other(u64) }
#[repr(C)]
pub struct Links { pub parent: Option<u64>, pub group: Group, pub children: Vec<u64> }
pub enum Kind { Limit, Market, TakeProfitMarket, TakeProfitLimit, StopMarket, StopLimit, VaultClose, SpotDustConversion, BorrowLiquidation, TwapSlice(u64), TrailingStopMarket }
#[repr(C)]
pub struct Terms {
    pub lots: Option<u64>, pub links: Links, pub kind: Kind, pub linked: Option<Linked>,
    pub limit_px: u64, pub time: u64, pub reduce_only: bool, pub cloid: Option<[u8; 16]>, pub side: bool,
}
#[repr(C)]
pub struct Resting { pub head: (Option<u64>, Option<u64>), pub terms: Terms, pub priority: Option<u32>, pub sz: u64, pub orig: u64, pub id: u64, pub user: User, pub untriggered: bool, pub tif: Tif }
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Tif { Alo, Ioc, Gtc, FrontendMarket, LiquidationMarket }
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Tpsl { Tp, Sl }
#[derive(Clone, Copy)]
pub struct Trigger { pub px: u64, pub is_market: bool, pub tpsl: Tpsl }
pub enum OrderType { Limit(Tif), Trigger(Trigger) }
#[repr(C)]
pub struct Pending { pub terms: Terms, pub trigger: Trigger }
pub type Child = [u64; 9];
pub struct Meta(pub [u64; 8]);
#[repr(C)]
pub struct Entry {
    pub lots: Option<u64>, pub order_type: OrderType, pub limit_px: u64, pub w28: u64, pub side: bool, pub reduce_only: bool,
    pub cloid: Option<[u8; 16]>, pub children: Vec<Child>, pub linked: Option<Linked>, pub meta: &'static Meta, pub id: u64,
    pub time: NaiveDateTime, pub user: User,
}
pub struct Coin(String);
pub struct Row {
    coin: Coin, side: bool, price: f64, amount: f64, id: u64, time: u64, trigger: String, active: bool, px: f64,
    pub children: Vec<Row>, position: bool, reduce: bool, name: String, orig: f64, tif: u8, cloid: Option<[u8; 16]>,
}
pub trait Venue {
    type Book;
    fn slab(b: &Self::Book, t: &Resting, m: &Meta) -> (Row, Option<u32>);
    fn trigger(b: &Self::Book, t: &Pending, user: User, id: u64, m: &Meta) -> Row;
    fn child(b: &Self::Book, user: &User, m: &Meta, id: &u64, time: &NaiveDateTime, linked: &Option<Linked>, c: Child) -> Row;
}
fn millis(t: NaiveDateTime) -> u64 { t.and_utc().timestamp_millis().max(0) as u64 }
#[inline(never)]
pub(crate) fn convert<V: Venue>(book: &V::Book, e: Entry) -> Row {
    let user = e.user; let meta = e.meta; let id = e.id; let time = e.time; let linked = e.linked; let children = e.children;
    let mut row = match e.order_type {
        OrderType::Limit(tif) => {
            let sz = e.lots.unwrap_or(0);
            let kind = if tif == Tif::FrontendMarket { Kind::Market } else { Kind::Limit };
            let r = Resting {
                head: (None, None),
                terms: Terms {
                    linked: linked.clone(), lots: e.lots, links: Links { parent: None, group: Group::None, children: Vec::new() }, kind,
                    limit_px: e.limit_px, time: millis(e.time), reduce_only: e.reduce_only, cloid: e.cloid, side: e.side,
                },
                priority: None, sz, orig: sz, id: e.id, user: e.user, untriggered: e.lots.is_none(), tif,
            };
            V::slab(book, &r, meta).0
        }
        OrderType::Trigger(t) => {
            let p = Pending {
                terms: Terms {
                    linked: linked.clone(),
                    kind: match (t.tpsl, t.is_market) {
                        (Tpsl::Tp, true) => Kind::TakeProfitMarket, (Tpsl::Tp, false) => Kind::TakeProfitLimit,
                        (Tpsl::Sl, true) => Kind::StopMarket, (Tpsl::Sl, false) => Kind::StopLimit,
                    },
                    lots: e.lots, links: Links { parent: None, group: Group::None, children: Vec::new() },
                    limit_px: e.limit_px, time: millis(e.time), reduce_only: e.reduce_only, cloid: e.cloid, side: e.side,
                },
                trigger: t,
            };
            V::trigger(book, &p, e.user, e.id, meta)
        }
    };
    row.children = collect_rows(children.into_iter().map(|c| V::child(book, &user, meta, &id, &time, &linked, c)));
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
#[inline(never)] fn spot_child(b: &SpotBook, u: &User, m: &Meta, id: &u64, t: &NaiveDateTime, l: &Option<Linked>, c: Child) -> Row { let e = Entry { lots: None, order_type: OrderType::Limit(Tif::Gtc), limit_px: c[0], w28: 0, side: false, reduce_only: false, cloid: None, children: Vec::new(), linked: l.clone(), meta: unsafe { &*(m as *const Meta) }, id: *id, time: *t, user: *u }; black_box(&e); convert::<Spot>(b, e) }
#[inline(never)] fn perp_child(b: &PerpBook, u: &User, m: &Meta, id: &u64, t: &NaiveDateTime, l: &Option<Linked>, c: Child) -> Row { let e = Entry { lots: None, order_type: OrderType::Limit(Tif::Gtc), limit_px: c[0], w28: 0, side: false, reduce_only: false, cloid: None, children: Vec::new(), linked: l.clone(), meta: unsafe { &*(m as *const Meta) }, id: *id, time: *t, user: *u }; black_box(&e); convert::<Perp>(b, e) }
impl Venue for Spot {
    type Book = SpotBook;
    fn slab(b: &SpotBook, t: &Resting, m: &Meta) -> (Row, Option<u32>) { spot_slab(b, t, m) }
    fn trigger(b: &SpotBook, t: &Pending, u: User, id: u64, m: &Meta) -> Row { spot_trigger(b, t, u, id, m) }
    fn child(b: &SpotBook, u: &User, m: &Meta, id: &u64, t: &NaiveDateTime, l: &Option<Linked>, c: Child) -> Row { spot_child(b, u, m, id, t, l, c) }
}
impl Venue for Perp {
    type Book = PerpBook;
    fn slab(b: &PerpBook, t: &Resting, m: &Meta) -> (Row, Option<u32>) { perp_slab(b, t, m) }
    fn trigger(b: &PerpBook, t: &Pending, u: User, id: u64, m: &Meta) -> Row { perp_trigger(b, t, u, id, m) }
    fn child(b: &PerpBook, u: &User, m: &Meta, id: &u64, t: &NaiveDateTime, l: &Option<Linked>, c: Child) -> Row { perp_child(b, u, m, id, t, l, c) }
}
#[inline(never)]
pub fn anchor() {
    black_box(convert::<Spot> as fn(&SpotBook, Entry) -> Row);
    black_box(convert::<Perp> as fn(&PerpBook, Entry) -> Row);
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
