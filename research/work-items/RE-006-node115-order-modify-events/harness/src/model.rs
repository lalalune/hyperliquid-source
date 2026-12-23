//! Order modification: rewrite the book events of the replacing order so that they describe the modified order.
use crate::render::{render, Row};
use std::hint::black_box;

/// 20-byte account address.
#[derive(Clone, Copy)]
pub struct User(pub [u8; 20]);
#[derive(Clone, Copy, PartialEq)]
pub enum Side { A, B }
#[derive(Clone, Copy)]
pub enum Tif { Alo, Ioc, Gtc, Other }
#[derive(Clone)]
pub enum Tpsl { Tp, Sl }
#[derive(Clone)]
pub enum OrderType {
    Limit { tif: Tif },
    Trigger { is_market: bool, trigger_px: u64, tpsl: Tpsl },
}
#[derive(Clone)]
pub struct Cloid(pub [u8; 16]);
/// Order of the action, in the field order of the wire (a, b, p, s, r, t, c).
#[derive(Clone)]
pub struct Order {
    pub asset: usize,
    pub side: Side,
    pub limit_px: std::num::NonZeroU64,
    pub sz: Option<u64>,
    pub reduce_only: bool,
    pub order_type: OrderType,
    pub cloid: Option<Cloid>,
}
const _: [(); 0x48] = [(); std::mem::size_of::<Order>()];
const _: [(); 0] = [(); std::mem::offset_of!(Order, sz)];
const _: [(); 0x10] = [(); std::mem::offset_of!(Order, order_type)];
const _: [(); 0x20] = [(); std::mem::offset_of!(Order, limit_px)];
const _: [(); 0x28] = [(); std::mem::offset_of!(Order, asset)];
const _: [(); 0x30] = [(); std::mem::offset_of!(Order, side)];
const _: [(); 0x31] = [(); std::mem::offset_of!(Order, reduce_only)];
const _: [(); 0x32] = [(); std::mem::offset_of!(Order, cloid)];

/// Block time (chrono NaiveDateTime has this layout: a non-zero date and two words).
#[derive(Clone, Copy)]
pub struct Time { pub date: std::num::NonZeroI32, pub secs: u32, pub frac: u32 }
pub struct SpotMeta { pub tokens: Vec<u64> }
#[repr(C)]
pub struct Book { _p: [u64; 0x24] }
pub struct Books(pub Vec<Book>);
impl Books {
    pub fn get(&self, asset: usize) -> &Book { &self.0[asset] }
}
/// What the function needs of the exchange state; the two layouts differ in the place of the books.
pub trait State {
    fn time(&self) -> Time;
    fn spot_meta(&self) -> &SpotMeta;
    fn books(&self) -> &Books;
}
macro_rules! state {
    ($name:ident, $books:expr) => {
        #[repr(C)]
        pub struct $name {
            _p0: [u8; 0x60],
            time: Time,
            _p1: [u8; 0x90 - 0x6c],
            spot_meta: SpotMeta,
            _p2: [u8; $books - 0xa8],
            books: Books,
        }
        impl State for $name {
            fn time(&self) -> Time { self.time }
            fn spot_meta(&self) -> &SpotMeta { &self.spot_meta }
            fn books(&self) -> &Books { &self.books }
        }
    };
}
state!(StateA, 0x4648);
state!(StateB, 0x3ad8);

/// Book event of 0x2c8 bytes (only the size and a droppable part matter here).
pub struct Event { pub row: Row, pub tag: u64, pub pad: [u64; 0x2c8 / 8 - 22] }
const _: [(); 0x2c8] = [(); std::mem::size_of::<Event>()];

pub struct Modified<'a, S> {
    pub new_oid: Option<u64>,
    pub order: &'a Order,
    pub state: &'a S,
    pub px_sz: [u64; 2],
    pub old_oid: u64,
    pub filled: f64,
    pub user: User,
}

#[inline(never)]
pub fn rewrite<S: State>(events: &mut Vec<Event>, m: Modified<S>) {
    let Modified { px_sz, old_oid, new_oid, filled, order, state, user } = m;
    let oid = new_oid.unwrap_or(old_oid);
    let side = order.side;
    let row = render(
        state.books().get(order.asset),
        crate::render::Entry { time: state.time(), order: order.clone(), user, spot_meta: state.spot_meta(), oid, trigger: None, children: Vec::new() },
    );
    events.retain(|e| keep(e, &side, &px_sz, state, &old_oid, &oid, &row, &filled, &new_oid));
}

#[inline(never)]
fn keep<S>(e: &Event, side: &Side, px_sz: &[u64; 2], state: &S, old_oid: &u64, oid: &u64, row: &Row, filled: &f64, new_oid: &Option<u64>) -> bool {
    black_box((e.tag, side, px_sz, state as *const S, old_oid, oid, row, filled, new_oid)).0 != 1
}
