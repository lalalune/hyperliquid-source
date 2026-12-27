//! Argument record of the order renderer. Sizes and offsets are the node's; names are descriptive.
use std::marker::PhantomData;
use std::num::NonZeroI32;

/// Quantity with a unit marker, as in RE-006-node115-order-modify-events.
#[derive(Clone)]
pub struct Qty<Unit>(pub u64, pub PhantomData<Unit>);
#[derive(Clone, Copy)]
pub enum Side { Bid, Ask }
#[derive(Clone, Copy)]
pub enum Tif { Alo, Ioc, Gtc, FrontendMarket }
#[derive(Clone, Copy)]
pub enum Tpsl { Tp, Sl }
pub struct Limit { pub tif: Tif }
pub struct Trigger { pub is_market: bool, pub trigger_px: Qty<()>, pub tpsl: Tpsl }
pub enum OrderType { Limit(Limit), Trigger(Trigger) }
pub struct Order {
    pub limit_px: Qty<()>,
    pub asset: usize,
    pub side: Side,
    pub sz: Option<Qty<()>>,
    pub reduce_only: bool,
    pub order_type: OrderType,
    pub cloid: Option<[u8; 16]>,
}
const _: [(); 0x48] = [(); std::mem::size_of::<Order>()];

#[derive(Clone, Copy)]
pub struct User(pub [u8; 20]);
/// Block time: a non-zero date and two words, as in chrono's NaiveDateTime.
#[derive(Clone, Copy)]
pub struct Time { pub date: NonZeroI32, pub secs: u32, pub frac: u32 }
pub struct SpotMeta { pub tokens: Vec<u64> }
pub struct Book { pub words: [u64; 0x24] }

/// 32-byte row that is copied as a block.
#[derive(Clone, Copy)]
pub struct Leg(pub [u64; 4]);
#[derive(Clone)]
pub struct Route { pub user: User, pub word: u64, pub legs: Vec<Leg> }

pub struct Entry<'a> {
    pub order: Order,
    pub user: User,
    pub spot_meta: &'a SpotMeta,
    pub oid: u64,
    pub time: Time,
    pub route: Option<Route>,
    pub children: Vec<Order>,
}
const _: [(); 0xc8] = [(); std::mem::size_of::<Entry>()];
const _: [(); 0] = [(); std::mem::offset_of!(Entry, order)];
const _: [(); 0x48] = [(); std::mem::offset_of!(Entry, children)];
const _: [(); 0x60] = [(); std::mem::offset_of!(Entry, route)];
const _: [(); 0x98] = [(); std::mem::offset_of!(Entry, spot_meta)];
const _: [(); 0xa0] = [(); std::mem::offset_of!(Entry, oid)];
const _: [(); 0xa8] = [(); std::mem::offset_of!(Entry, time)];
const _: [(); 0xb4] = [(); std::mem::offset_of!(Entry, user)];

/// Row of 0xa8 bytes: two strings, child rows and one more string own memory.
/// `part` stands for a member whose drop can unwind.
#[repr(C)]
pub struct Row { pub coin: String, pub side: String, pub children: Vec<Row>, pub order_type: String, pub part: super::Part, pub words: [u64; 8] }
const _: [(); 0xa8] = [(); std::mem::size_of::<Row>()];
