#![forbid(unsafe_code)]
#![allow(dead_code)]

use core::hint::black_box;
use core::num::NonZeroU64;
use std::collections::{BTreeMap, VecDeque};
use tikv_jemallocator::Jemalloc;

#[global_allocator]
static GLOBAL: Jemalloc = Jemalloc;

pub enum Side { Bid, Ask }
pub enum Tpsl { Tp, Sl }
pub enum Tif { Alo, Ioc, Gtc, FrontendMarket, LiquidationMarket }
pub enum OrderDescription {
    Limit, Market, TakeProfitMarket, TakeProfitLimit, StopMarket, StopLimit,
    CloseForVaultWithdrawal, SpotDustConversion, BoleLiquidation,
    TwapSlice(u64), TrailingStopMarket,
}
pub struct Oid(pub u64);
pub struct Sz(pub u64);
pub struct Px(pub NonZeroU64);
pub struct User(pub [u8; 20]);
pub struct Time(pub u64);
pub struct SubBuilder { pub builder: User, pub share: u64 }
pub struct OrderBuilderInfo { pub builder: User, pub fee_rate: u64, pub sub_builders: Vec<SubBuilder> }
pub struct Relationships { pub children: Vec<Oid>, pub parent: Option<Oid>, pub sibling: Option<Oid> }
pub struct Trigger { pub is_market: bool, pub trigger_px: Px, pub tpsl: Tpsl }

pub struct OrderCore {
    pub timestamp: Time,
    pub sz: Option<Sz>,
    pub reduce_only: bool,
    pub relationships: Relationships,
    pub description: OrderDescription,
    pub cloid: Option<[u8; 16]>,
    pub builder: Option<OrderBuilderInfo>,
    pub side: Side,
    pub limit_px: Px,
}

pub struct TriggerOrder {
    pub core: OrderCore,
    pub trigger: Trigger,
}

pub struct BookOrder {
    pub prev_key: Option<usize>,
    pub next_key: Option<usize>,
    pub is_position_tpsl: bool,
    pub resting_sz: Sz,
    pub orig_sz: Sz,
    pub priority_rate: Option<u32>,
    pub user: User,
    pub tif: Tif,
    pub core: OrderCore,
    pub oid: Oid,
}

pub enum SlabEntry {
    Vacant(usize),
    Occupied(BookOrder),
}

pub struct Slab {
    pub entries: Vec<SlabEntry>,
    pub len: usize,
    pub next: usize,
}

pub struct LevelSummary { pub sz: u64, pub n_orders: usize }
pub struct PriorityKey { pub priority_rate: u32, pub oid: Oid }
pub struct TimeMeta { pub a: u64, pub b: u32 }
pub struct PriorityDequeEntry { pub key: PriorityKey, pub time: TimeMeta }
pub struct Map32<K, V> { pub inner: BTreeMap<K, V>, pub extra: u64 }

pub struct Level {
    pub first_key: Option<usize>,
    pub last_key: Option<usize>,
    pub zero_region_front: Option<usize>,
    pub priority_deque: VecDeque<PriorityDequeEntry>,
    pub priority_key_to_order_key: Map32<PriorityKey, usize>,
    pub summary: LevelSummary,
}

#[inline(never)]
fn d_core(x: OrderCore) { if black_box(x.timestamp.0) == 1 { panic!("1"); } }
#[inline(never)]
fn d_bo(x: BookOrder) { if black_box(x.oid.0) == 1 { panic!("2"); } }
#[inline(never)]
fn d_pair(x: (BookOrder, BookOrder)) { if black_box(x.0.oid.0) == 1 { panic!("3"); } }
#[inline(never)]
fn d_se(x: SlabEntry) { if black_box(false) { panic!("4"); } drop(x); }
#[inline(never)]
fn d_slab(x: Slab) { if black_box(x.len) == 1 { panic!("5"); } }
#[inline(never)]
fn d_opt_bo(x: Option<BookOrder>) { if black_box(x.is_some()) { panic!("6"); } }
#[inline(never)]
fn d_opt_bo_bool(x: Option<(BookOrder, bool)>) { if black_box(x.is_some()) { panic!("7"); } }
#[inline(never)]
fn d_opt_core(x: Option<OrderCore>) { if black_box(x.is_some()) { panic!("8"); } }
#[inline(never)]
fn d_vec_bo(x: Vec<BookOrder>) { if black_box(x.len()) == 1 { panic!("9"); } }
#[inline(never)]
fn d_vec_core(x: Vec<OrderCore>) { if black_box(x.len()) == 1 { panic!("10"); } }
#[inline(never)]
fn d_vec_trig(x: Vec<TriggerOrder>) { if black_box(x.len()) == 1 { panic!("11"); } }
#[inline(never)]
fn d_level(x: Level) { if black_box(x.summary.sz) == 1 { panic!("12"); } }

fn main() {
    black_box((
        d_core as fn(OrderCore),
        d_bo as fn(BookOrder),
        d_pair as fn((BookOrder, BookOrder)),
        d_se as fn(SlabEntry),
        d_slab as fn(Slab),
        d_opt_bo as fn(Option<BookOrder>),
        d_opt_bo_bool as fn(Option<(BookOrder, bool)>),
        d_opt_core as fn(Option<OrderCore>),
        d_vec_bo as fn(Vec<BookOrder>),
        d_vec_core as fn(Vec<OrderCore>),
        d_vec_trig as fn(Vec<TriggerOrder>),
        d_level as fn(Level),
    ));
}
