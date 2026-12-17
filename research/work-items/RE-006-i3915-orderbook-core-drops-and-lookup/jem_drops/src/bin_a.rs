#![forbid(unsafe_code)]
#![allow(dead_code)]

use core::hint::black_box;
use core::num::NonZeroU64;
use std::collections::{BTreeMap, VecDeque};
use tikv_jemallocator::Jemalloc;

#[global_allocator]
static GLOBAL: Jemalloc = Jemalloc;

#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Side { Bid, Ask }

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Tpsl { Tp, Sl }

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Tif { Alo, Ioc, Gtc, FrontendMarket, LiquidationMarket }

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum OrderDescription {
    Limit, Market, TakeProfitMarket, TakeProfitLimit, StopMarket, StopLimit,
    CloseForVaultWithdrawal, SpotDustConversion, BoleLiquidation,
    TwapSlice(u64), TrailingStopMarket,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Oid(pub u64);

#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Sz(pub u64);

#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Px(pub NonZeroU64);

#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct User(pub [u8; 20]);

#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Time(pub u64);

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Cloid(pub u128);

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct SubBuilder {
    pub builder: User,
    pub share: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OrderBuilderInfo {
    pub builder: User,
    pub fee_rate: u64,
    pub sub_builders: Vec<SubBuilder>,
}

#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct Relationships {
    pub children: Vec<Oid>,
    pub parent: Option<Oid>,
    pub sibling: Option<Oid>,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Trigger {
    pub is_market: bool,
    pub trigger_px: Px,
    pub tpsl: Tpsl,
}

#[derive(Clone, Debug, PartialEq, Eq)]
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

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TriggerOrder {
    pub core: OrderCore,
    pub trigger: Trigger,
}

#[derive(Clone, Debug, PartialEq, Eq)]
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

#[derive(Clone, Debug)]
pub enum SlabEntry {
    Vacant(usize),
    Occupied(BookOrder),
}

#[derive(Clone, Debug, Default)]
pub struct Slab {
    pub entries: Vec<SlabEntry>,
    pub len: usize,
    pub next: usize,
}

#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct LevelSummary {
    pub sz: u64,
    pub n_orders: usize,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct PriorityKey {
    pub priority_rate: u32,
    pub oid: Oid,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct TimeMeta {
    pub a: u64,
    pub b: u32,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct PriorityDequeEntry {
    pub key: PriorityKey,
    pub time: TimeMeta,
}

#[derive(Clone, Debug)]
pub struct Map32<K, V> {
    pub inner: BTreeMap<K, V>,
    pub extra: u64,
}
impl<K, V> Default for Map32<K, V> {
    fn default() -> Self {
        Self { inner: BTreeMap::new(), extra: 0 }
    }
}

#[derive(Clone, Debug, Default)]
pub struct Level {
    pub first_key: Option<usize>,
    pub last_key: Option<usize>,
    pub zero_region_front: Option<usize>,
    pub priority_deque: VecDeque<PriorityDequeEntry>,
    pub priority_key_to_order_key: Map32<PriorityKey, usize>,
    pub summary: LevelSummary,
}

#[derive(Clone, Debug, Default)]
pub struct Half {
    pub levels: Map32<i64, Level>,
}

#[derive(Clone, Debug, Default)]
pub struct UserState {
    pub book_order_keys: Map32<Oid, usize>,
    pub reduce_only_oids: VecDeque<Oid>,
    pub untriggered_orders: VecDeque<u32>,
}

fn main() {
    // Direct trait method fn pointers — no wrapper inlining!
    black_box((
        <OrderCore as Clone>::clone as fn(&OrderCore) -> OrderCore,
        <BookOrder as Clone>::clone as fn(&BookOrder) -> BookOrder,
        <Relationships as Clone>::clone as fn(&Relationships) -> Relationships,
        <OrderBuilderInfo as Clone>::clone as fn(&OrderBuilderInfo) -> OrderBuilderInfo,
        <Option<OrderBuilderInfo> as Clone>::clone as fn(&Option<OrderBuilderInfo>) -> Option<OrderBuilderInfo>,
        <TriggerOrder as Clone>::clone as fn(&TriggerOrder) -> TriggerOrder,
        <SlabEntry as Clone>::clone as fn(&SlabEntry) -> SlabEntry,
        <Slab as Clone>::clone as fn(&Slab) -> Slab,
        <Level as Clone>::clone as fn(&Level) -> Level,
        <Half as Clone>::clone as fn(&Half) -> Half,
        <UserState as Clone>::clone as fn(&UserState) -> UserState,
        <Vec<SlabEntry> as Clone>::clone as fn(&Vec<SlabEntry>) -> Vec<SlabEntry>,
        <Vec<BookOrder> as Clone>::clone as fn(&Vec<BookOrder>) -> Vec<BookOrder>,
        <Vec<OrderCore> as Clone>::clone as fn(&Vec<OrderCore>) -> Vec<OrderCore>,
        <Vec<SubBuilder> as Clone>::clone as fn(&Vec<SubBuilder>) -> Vec<SubBuilder>,
    ));
    black_box((
        <OrderCore as PartialEq>::eq as fn(&OrderCore, &OrderCore) -> bool,
        <BookOrder as PartialEq>::eq as fn(&BookOrder, &BookOrder) -> bool,
        <Relationships as PartialEq>::eq as fn(&Relationships, &Relationships) -> bool,
        <OrderBuilderInfo as PartialEq>::eq as fn(&OrderBuilderInfo, &OrderBuilderInfo) -> bool,
        <TriggerOrder as PartialEq>::eq as fn(&TriggerOrder, &TriggerOrder) -> bool,
        <OrderDescription as PartialEq>::eq as fn(&OrderDescription, &OrderDescription) -> bool,
        <PriorityKey as Ord>::cmp as fn(&PriorityKey, &PriorityKey) -> core::cmp::Ordering,
        <Level as Default>::default as fn() -> Level,
        <Half as Default>::default as fn() -> Half,
        <UserState as Default>::default as fn() -> UserState,
        <Slab as Default>::default as fn() -> Slab,
    ));
    black_box((
        core::ptr::drop_in_place::<OrderCore> as unsafe fn(*mut OrderCore),
        core::ptr::drop_in_place::<BookOrder> as unsafe fn(*mut BookOrder),
        core::ptr::drop_in_place::<(BookOrder, BookOrder)> as unsafe fn(*mut (BookOrder, BookOrder)),
        core::ptr::drop_in_place::<Option<BookOrder>> as unsafe fn(*mut Option<BookOrder>),
        core::ptr::drop_in_place::<Option<(BookOrder, bool)>> as unsafe fn(*mut Option<(BookOrder, bool)>),
        core::ptr::drop_in_place::<Option<OrderCore>> as unsafe fn(*mut Option<OrderCore>),
        core::ptr::drop_in_place::<SlabEntry> as unsafe fn(*mut SlabEntry),
        core::ptr::drop_in_place::<Slab> as unsafe fn(*mut Slab),
        core::ptr::drop_in_place::<Vec<SlabEntry>> as unsafe fn(*mut Vec<SlabEntry>),
        core::ptr::drop_in_place::<Vec<BookOrder>> as unsafe fn(*mut Vec<BookOrder>),
        core::ptr::drop_in_place::<Vec<OrderCore>> as unsafe fn(*mut Vec<OrderCore>),
        core::ptr::drop_in_place::<Relationships> as unsafe fn(*mut Relationships),
        core::ptr::drop_in_place::<OrderBuilderInfo> as unsafe fn(*mut OrderBuilderInfo),
        core::ptr::drop_in_place::<Option<OrderBuilderInfo>> as unsafe fn(*mut Option<OrderBuilderInfo>),
        core::ptr::drop_in_place::<TriggerOrder> as unsafe fn(*mut TriggerOrder),
        core::ptr::drop_in_place::<Vec<TriggerOrder>> as unsafe fn(*mut Vec<TriggerOrder>),
        core::ptr::drop_in_place::<Level> as unsafe fn(*mut Level),
        core::ptr::drop_in_place::<Half> as unsafe fn(*mut Half),
        core::ptr::drop_in_place::<UserState> as unsafe fn(*mut UserState),
        core::ptr::drop_in_place::<VecDeque<PriorityDequeEntry>> as unsafe fn(*mut VecDeque<PriorityDequeEntry>),
    ));
}
