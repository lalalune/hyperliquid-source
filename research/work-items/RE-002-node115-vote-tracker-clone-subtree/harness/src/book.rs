//! Order books, resting orders, time-weighted orders and per-user trading state.
use super::*;
use exch::{AbstractionCounters, CloidTracker, CumFunding, Date, Position, RawVlm, ScaledVlm, SeqMap, FastSeqMap, UserBalance, UserFeeState, UserTokenLegState, UserTokenState, BucketCounter, BoleToken, LegMap, Perp, Spot};
use std::collections::BTreeSet;
use std::num::NonZeroU64;
use votes::SideMap;

/// The two kinds of market a book can trade.
pub trait Market { type Asset: Copy; type Sz: Copy; type Px: Copy + Ord; }
#[derive(Clone)] pub struct PerpMarket;
impl Market for PerpMarket { type Asset = Perp; type Sz = Sz; type Px = Px; }
#[derive(Clone)] pub struct SpotMarket;
impl Market for SpotMarket { type Asset = Spot; type Sz = spot_qty::Sz; type Px = spot_qty::Px; }
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)] pub struct BookOrderKey(pub usize);
#[derive(Clone, Copy)] pub enum Side { Bid, Ask }
#[derive(Clone, Copy)] pub enum Tif { Alo, Ioc, Gtc, FrontendMarket, LiquidationMarket }
#[derive(Clone, Copy)] pub enum TpSl { Tp, Sl }
/// How an order came to exist.
#[derive(Clone, Copy)] pub enum OrderDescription {
    Limit, Market,
    TakeProfitMarket, TakeProfitLimit,
    StopMarket, StopLimit,
    CloseForVaultWithdrawal, SpotDustConversion,
    BorrowLendLiquidation, TwapSlice(TwapId), TrailingStopMarket,
}
/// Parent, child and sibling orders of a grouped order.
#[derive(Clone)] pub struct Relationships { pub children: Vec<Oid>, pub parent: Option<Oid>, pub sibling: Option<Oid> }
#[derive(Clone)] pub struct OrderCore<M: Market> {
    pub timestamp: u64, pub sz: Option<M::Sz>, pub reduce_only: bool,
    pub relationships: Relationships, pub description: OrderDescription,
    pub cloid: Option<exch::Cloid>, pub builder: Option<records::OrderBuilderInfo>,
    pub side: Side, pub limit_px: M::Px,
}
#[derive(Clone)] pub struct BookOrder<M: Market> {
    pub prev_key: Option<BookOrderKey>, pub next_key: Option<BookOrderKey>,
    pub is_position_tpsl: bool, pub resting_sz: M::Sz,
    pub orig_sz: M::Sz, pub priority_rate: Option<PriorityRate>,
    pub user: User, pub tif: Option<Tif>,
    pub core: OrderCore<M>, pub oid: Oid,
}
#[derive(Clone)] pub enum Entry<T> { Vacant(usize), Occupied(T) }
/// Slot storage with a free list.
#[derive(Clone)] pub struct Slab<T> { pub e: Vec<Entry<T>>, pub l: usize, pub n: usize }
#[derive(Clone)] pub struct BookOrders<M: Market>(pub Slab<BookOrder<M>>);
#[derive(Clone)] pub struct LevelSummary<M: Market> { pub s: M::Sz, pub n: u64 }
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)] pub struct PriorityRate(pub u32);
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)] pub struct PriorityKey { pub r: PriorityRate, pub o: Oid }
#[derive(Clone)] pub struct PriorityDequeEntry { pub t: Time, pub k: PriorityKey }
#[derive(Clone)] pub struct Level<M: Market> {
    pub f: Option<BookOrderKey>, pub l: Option<BookOrderKey>, pub p: L1Map<PriorityKey, BookOrderKey>,
    pub q: std::collections::VecDeque<PriorityDequeEntry>, pub z: Option<BookOrderKey>, pub s: LevelSummary<M>,
}
#[derive(Clone)] pub struct Half<M: Market> { pub levels: L1Map<M::Px, Level<M>> }
#[derive(Clone)] pub struct Trigger<M: Market> { pub is_market: bool, pub trigger_px: M::Px, pub tpsl: TpSl }
#[derive(Clone)] pub struct TriggerOrder<M: Market> { pub core: OrderCore<M>, pub trigger: Trigger<M> }
#[derive(Clone)] pub enum RetraceLimit<M: Market> { Pct(u64), Px(M::Px) }
#[derive(Clone)] pub struct TrailingStopOrder<M: Market> { pub a: Option<M::Px>, pub b: Option<M::Px>, pub c: OrderCore<M>, pub r: RetraceLimit<M> }
#[derive(Clone)] pub enum UntriggeredOrder<M: Market> { TrailingStop(TrailingStopOrder<M>), Trigger(TriggerOrder<M>) }
/// In-memory user state of a book: 0x58 bytes (the node's `user_states` rows are 0x70 bytes, 0x458e360), dropped as a set,
/// a vector of 8-byte items and a map of 224-byte `(Oid, UntriggeredOrder)` rows (0x452c1b0), plus one 8-byte word.
/// The conversion from `UserStateSerde` (inlined in 0x3157750) is not reconstructed: this one only keeps the layout.
#[derive(Clone)] pub struct BookUserState<M: Market> { b: BTreeSet<BookOrderKey>, r: Vec<Oid>, u: L1Map<Oid, UntriggeredOrder<M>>, n: u64 }
#[derive(Clone)] pub struct Book<M: Market> {
    pub halfs: SideMap<Half<M>>, pub oid_to_key: FastSeqMap<Oid, BookOrderKey>, pub cloid_tracker: CloidTracker, pub bod: BookOrders<M>, pub asset: M::Asset,
    pub user_states: L1Map<User, BookUserState<M>>, pub last_trade_px: M::Px, pub total_sz: M::Sz,
}
#[derive(Clone)] pub struct Books<M: Market>(pub Vec<Book<M>>);

#[derive(Clone)] pub struct TwapTrigger<M: Market> { pub a: bool, pub p: M::Px }
#[derive(Clone)] pub struct TwapSchedule<M: Market> { pub r: bool, pub R: bool, pub a: M::Asset, pub s: Side, pub z: M::Sz, pub d: Duration, pub sp: Option<M::Px> }
#[derive(Clone)] pub struct TwapState<M: Market> { pub u: User, pub s: TwapSchedule<M>, pub n: u64, pub t: Time, pub e: M::Sz, pub E: Ntl, pub S: u64 }
#[derive(Clone)] pub struct WaitingTwap<M: Market> { pub u: User, pub t: TwapTrigger<M>, pub s: TwapSchedule<M>, pub T: u64 }
#[derive(Clone)] pub struct TwapTracker<M: Market> {
    pub running_heap: std::collections::BinaryHeap<small::TwapHeapKey>, pub user_to_id_to_state: L1Map<User, L1Map<TwapId, TwapState<M>>>, pub user_to_id_to_waiting: L1Map<User, L1Map<TwapId, WaitingTwap<M>>>,
}

/// Volume scaled by the exchange's smoothing factor, next to the raw volume.
#[derive(Clone)] pub struct AddCrossScaledVlm { pub a: ScaledVlm, pub c: ScaledVlm }
#[derive(Clone)] pub struct ScaledAndRawVlm { pub s: ScaledVlm, pub r: RawVlm }
#[derive(Clone)] pub struct DailyScaledVlms(pub L1Map<Date, AddCrossScaledVlm>);
#[derive(Clone)] pub struct PositionMap { pub perp_to_position: L1Map<Perp, Position>, pub n_open_positions: usize }
#[derive(Clone)] pub struct PerpUserState {
    pub u: Ntli, pub p: PositionMap, pub D: DailyScaledVlms, pub l: Option<Time>, pub S: ScaledAndRawVlm, pub r: ScaledVlm,
}
#[derive(Clone)] pub struct SpotUserState { pub b: L1Map<Token, UserBalance>, pub D: DailyScaledVlms, pub S: ScaledAndRawVlm }
#[derive(Clone)] pub struct BoleUserState { pub token_to_state: L1Map<BoleToken, LegMap<UserTokenLegState>>, pub o: BucketCounter }
#[derive(Clone)] pub struct FeeUserState {
    pub r: Option<User>, pub F: Option<UserFeeState>, pub m: L1Map<User, u64>, pub l: Option<Date>, pub T: L1Map<Token, UserTokenState>,
}
#[derive(Clone)] pub struct PerpData { pub ntls: SideMap<Ntl>, pub szs: SideMap<Sz>, pub position: Szi, pub px: Px, pub leverage: exch::RawLeverage }
#[derive(Clone)] pub struct UserData { pub a: SeqMap<Perp, PerpData>, pub e: Ntl }
#[derive(Clone)] pub struct OpenOrderTracker { pub user_to_data: SeqMap<User, UserData> }
