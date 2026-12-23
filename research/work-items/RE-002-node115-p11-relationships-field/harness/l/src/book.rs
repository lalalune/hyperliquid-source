//! Order books, resting orders, time-weighted orders and per-user trading state.
use super::*;
use exch::{AbstractionCounters, CloidTracker, CumFunding, Date, Position, RawVlm, ScaledVlm, SeqMap, FastSeqMap, UserBalance, UserFeeState, UserTokenLegState, UserTokenState, BucketCounter, BoleToken, LegMap, Perp, Spot};
use std::collections::BTreeSet;
use std::num::NonZeroU64;
use votes::SideMap;

/// The two kinds of market a book can trade.
pub trait Market: PartialEq + Clone { type Asset: Serialize + PartialEq; type Sz: Serialize + PartialEq + Default + Clone; type Px: Serialize + PartialEq + Ord + Clone; }
#[derive(PartialEq, Clone)] pub struct PerpMarket;
impl Market for PerpMarket { type Asset = Perp; type Sz = Sz; type Px = Px; }
#[derive(PartialEq, Clone)] pub struct SpotMarket;
impl Market for SpotMarket { type Asset = Spot; type Sz = spot_qty::Sz; type Px = spot_qty::Px; }
#[derive(Ser, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)] pub struct BookOrderKey(pub usize);
#[derive(Ser, Clone, Copy, PartialEq)] pub enum Side { #[serde(rename = "B")] Bid, #[serde(rename = "A")] Ask }
#[derive(Ser, Clone, Copy, PartialEq)] pub enum Tif { Alo, Ioc, Gtc, FrontendMarket, LiquidationMarket }
#[derive(Ser, Clone, Copy, PartialEq)] #[serde(rename_all = "camelCase")] pub enum TpSl { Tp, Sl }
/// How an order came to exist.
#[derive(Ser, Clone, Copy, Default, PartialEq)] pub enum OrderDescription {
    #[default] #[serde(rename = "l")] Limit, #[serde(rename = "m")] Market,
    #[serde(rename = "T")] TakeProfitMarket, #[serde(rename = "t")] TakeProfitLimit,
    #[serde(rename = "S")] StopMarket, #[serde(rename = "s")] StopLimit,
    #[serde(rename = "v")] CloseForVaultWithdrawal, #[serde(rename = "d")] SpotDustConversion,
    #[serde(rename = "b")] BorrowLendLiquidation, #[serde(rename = "w")] TwapSlice(TwapId), #[serde(rename = "z")] TrailingStopMarket,
}
/// Parent, child and sibling orders of a grouped order.
#[derive(Ser, Default, PartialEq, Clone)] pub struct Relationships { #[serde(rename = "c", skip_serializing_if = "is_default")] pub children: Vec<Oid>, #[serde(rename = "p", skip_serializing_if = "is_default")] pub parent: Option<Oid>, #[serde(rename = "s", skip_serializing_if = "is_default")] pub sibling: Option<Oid> }
#[derive(Ser, PartialEq, Clone)] #[serde(bound = "")] pub struct OrderCore<M: Market> {
    #[serde(rename = "t", skip_serializing_if = "is_default")] pub timestamp: u64, #[serde(rename = "S", skip_serializing_if = "is_default")] pub sz: M::Sz, #[serde(rename = "r", skip_serializing_if = "is_default")] pub reduce_only: bool,
    #[serde(rename = "R", skip_serializing_if = "is_default")] pub relationships: Relationships, #[serde(rename = "d", skip_serializing_if = "is_default")] pub description: OrderDescription,
    #[serde(rename = "c", skip_serializing_if = "is_default")] pub cloid: Option<exch::Cloid>, #[serde(rename = "b", skip_serializing_if = "is_default")] pub builder: Option<records::OrderBuilderInfo>,
    #[serde(rename = "s")] pub side: Side, #[serde(rename = "l")] pub limit_px: M::Px,
}
#[derive(Ser, PartialEq)] #[serde(bound = "")] pub struct BookOrder<M: Market> {
    #[serde(rename = "p", skip_serializing_if = "is_default")] pub prev_key: Option<BookOrderKey>, #[serde(rename = "n", skip_serializing_if = "is_default")] pub next_key: Option<BookOrderKey>,
    #[serde(rename = "i", skip_serializing_if = "is_default")] pub is_position_tpsl: bool, #[serde(rename = "r", skip_serializing_if = "is_default")] pub resting_sz: M::Sz,
    #[serde(rename = "O", skip_serializing_if = "is_default")] pub orig_sz: M::Sz, #[serde(rename = "P", skip_serializing_if = "is_default")] pub priority_rate: u32,
    #[serde(rename = "u")] pub user: User, #[serde(rename = "t", skip_serializing_if = "is_default")] pub tif: Option<Tif>,
    #[serde(rename = "c")] pub core: OrderCore<M>, #[serde(rename = "o")] pub oid: Oid,
}
#[derive(Ser, PartialEq)] pub enum Entry<T> { Vacant(usize), Occupied(T) }
/// Slot storage with a free list.
#[derive(Ser, PartialEq)] pub struct Slab<T> { pub e: Vec<Entry<T>>, pub l: usize, pub n: usize }
#[derive(Ser, PartialEq)] #[serde(bound = "")] pub struct BookOrders<M: Market>(pub Slab<BookOrder<M>>);
#[derive(Ser, PartialEq)] #[serde(bound = "")] pub struct LevelSummary<M: Market> { pub s: M::Sz, pub n: u64 }
#[derive(Ser, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)] pub struct PriorityRate(pub u32);
#[derive(Ser, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)] pub struct PriorityKey { pub r: PriorityRate, pub o: Oid }
#[derive(Ser, PartialEq)] pub struct PriorityDequeEntry { pub t: Time, pub k: PriorityKey }
#[derive(Ser, PartialEq)] #[serde(bound = "")] pub struct Level<M: Market> {
    #[serde(skip_serializing_if = "is_default")] pub f: Option<BookOrderKey>, #[serde(skip_serializing_if = "is_default")] pub l: Option<BookOrderKey>, #[serde(skip_serializing_if = "is_default")] pub p: L1Map<PriorityKey, BookOrderKey>,
    #[serde(skip_serializing_if = "is_default")] pub q: std::collections::VecDeque<PriorityDequeEntry>, #[serde(skip_serializing_if = "is_default")] pub z: Option<BookOrderKey>, pub s: LevelSummary<M>,
}
#[derive(Ser, PartialEq)] #[serde(bound = "")] pub struct Half<M: Market> { pub levels: L1Map<M::Px, Level<M>> }
#[derive(Ser, PartialEq, Clone)] #[serde(bound = "")] pub struct Trigger<M: Market> { #[serde(rename = "m", skip_serializing_if = "is_default")] pub is_market: bool, #[serde(rename = "p")] pub trigger_px: M::Px, #[serde(rename = "t")] pub tpsl: TpSl }
#[derive(Ser, PartialEq, Clone)] #[serde(bound = "")] pub struct TriggerOrder<M: Market> { #[serde(rename = "c")] pub core: OrderCore<M>, #[serde(rename = "t")] pub trigger: Trigger<M> }
#[derive(Ser, PartialEq, Clone)] #[serde(bound = "")] pub enum RetraceLimit<M: Market> { Pct(u64), Px(M::Px) }
#[derive(Ser, PartialEq, Clone)] #[serde(bound = "")] pub struct TrailingStopOrder<M: Market> { #[serde(skip_serializing_if = "is_default")] pub a: Option<M::Px>, #[serde(skip_serializing_if = "is_default")] pub b: Option<M::Px>, pub c: OrderCore<M>, pub r: RetraceLimit<M> }
#[derive(Ser, PartialEq, Clone)] #[serde(bound = "")] pub enum UntriggeredOrder<M: Market> { #[serde(rename = "t")] TrailingStop(TrailingStopOrder<M>), #[serde(rename = "s")] Trigger(TriggerOrder<M>) }
#[derive(Ser, PartialEq)] #[serde(bound = "")] pub struct UserStateSerde<M: Market> {
    #[serde(rename = "b")] pub book_order_keys: BTreeSet<BookOrderKey>, #[serde(rename = "r")] pub reduce_only_oids: std::collections::VecDeque<Oid>,
    pub U: L1Map<Oid, UntriggeredOrder<M>>, #[serde(rename = "u")] pub untriggered_orders: L1Map<Oid, TriggerOrder<M>>,
}
#[derive(Ser, PartialEq, Clone)] #[serde(bound = "")] #[serde(into = "UserStateSerde<M>")] pub struct BookUserState<M: Market> { pub(crate) b: BTreeSet<BookOrderKey>, pub(crate) r: std::collections::VecDeque<Oid>, pub(crate) U: L1Map<Oid, UntriggeredOrder<M>> }
impl<M: Market> From<BookUserState<M>> for UserStateSerde<M> {
    fn from(s: BookUserState<M>) -> Self {
        let untriggered_orders = s.U.iter().filter_map(|(oid, o)| match o { UntriggeredOrder::Trigger(t) => Some((*oid, t.clone())), UntriggeredOrder::TrailingStop(_) => None }).collect();
        UserStateSerde { book_order_keys: s.b, reduce_only_oids: s.r, U: s.U, untriggered_orders }
    }
}
#[derive(Ser, PartialEq)] #[serde(bound = "")] pub struct Book<M: Market> {
    pub halfs: SideMap<Half<M>>, pub oid_to_key: FastSeqMap<Oid, BookOrderKey>, #[serde(skip_serializing_if = "is_default")] pub cloid_tracker: Option<CloidTracker>, pub bod: BookOrders<M>, pub asset: M::Asset,
    pub user_states: L1Map<User, BookUserState<M>>, pub last_trade_px: Option<M::Px>, pub total_sz: M::Sz,
}
#[derive(Ser, PartialEq)] #[serde(bound = "")] pub struct Books<M: Market>(pub Vec<Book<M>>);

#[derive(Ser, PartialEq)] #[serde(bound = "")] pub struct TwapTrigger<M: Market> { #[serde(skip_serializing_if = "is_default")] pub a: bool, pub p: M::Px }
#[derive(Ser, PartialEq)] #[serde(bound = "")] pub struct TwapSchedule<M: Market> { #[serde(skip_serializing_if = "is_default")] pub r: bool, #[serde(skip_serializing_if = "is_default")] pub R: bool, pub a: M::Asset, pub s: Side, pub z: M::Sz, pub d: Duration, #[serde(skip_serializing_if = "is_default")] pub sp: Option<M::Px> }
#[derive(Ser, PartialEq)] #[serde(bound = "")] pub struct TwapState<M: Market> { pub u: User, pub s: TwapSchedule<M>, pub n: u64, pub t: Time, pub e: M::Sz, pub E: Ntl, pub S: u64 }
#[derive(Ser, PartialEq)] #[serde(bound = "")] pub struct WaitingTwap<M: Market> { pub u: User, pub t: TwapTrigger<M>, pub s: TwapSchedule<M>, pub T: u64 }
#[derive(Ser)] #[serde(bound = "")] pub struct TwapTracker<M: Market> {
    pub running_heap: std::collections::BinaryHeap<small::TwapHeapKey>, pub user_to_id_to_state: L1Map<User, L1Map<TwapId, TwapState<M>>>, #[serde(skip_serializing_if = "is_default")] pub user_to_id_to_waiting: L1Map<User, L1Map<TwapId, WaitingTwap<M>>>,
}

/// Volume scaled by the exchange's smoothing factor, next to the raw volume.
#[derive(Ser, Default, PartialEq)] pub struct AddCrossScaledVlm { #[serde(skip_serializing_if = "is_default")] pub a: ScaledVlm, #[serde(skip_serializing_if = "is_default")] pub c: ScaledVlm }
#[derive(Ser, Default, PartialEq)] pub struct ScaledAndRawVlm { #[serde(skip_serializing_if = "is_default")] pub s: ScaledVlm, #[serde(skip_serializing_if = "is_default")] pub r: RawVlm }
#[derive(Ser, Default, PartialEq)] pub struct DailyScaledVlms(pub L1Map<Date, AddCrossScaledVlm>);
#[cfg(not(feature = "position-module"))]
#[derive(Ser, Default, PartialEq)] pub struct PositionMap { #[serde(rename = "p", skip_serializing_if = "is_default")] pub perp_to_position: L1Map<Perp, Position>, #[serde(rename = "n", skip_serializing_if = "is_default")] pub n_open_positions: usize }
#[cfg(feature = "position-module")]
pub use crate::positions::PositionMap;
#[derive(Ser, PartialEq)] #[serde(rename = "UserState")] pub struct PerpUserState {
    #[serde(skip_serializing_if = "is_default")] pub u: Ntli, #[serde(skip_serializing_if = "is_default")] pub p: PositionMap, #[serde(skip_serializing_if = "is_default")] pub D: DailyScaledVlms, #[serde(skip_serializing_if = "is_default")] pub l: Option<Time>, #[serde(skip_serializing_if = "is_default")] pub S: ScaledAndRawVlm, #[serde(skip_serializing_if = "is_default")] pub r: ScaledVlm,
}
#[derive(Ser, PartialEq)] #[serde(rename = "UserState")] pub struct SpotUserState { #[serde(skip_serializing_if = "is_default")] pub b: L1Map<Token, UserBalance>, #[serde(skip_serializing_if = "is_default")] pub D: DailyScaledVlms, #[serde(skip_serializing_if = "is_default")] pub S: ScaledAndRawVlm }
#[derive(Ser, PartialEq)] #[serde(rename = "UserState")] pub struct BoleUserState { #[serde(rename = "t")] pub token_to_state: L1Map<BoleToken, LegMap<UserTokenLegState>>, #[serde(skip_serializing_if = "is_default")] pub o: BucketCounter }
#[derive(Ser, PartialEq)] #[serde(rename = "UserState")] pub struct FeeUserState {
    #[serde(skip_serializing_if = "is_default")] pub r: Option<User>, #[serde(skip_serializing_if = "is_default")] pub F: Option<UserFeeState>, #[serde(skip_serializing_if = "is_default")] pub m: L1Map<User, u64>, #[serde(skip_serializing_if = "is_default")] pub l: Option<Date>, #[serde(skip_serializing_if = "is_default")] pub T: L1Map<Token, UserTokenState>,
}
#[derive(Ser, PartialEq)] pub struct PerpData { #[serde(rename = "n")] pub ntls: SideMap<Ntl>, #[serde(rename = "s")] pub szs: SideMap<Sz>, #[serde(rename = "P", skip_serializing_if = "is_default")] pub position: Szi, #[serde(rename = "p")] pub px: Px, #[serde(rename = "l")] pub leverage: exch::RawLeverage }
#[derive(Ser, PartialEq)] pub struct UserData { #[serde(skip_serializing_if = "is_default")] pub a: SeqMap<Perp, PerpData>, #[serde(skip_serializing_if = "is_default")] pub e: Ntl }
#[derive(Ser, Default, PartialEq)] pub struct OpenOrderTracker { #[serde(rename = "u")] pub user_to_data: SeqMap<User, UserData> }


pub fn run() {
    all::<Relationships>();
    all::<OrderCore<PerpMarket>>();
    all::<OrderCore<SpotMarket>>();
    all::<BookOrder<PerpMarket>>();
    all::<BookOrder<SpotMarket>>();
    all::<BookOrders<PerpMarket>>();
    all::<BookOrders<SpotMarket>>();
    all::<LevelSummary<PerpMarket>>();
    all::<LevelSummary<SpotMarket>>();
    all::<PriorityKey>();
    all::<PriorityDequeEntry>();
    all::<Level<PerpMarket>>();
    all::<Level<SpotMarket>>();
    all::<Half<PerpMarket>>();
    all::<Half<SpotMarket>>();
    all::<Trigger<PerpMarket>>();
    all::<Trigger<SpotMarket>>();
    all::<TriggerOrder<PerpMarket>>();
    all::<TriggerOrder<SpotMarket>>();
    all::<TrailingStopOrder<PerpMarket>>();
    all::<TrailingStopOrder<SpotMarket>>();
    all::<BookUserState<PerpMarket>>();
    all::<BookUserState<SpotMarket>>();
    all::<Book<PerpMarket>>();
    all::<Book<SpotMarket>>();
    all::<Books<PerpMarket>>();
    all::<Books<SpotMarket>>();
    all::<TwapTrigger<PerpMarket>>();
    all::<TwapTrigger<SpotMarket>>();
    all::<TwapSchedule<PerpMarket>>();
    all::<TwapSchedule<SpotMarket>>();
    all::<TwapState<PerpMarket>>();
    all::<TwapState<SpotMarket>>();
    all::<WaitingTwap<PerpMarket>>();
    all::<WaitingTwap<SpotMarket>>();
    all::<TwapTracker<PerpMarket>>();
    all::<TwapTracker<SpotMarket>>();
    all::<AddCrossScaledVlm>();
    all::<ScaledAndRawVlm>();
    all::<PositionMap>();
    all::<PerpUserState>();
    all::<SpotUserState>();
    all::<BoleUserState>();
    all::<FeeUserState>();
    all::<PerpData>();
    all::<UserData>();
    all::<OpenOrderTracker>();
}
