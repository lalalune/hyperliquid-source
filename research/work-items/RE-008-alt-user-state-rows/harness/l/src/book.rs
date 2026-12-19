//! Order books, resting orders, time-weighted orders and per-user trading state.
use super::*;
use exch::{AbstractionCounters, CloidTracker, CumFunding, Date, Position, RawVlm, ScaledVlm, SeqMap, FastSeqMap, UserBalance, UserFeeState, UserTokenLegState, UserTokenState, BucketCounter, BoleToken, LegMap, Perp, Spot};
use std::collections::BTreeSet;
use std::num::NonZeroU64;
use votes::SideMap;

/// The two kinds of market a book can trade.
pub trait Market { type Asset: serde::de::DeserializeOwned + Copy; type Sz: serde::de::DeserializeOwned + Copy + Default; type Px: serde::de::DeserializeOwned + Copy + Ord; }
pub struct PerpMarket;
impl Market for PerpMarket { type Asset = Perp; type Sz = Sz; type Px = Px; }
pub struct SpotMarket;
impl Market for SpotMarket { type Asset = Spot; type Sz = spot_qty::Sz; type Px = spot_qty::Px; }
#[derive(De, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)] pub struct BookOrderKey(pub usize);
#[derive(De, Clone, Copy)] pub enum Side { #[serde(rename = "B", alias = "Bid")] Bid, #[serde(rename = "A", alias = "Ask")] Ask }
#[derive(De, Clone, Copy)] pub enum Tif { Alo, Ioc, Gtc, FrontendMarket, LiquidationMarket }
#[derive(De, Clone, Copy)] #[serde(rename_all = "camelCase")] pub enum TpSl { Tp, Sl }
/// How an order came to exist.
#[derive(De, Clone, Copy, Default)] pub enum OrderDescription {
    #[default] #[serde(rename = "l", alias = "limit")] Limit, #[serde(rename = "m", alias = "market")] Market,
    #[serde(rename = "T", alias = "takeProfitMarket")] TakeProfitMarket, #[serde(rename = "t", alias = "takeProfitLimit")] TakeProfitLimit,
    #[serde(rename = "S", alias = "stopMarket")] StopMarket, #[serde(rename = "s", alias = "stopLimit")] StopLimit,
    #[serde(rename = "v", alias = "closeForVaultWithdrawal")] CloseForVaultWithdrawal, #[serde(rename = "d", alias = "spotDustConversion")] SpotDustConversion,
    #[serde(rename = "b", alias = "borrowLendLiquidation")] BorrowLendLiquidation, #[serde(rename = "w", alias = "twapSlice")] TwapSlice(TwapId), #[serde(rename = "z", alias = "trailingStopMarket")] TrailingStopMarket,
}
/// Parent, child and sibling orders of a grouped order.
#[derive(De, Default)] pub struct Relationships { #[serde(rename = "c", alias = "children", default)] pub children: Vec<Oid>, #[serde(rename = "p", alias = "parent", default)] pub parent: Option<Oid>, #[serde(rename = "s", alias = "sibling", default)] pub sibling: Option<Oid> }
#[derive(De)] #[serde(bound(deserialize = "M: Market"))] pub struct OrderCore<M: Market> {
    #[serde(rename = "t", alias = "timestamp", default)] pub timestamp: u64, #[serde(rename = "S", alias = "sz", default)] pub sz: Option<M::Sz>, #[serde(rename = "r", alias = "reduceOnly", default)] pub reduce_only: bool,
    #[serde(rename = "R", alias = "relationships", default)] pub relationships: Relationships, #[serde(rename = "d", alias = "description", default)] pub description: OrderDescription,
    #[serde(rename = "c", alias = "cloid", default)] pub cloid: Option<exch::Cloid>, #[serde(rename = "b", alias = "i", default)] pub builder: Option<records::OrderBuilderInfo>,
    #[serde(rename = "s", alias = "side")] pub side: Side, #[serde(rename = "l", alias = "limitPx")] pub limit_px: M::Px,
}
#[derive(De)] #[serde(bound(deserialize = "M: Market"))] pub struct BookOrder<M: Market> {
    #[serde(rename = "p", alias = "prev_key", default)] pub prev_key: Option<BookOrderKey>, #[serde(rename = "n", alias = "next_key", default)] pub next_key: Option<BookOrderKey>,
    #[serde(rename = "i", alias = "is_position_tpsl", default)] pub is_position_tpsl: bool, #[serde(rename = "r", alias = "resting_sz", default)] pub resting_sz: M::Sz,
    #[serde(rename = "O", alias = "orig_sz", default)] pub orig_sz: M::Sz, #[serde(rename = "P", alias = "priority_rate", default)] pub priority_rate: Option<PriorityRate>,
    #[serde(rename = "u", alias = "user")] pub user: User, #[serde(rename = "t", alias = "tif")] pub tif: Option<Tif>,
    #[serde(rename = "c", alias = "core")] pub core: OrderCore<M>, #[serde(rename = "o", alias = "oid")] pub oid: Oid,
}
#[derive(De)] pub enum Entry<T> { Vacant(usize), Occupied(T) }
/// Slot storage with a free list.
#[derive(De)] pub struct Slab<T> { pub e: Vec<Entry<T>>, pub l: usize, pub n: usize }
#[derive(De)] #[serde(bound(deserialize = "M: Market"))] pub struct BookOrders<M: Market>(pub Slab<BookOrder<M>>);
#[derive(De)] #[serde(bound(deserialize = "M: Market"))] pub struct LevelSummary<M: Market> { pub s: M::Sz, pub n: u64 }
#[derive(De, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)] pub struct PriorityRate(pub u32);
#[derive(De, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)] pub struct PriorityKey { pub r: PriorityRate, pub o: Oid }
#[derive(De)] pub struct PriorityDequeEntry { pub t: Time, pub k: PriorityKey }
#[derive(De)] #[serde(bound(deserialize = "M: Market"))] pub struct Level<M: Market> {
    #[serde(default)] pub f: Option<BookOrderKey>, #[serde(default)] pub l: Option<BookOrderKey>, #[serde(default)] pub p: L1Map<PriorityKey, BookOrderKey>,
    #[serde(default)] pub q: std::collections::VecDeque<PriorityDequeEntry>, #[serde(default)] pub z: Option<BookOrderKey>, pub s: LevelSummary<M>,
}
#[derive(De)] #[serde(bound(deserialize = "M: Market"))] pub struct Half<M: Market> { pub levels: L1Map<M::Px, Level<M>> }
#[derive(De)] #[serde(bound(deserialize = "M: Market"))] pub struct Trigger<M: Market> { #[serde(rename = "m", alias = "isMarket", default)] pub is_market: bool, #[serde(rename = "p", alias = "triggerPx")] pub trigger_px: M::Px, #[serde(rename = "t", alias = "tpsl")] pub tpsl: TpSl }
#[derive(De)] #[serde(bound(deserialize = "M: Market"))] pub struct TriggerOrder<M: Market> { #[serde(rename = "c", alias = "core")] pub core: OrderCore<M>, #[serde(rename = "t", alias = "trigger")] pub trigger: Trigger<M> }
#[derive(De)] #[serde(bound(deserialize = "M: Market"))] pub enum RetraceLimit<M: Market> { Pct(u64), Px(M::Px) }
#[derive(De)] #[serde(bound(deserialize = "M: Market"))] pub struct TrailingStopOrder<M: Market> { #[serde(default)] pub a: Option<M::Px>, #[serde(default)] pub b: Option<M::Px>, pub c: OrderCore<M>, pub r: RetraceLimit<M> }
#[derive(De)] #[serde(bound(deserialize = "M: Market"))] pub enum UntriggeredOrder<M: Market> { #[serde(rename = "s")] TrailingStop(TrailingStopOrder<M>), #[serde(rename = "t")] Trigger(TriggerOrder<M>) }
#[derive(De)] #[serde(bound(deserialize = "M: Market"))] pub struct UserStateSerde<M: Market> {
    #[serde(rename = "b", alias = "book_order_keys", default)] pub book_order_keys: BTreeSet<BookOrderKey>, #[serde(rename = "r", alias = "reduce_only_oids", default)] pub reduce_only_oids: std::collections::VecDeque<Oid>,
    #[serde(default)] pub U: Option<L1Map<Oid, UntriggeredOrder<M>>>, #[serde(rename = "u", alias = "untriggered_orders", default)] pub untriggered_orders: L1Map<Oid, TriggerOrder<M>>,
}
#[derive(De)] #[serde(from = "UserStateSerde<M>")] #[serde(bound(deserialize = "M: Market"))] pub struct BookUserState<M: Market> { b: BTreeSet<BookOrderKey>, r: std::collections::VecDeque<Oid>, u: L1Map<Oid, UntriggeredOrder<M>> }
/// Older states keep trigger orders under "u" only; they become untriggered orders.
impl<M: Market> From<UserStateSerde<M>> for BookUserState<M> {
    fn from(s: UserStateSerde<M>) -> Self {
        let u = match s.U { Some(u) => u, None => s.untriggered_orders.into_iter().map(|(o, t)| (o, UntriggeredOrder::Trigger(t))).collect() };
        BookUserState { b: s.book_order_keys, r: s.reduce_only_oids, u }
    }
}
#[derive(De)] #[serde(bound(deserialize = "M: Market"))] pub struct Book<M: Market> {
    pub halfs: SideMap<Half<M>>, pub oid_to_key: FastSeqMap<Oid, BookOrderKey>, #[serde(default)] pub cloid_tracker: Option<CloidTracker>, pub bod: BookOrders<M>, pub asset: M::Asset,
    pub user_states: L1Map<User, BookUserState<M>>, pub last_trade_px: Option<M::Px>, pub total_sz: M::Sz,
}
#[derive(De)] #[serde(bound(deserialize = "M: Market"))] pub struct Books<M: Market>(pub Vec<Book<M>>);

#[derive(De)] #[serde(bound(deserialize = "M: Market"))] pub struct TwapTrigger<M: Market> { #[serde(default)] pub a: bool, pub p: M::Px }
#[derive(De)] #[serde(bound(deserialize = "M: Market"))] pub struct TwapSchedule<M: Market> { #[serde(default)] pub r: bool, #[serde(default)] pub R: bool, pub a: M::Asset, pub s: Side, pub z: M::Sz, pub d: Duration, #[serde(default)] pub sp: Option<M::Px> }
#[derive(De)] #[serde(bound(deserialize = "M: Market"))] pub struct TwapState<M: Market> { pub u: User, pub s: TwapSchedule<M>, pub n: u64, pub t: Time, pub e: M::Sz, pub E: Ntl, pub S: u64 }
#[derive(De)] #[serde(bound(deserialize = "M: Market"))] pub struct WaitingTwap<M: Market> { pub u: User, pub t: TwapTrigger<M>, pub s: TwapSchedule<M>, pub T: u64 }
#[derive(De)] #[serde(bound(deserialize = "M: Market"))] pub struct TwapTracker<M: Market> {
    pub running_heap: std::collections::BinaryHeap<small::TwapHeapKey>, pub user_to_id_to_state: L1Map<User, L1Map<TwapId, TwapState<M>>>, #[serde(default)] pub user_to_id_to_waiting: L1Map<User, L1Map<TwapId, WaitingTwap<M>>>,
}

/// Volume scaled by the exchange's smoothing factor, next to the raw volume.
#[derive(De, Default)] pub struct AddCrossScaledVlm { #[serde(default)] pub a: ScaledVlm, #[serde(default)] pub c: ScaledVlm }
#[derive(De, Default)] pub struct ScaledAndRawVlm { #[serde(default)] pub s: ScaledVlm, #[serde(default)] pub r: RawVlm }
#[derive(De, Default)] pub struct DailyScaledVlms(pub L1Map<Date, AddCrossScaledVlm>);
#[derive(De, Default)] pub struct PositionMap { #[serde(rename = "p", alias = "perp_to_position", default)] pub perp_to_position: L1Map<Perp, Position>, #[serde(rename = "n", alias = "n_open_positions", default)] pub n_open_positions: usize }
#[derive(De)] #[serde(rename = "UserState")] pub struct PerpUserState {
    #[serde(default)] pub u: Ntli, #[serde(default)] pub p: PositionMap, #[serde(default)] pub D: DailyScaledVlms, #[serde(default)] pub l: Option<Time>, #[serde(default)] pub S: ScaledAndRawVlm, #[serde(default)] pub r: ScaledVlm,
}
#[derive(De)] #[serde(rename = "UserState")] pub struct SpotUserState { #[serde(default)] pub b: L1Map<Token, UserBalance>, #[serde(default)] pub D: DailyScaledVlms, #[serde(default)] pub S: ScaledAndRawVlm }
#[derive(De)] #[serde(rename = "UserState")] pub struct BoleUserState { #[serde(rename = "t", alias = "token_to_state")] pub token_to_state: L1Map<BoleToken, LegMap<UserTokenLegState>>, #[serde(default)] pub o: BucketCounter }
#[derive(De)] #[serde(rename = "UserState")] pub struct FeeUserState {
    #[serde(default)] pub r: Option<User>, #[serde(default)] pub F: Option<UserFeeState>, #[serde(default)] pub m: L1Map<User, u64>, #[serde(default)] pub l: Option<Date>, #[serde(default)] pub T: L1Map<Token, UserTokenState>,
}
#[derive(De)] pub struct PerpData { #[serde(rename = "n", alias = "ntls")] pub ntls: SideMap<Ntl>, #[serde(rename = "s", alias = "szs")] pub szs: SideMap<Sz>, #[serde(rename = "P", alias = "position", default)] pub position: Szi, #[serde(rename = "p", alias = "px")] pub px: Px, #[serde(rename = "l", alias = "leverage")] pub leverage: exch::RawLeverage }
#[derive(De)] pub struct UserData { #[serde(default)] pub a: SeqMap<Perp, PerpData>, #[serde(default)] pub e: Ntl }
#[derive(De, Default)] pub struct OpenOrderTracker { #[serde(rename = "u", alias = "user_to_data")] pub user_to_data: SeqMap<User, UserData> }


/// Per-user EVM state row (fields g, t, b, T as in RE-001-node115-evm-user-map-27c94d0).
#[derive(De, Default)] #[serde(default)] pub struct EvmUserState { pub g: u64, pub t: usize, pub b: bool, #[serde(rename = "T")] pub time: Time }

#[derive(De, Clone, Copy, Default)] pub struct UsdcRoughNtli(pub i64);
#[derive(De, Clone, Copy)] pub enum StarRestriction { #[serde(rename = "s")] S, #[serde(rename = "v")] V }
#[derive(De, Clone, Copy, Default)] #[serde(rename_all = "camelCase")] pub enum SubDeployerVariant { #[default] RegisterAndAssociateNamedOutcomeFromTemplate, RegisterQuestionFromTemplate, RegisterStandaloneOutcomeFromTemplate, SettleOutcome, SettleQuestion }
impl Default for Nonce { fn default() -> Self { Nonce(0) } }
/// Per-user record in a User-keyed map read by the Locus reader 0x1ac8460. #115 names it `UserState` (wire fields ln, R, C, P, t, no, f, r, a, s).
#[derive(De, Default)] #[serde(default, rename = "UserState")] pub struct LocusUserState {
    pub ln: Nonce, pub R: u64, pub C: UsdcRoughNtli, pub P: UsdcRoughNtli, pub t: Time, pub no: u64, pub f: bool, pub r: u64, pub a: SubDeployerVariant, pub s: Option<StarRestriction>,
}
fn both<'a, T: Deserialize<'a>>(b: &'a [u8]) { use_it::<T>(b); use_it::<Option<T>>(b); }
pub fn run(b: &[u8]) {
    both::<Relationships>(b); both::<OrderCore<PerpMarket>>(b); both::<OrderCore<SpotMarket>>(b); both::<BookOrder<PerpMarket>>(b); both::<BookOrder<SpotMarket>>(b); both::<BookOrders<PerpMarket>>(b); both::<BookOrders<SpotMarket>>(b); both::<LevelSummary<PerpMarket>>(b); both::<LevelSummary<SpotMarket>>(b); both::<PriorityKey>(b); both::<PriorityDequeEntry>(b);
    both::<Level<PerpMarket>>(b); both::<Level<SpotMarket>>(b); both::<Half<PerpMarket>>(b); both::<Half<SpotMarket>>(b); both::<Trigger<PerpMarket>>(b); both::<Trigger<SpotMarket>>(b); both::<TriggerOrder<PerpMarket>>(b); both::<TriggerOrder<SpotMarket>>(b); both::<TrailingStopOrder<PerpMarket>>(b); both::<TrailingStopOrder<SpotMarket>>(b); both::<BookUserState<PerpMarket>>(b); both::<BookUserState<SpotMarket>>(b); both::<Book<PerpMarket>>(b); both::<Book<SpotMarket>>(b); both::<Books<PerpMarket>>(b); both::<Books<SpotMarket>>(b); both::<L1Map<User, EvmUserState>>(b); both::<L1Map<User, LocusUserState>>(b);
    both::<TwapTrigger<PerpMarket>>(b); both::<TwapTrigger<SpotMarket>>(b); both::<TwapSchedule<PerpMarket>>(b); both::<TwapSchedule<SpotMarket>>(b); both::<TwapState<PerpMarket>>(b); both::<TwapState<SpotMarket>>(b); both::<WaitingTwap<PerpMarket>>(b); both::<WaitingTwap<SpotMarket>>(b); both::<TwapTracker<PerpMarket>>(b); both::<TwapTracker<SpotMarket>>(b); both::<AddCrossScaledVlm>(b); both::<ScaledAndRawVlm>(b);
    both::<PositionMap>(b); both::<PerpUserState>(b); both::<SpotUserState>(b); both::<BoleUserState>(b); both::<FeeUserState>(b); both::<PerpData>(b); both::<UserData>(b); both::<OpenOrderTracker>(b);
}
