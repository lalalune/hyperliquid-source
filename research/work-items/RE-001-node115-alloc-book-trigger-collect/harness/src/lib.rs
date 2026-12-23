//! RE-001 alloc: Vec<(Oid, UntriggeredOrder<M>)>::from_iter over the legacy untriggered_orders map, node #115 0x5b7ece0 and
//! 0x5b931c0 (1,643 B each). Harness taken from RE-010-i3924-book-user-state-from (the same From impl and L1Map stand-in) with
//! two changes: the L1Map IntoIter forwards size_hint, and the order payloads use the field types of the book model in
//! RE-008-node115-vendored-p02-decoders (OrderCore with timestamp: Option<u64>, Relationships, Option<OrderBuilderInfo>, ...)
//! instead of [u64; N] blocks, so rows are moved field by field as in the node.
//! Names and exact field types are not established by the node; sizes, the niche at row+8 and the two owned buffers are.
//! The drive_* and dropmap_* functions are harness callers, not node code. All names are ours. MIT.
#![allow(non_snake_case, dead_code)]
use l1::L1Map;
use std::collections::{BTreeSet, VecDeque};
use std::marker::PhantomData;
#[global_allocator]
static A: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)] pub struct Oid(pub u64);
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)] pub struct BookOrderKey(pub u64);
pub struct PerpMarket; pub struct SpotMarket;
pub struct Px(pub std::num::NonZeroU64);
pub struct Sz(pub u64);
pub struct TwapId(pub u64);
pub struct Address(pub [u8; 20]);
pub struct Cloid(pub [u8; 16]);
pub struct BuilderShare { pub b: Address, pub s: u64 }
pub struct OrderBuilderInfo { pub b: Address, pub f: u64, pub s: Vec<BuilderShare> }
pub struct Relationships { pub children: Vec<Oid>, pub parent: Option<Oid>, pub sibling: Option<Oid> }
pub enum OrderDescription { Limit, Market, TakeProfitMarket, TakeProfitLimit, StopMarket, StopLimit, CloseForVaultWithdrawal, SpotDustConversion, BorrowLendLiquidation, TwapSlice(TwapId), TrailingStopMarket }
pub enum Side { Bid, Ask }
pub enum TpSl { Tp, Sl }
pub struct OrderCore<M> { pub timestamp: Option<u64>, pub sz: Sz, pub reduce_only: bool, pub relationships: Relationships, pub description: OrderDescription, pub cloid: Option<Cloid>, pub builder: Option<OrderBuilderInfo>, pub side: Side, pub limit_px: Px, _m: PhantomData<M> }
pub struct Trigger { pub is_market: bool, pub trigger_px: Px, pub tpsl: TpSl }
pub struct TriggerOrder<M> { pub core: OrderCore<M>, pub trigger: Trigger }
pub enum RetraceLimit { Pct(u64), Px(Px) }
pub struct TrailingStopOrder<M> { pub a: Option<Px>, pub b: Option<Px>, pub c: OrderCore<M>, pub r: RetraceLimit }
pub enum UntriggeredOrder<M> { TrailingStop(TrailingStopOrder<M>), Trigger(TriggerOrder<M>) }
pub struct UserStateSerde<M> {
    pub book_order_keys: VecDeque<BookOrderKey>,
    pub reduce_only_oids: BTreeSet<Oid>,
    pub U: Option<L1Map<Oid, UntriggeredOrder<M>>>,
    pub untriggered_orders: L1Map<Oid, TriggerOrder<M>>,
}
pub struct BookUserState<M> { b: VecDeque<BookOrderKey>, r: BTreeSet<Oid>, u: L1Map<Oid, UntriggeredOrder<M>> }
impl<M> From<UserStateSerde<M>> for BookUserState<M> {
    fn from(s: UserStateSerde<M>) -> Self {
        let UserStateSerde { reduce_only_oids, book_order_keys, U, untriggered_orders } = s;
        let u = U.unwrap_or_else(|| untriggered_orders.into_iter().map(|(o, t)| (o, UntriggeredOrder::Trigger(t))).collect());
        BookUserState { r: reduce_only_oids, b: book_order_keys, u }
    }
}
#[unsafe(no_mangle)] pub fn drive_p(s: UserStateSerde<PerpMarket>) -> BookUserState<PerpMarket> { std::hint::black_box(BookUserState::from(std::hint::black_box(s))) }
#[unsafe(no_mangle)] pub fn drive_s2(s: UserStateSerde<SpotMarket>) -> BookUserState<SpotMarket> { BookUserState::from(s) }
#[unsafe(no_mangle)] pub fn drive_p2(s: UserStateSerde<PerpMarket>) -> BookUserState<PerpMarket> { BookUserState::from(s) }
#[unsafe(no_mangle)] pub fn drive_s(s: UserStateSerde<SpotMarket>) -> BookUserState<SpotMarket> { std::hint::black_box(BookUserState::from(std::hint::black_box(s))) }
#[unsafe(no_mangle)] pub fn dropmap_p(m: std::collections::BTreeMap<Oid, TriggerOrder<PerpMarket>>) { drop(m) }
#[unsafe(no_mangle)] pub fn dropmap_p2(m: std::collections::BTreeMap<Oid, TriggerOrder<PerpMarket>>) { drop(std::hint::black_box(m)) }
#[unsafe(no_mangle)] pub fn dropmap_s(m: std::collections::BTreeMap<Oid, TriggerOrder<SpotMarket>>) { drop(m) }
