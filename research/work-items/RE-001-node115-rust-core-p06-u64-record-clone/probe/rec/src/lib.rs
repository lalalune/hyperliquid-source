//! Model of the book order value cloned at #115 0x5205190 and 0x3916cd0: UntriggeredOrder of BookUserState, the value
//! type of BookUserState.u (L1Map<Oid, UntriggeredOrder>). Names and field order follow the state-JSON harness
//! (RE-001-node115-state-json-readers/harness/l/src/book.rs, records.rs). Exact scalar types are inferred from the
//! #115 layout (README): Px holds a NonZeroU64, OrderCore.timestamp is 16 bytes with a 0/1 tag word.
use std::collections::{BTreeMap, VecDeque};
use std::num::NonZeroU64;

#[derive(Clone, Copy)]
pub struct Oid(pub u64);
#[derive(Clone, Copy)]
pub struct Px(pub NonZeroU64);
#[derive(Clone, Copy)]
pub struct Sz(pub u64);
#[derive(Clone, Copy)]
pub struct TwapId(pub u64);
#[derive(Clone, Copy)]
pub struct Decibps(pub u64);
#[derive(Clone, Copy)]
pub struct H160(pub [u8; 20]);
#[derive(Clone, Copy)]
pub struct H128(pub [u8; 16]);
#[derive(Clone, Copy)]
pub struct Address(pub H160);
#[derive(Clone, Copy)]
pub struct User(pub Address);
#[derive(Clone, Copy)]
pub struct Cloid(pub H128);

#[derive(Clone, Copy)]
pub enum Side {
    Bid,
    Ask,
}

#[derive(Clone, Copy)]
pub enum TpSl {
    Tp,
    Sl,
}

#[derive(Clone, Copy)]
pub enum OrderDescription {
    Limit,
    Market,
    TakeProfitMarket,
    TakeProfitLimit,
    StopMarket,
    StopLimit,
    CloseForVaultWithdrawal,
    SpotDustConversion,
    BorrowLendLiquidation,
    TwapSlice(TwapId),
    TrailingStopMarket,
}

#[derive(Clone)]
pub struct Relationships {
    pub children: Vec<Oid>,
    pub parent: Option<Oid>,
    pub sibling: Option<Oid>,
}

#[derive(Clone, Copy)]
pub struct BuilderShare {
    pub b: User,
    pub s: Decibps,
}

#[derive(Clone)]
pub struct OrderBuilderInfo {
    pub b: Address,
    pub f: Decibps,
    pub s: Vec<BuilderShare>,
}

#[derive(Clone)]
pub struct OrderCore {
    pub timestamp: Option<u64>,
    pub sz: Sz,
    pub reduce_only: bool,
    pub relationships: Relationships,
    pub description: OrderDescription,
    pub cloid: Option<Cloid>,
    pub builder: Option<OrderBuilderInfo>,
    pub side: Side,
    pub limit_px: Px,
}

#[derive(Clone)]
pub struct Trigger {
    pub is_market: bool,
    pub trigger_px: Px,
    pub tpsl: TpSl,
}

#[derive(Clone)]
pub struct TriggerOrder {
    pub core: OrderCore,
    pub trigger: Trigger,
}

#[derive(Clone)]
pub enum RetraceLimit {
    Pct(u64),
    Px(Px),
}

#[derive(Clone)]
pub struct TrailingStopOrder {
    pub a: Option<Px>,
    pub b: Option<Px>,
    pub c: OrderCore,
    pub r: RetraceLimit,
}

#[derive(Clone)]
pub enum UntriggeredOrder {
    TrailingStop(TrailingStopOrder),
    Trigger(TriggerOrder),
}

const _: () = assert!(std::mem::size_of::<UntriggeredOrder>() == 0xd8 && std::mem::size_of::<OrderCore>() == 0xb8);
const _: () = assert!(std::mem::offset_of!(OrderCore, relationships) == 0x10 && std::mem::offset_of!(OrderCore, description) == 0x48);
const _: () = assert!(std::mem::offset_of!(OrderCore, builder) == 0x58 && std::mem::offset_of!(OrderCore, limit_px) == 0x90);
const _: () = assert!(std::mem::offset_of!(OrderCore, sz) == 0x98 && std::mem::offset_of!(OrderCore, cloid) == 0xa1);
const _: () = assert!(std::mem::offset_of!(TrailingStopOrder, r) == 0xb8 && std::mem::offset_of!(TrailingStopOrder, a) == 0xc8);
const _: () = assert!(std::mem::offset_of!(TriggerOrder, trigger) == 0xb8);

#[inline(never)]
pub fn clone_map(m: &BTreeMap<Oid, UntriggeredOrder>) -> BTreeMap<Oid, UntriggeredOrder> {
    m.clone()
}

#[inline(never)]
pub fn clone_deque(m: &VecDeque<(Oid, UntriggeredOrder)>) -> VecDeque<(Oid, UntriggeredOrder)> {
    m.clone()
}
