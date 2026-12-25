//! Model of the book order value whose derived Clone #115 has at 0x5205190 and 0x3916cd0: UntriggeredOrder, the value
//! type of BookUserState.u (L1Map<Oid, UntriggeredOrder>). Type and field names, and their order, follow the state-JSON
//! harness (RE-001-node115-state-json-readers/harness/l/src/book.rs, records.rs). Where the harness does not fix the
//! machine type, the type here is inferred from the #115 layout and copies (README, "Inferred types"):
//! - Px holds a NonZeroU64 (limit_px sorts before the plain u64; Option<Px> is 8 bytes);
//! - OrderCore.sz is a stand-in: 16 bytes, a 0/1 tag word and a word LLVM handles as a pointer;
//! - TriggerOrder keeps the harness Trigger fields inline, with is_market and tpsl as one 2-byte scalar;
//! - BuilderShare is Copy (its Vec is cloned with memcpy).
//! project() holds the filter_map closure whose call_mut #115 has at 0x38de120 and 0x5944c30.
use std::collections::{BTreeMap, VecDeque};
use std::num::NonZeroU64;

#[derive(Clone, Copy)]
pub struct Oid(pub u64);
#[derive(Clone, Copy)]
pub enum SzWord {
    A(&'static u64),
    B(&'static u64),
}
#[derive(Clone, Copy)]
pub struct Px(pub NonZeroU64);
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
    pub timestamp: u64,
    pub sz: SzWord,
    pub reduce_only: bool,
    pub relationships: Relationships,
    pub description: OrderDescription,
    pub cloid: Option<Cloid>,
    pub builder: Option<OrderBuilderInfo>,
    pub side: Side,
    pub limit_px: Px,
}

#[derive(Clone)]
pub struct TriggerOrder {
    pub core: OrderCore,
    pub is_market_and_tpsl: u16,
    pub trigger_px: Px,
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
    Trigger(TriggerOrder),
    TrailingStop(TrailingStopOrder),
}

const _: () = assert!(std::mem::size_of::<UntriggeredOrder>() == 0xd8 && std::mem::size_of::<OrderCore>() == 0xb8);
const _: () = assert!(std::mem::offset_of!(OrderCore, relationships) == 0x10 && std::mem::offset_of!(OrderCore, description) == 0x48);
const _: () = assert!(std::mem::offset_of!(OrderCore, builder) == 0x58 && std::mem::offset_of!(OrderCore, limit_px) == 0x90);
const _: () = assert!(std::mem::offset_of!(OrderCore, timestamp) == 0x98 && std::mem::offset_of!(OrderCore, cloid) == 0xa1);
const _: () = assert!(std::mem::offset_of!(TrailingStopOrder, r) == 0xb8 && std::mem::offset_of!(TrailingStopOrder, a) == 0xc8);
const _: () = assert!(std::mem::offset_of!(TriggerOrder, trigger_px) == 0xb8);

#[inline(never)]
pub fn clone_map(m: &BTreeMap<Oid, UntriggeredOrder>) -> BTreeMap<Oid, UntriggeredOrder> {
    m.clone()
}

#[inline(never)]
pub fn clone_deque(m: &VecDeque<(Oid, UntriggeredOrder)>) -> VecDeque<(Oid, UntriggeredOrder)> {
    m.clone()
}

#[inline(never)]
pub fn project(m: &BTreeMap<u64, UntriggeredOrder>) -> Vec<(u64, TriggerOrder)> {
    m.iter()
        .filter_map(|(k, v)| match v {
            UntriggeredOrder::Trigger(t) => Some((*k, t.clone())),
            _ => None,
        })
        .collect()
}
