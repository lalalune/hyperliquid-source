//! Writers of the resting, trigger and trailing-stop order records of node #115.
#![forbid(unsafe_code)]
use serde::{Serialize, Serializer};
use std::num::NonZeroU64;

macro_rules! newtypes { ($($n:ident($t:ty))*) => { $(#[derive(Serialize, Clone, Copy, PartialEq, Eq)] pub struct $n(pub $t);)* } }
newtypes! { SzPriv(u64) PxPriv(NonZeroU64) Oid(u64) Decibps(u64) }
macro_rules! fixed_bytes { ($n:ident, $len:expr) => {
    #[derive(Clone, Copy, PartialEq, Eq)] pub struct $n(pub [u8; $len]);
    impl Serialize for $n {
        fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
            let mut text = [0u8; 2 + $len * 2];
            s.serialize_str(hex_text::to_hex_raw(&mut text, &self.0, false))
        }
    }
} }
fixed_bytes!(H128, 16);
fixed_bytes!(H160, 20);
newtypes! { Cloid(H128) Address(H160) User(Address) TwapId(u64) }

/// Fields equal to their default are left out of the record.
fn is_default<T: Default + PartialEq>(v: &T) -> bool { *v == T::default() }

/// The two kinds of market a book can trade.
pub trait Market { type Sz: Serialize + PartialEq; type Px: Serialize + PartialEq; }
pub struct PerpMarket;
pub struct SpotMarket;
pub mod perp { newtypes! { Sz(super::SzPriv) Px(super::PxPriv) } use serde::Serialize; }
pub mod spot { newtypes! { Sz(super::SzPriv) Px(super::PxPriv) } use serde::Serialize; }
impl Market for PerpMarket { type Sz = perp::Sz; type Px = perp::Px; }
impl Market for SpotMarket { type Sz = spot::Sz; type Px = spot::Px; }

#[derive(Serialize, Clone, Copy)] pub enum Side { #[serde(rename = "B")] Bid, #[serde(rename = "A")] Ask }
#[derive(Serialize, Clone, Copy)] #[serde(rename_all = "camelCase")] pub enum TpSl { Tp, Sl }
/// How an order came to exist.
#[derive(Serialize, Clone, Copy, Default, PartialEq, Eq)] pub enum OrderDescription {
    #[default] #[serde(rename = "l")] Limit, #[serde(rename = "m")] Market, #[serde(rename = "T")] TakeProfitMarket, #[serde(rename = "t")] TakeProfitLimit,
    #[serde(rename = "S")] StopMarket, #[serde(rename = "s")] StopLimit, #[serde(rename = "v")] CloseForVaultWithdrawal, #[serde(rename = "d")] SpotDustConversion,
    #[serde(rename = "b")] BorrowLendLiquidation, #[serde(rename = "w")] TwapSlice(TwapId), #[serde(rename = "z")] TrailingStopMarket,
}
/// Parent, child and sibling orders of a grouped order.
#[derive(Serialize, Default, PartialEq)] pub struct Relationships {
    #[serde(rename = "c", skip_serializing_if = "is_default")] pub children: Vec<Oid>,
    #[serde(rename = "p", skip_serializing_if = "is_default")] pub parent: Option<Oid>,
    #[serde(rename = "s", skip_serializing_if = "is_default")] pub sibling: Option<Oid>,
}
#[derive(Serialize, PartialEq)] pub struct BuilderShare { pub b: User, pub s: Decibps }
#[derive(Serialize, PartialEq)] pub struct OrderBuilderInfo { pub b: Address, pub f: Decibps, #[serde(skip_serializing_if = "is_default")] pub s: Vec<BuilderShare> }
#[derive(Serialize)] #[serde(bound(serialize = "M: Market"))] pub struct OrderCore<M: Market> {
    #[serde(rename = "t", skip_serializing_if = "is_default")] pub timestamp: u64,
    #[serde(rename = "S", skip_serializing_if = "is_default")] pub sz: Option<M::Sz>,
    #[serde(rename = "r", skip_serializing_if = "is_default")] pub reduce_only: bool,
    #[serde(rename = "R", skip_serializing_if = "is_default")] pub relationships: Relationships,
    #[serde(rename = "d", skip_serializing_if = "is_default")] pub description: OrderDescription,
    #[serde(rename = "c", skip_serializing_if = "is_default")] pub cloid: Option<Cloid>,
    #[serde(rename = "b", skip_serializing_if = "is_default")] pub builder: Option<OrderBuilderInfo>,
    #[serde(rename = "s")] pub side: Side,
    #[serde(rename = "l")] pub limit_px: M::Px,
}
#[derive(Serialize)] #[serde(bound(serialize = "M: Market"))] pub struct Trigger<M: Market> {
    #[serde(rename = "m", skip_serializing_if = "is_default")] pub is_market: bool, #[serde(rename = "p")] pub trigger_px: M::Px, #[serde(rename = "t")] pub tpsl: TpSl,
}
#[derive(Serialize)] #[serde(bound(serialize = "M: Market"))] pub struct TriggerOrder<M: Market> { #[serde(rename = "c")] pub core: OrderCore<M>, #[serde(rename = "t")] pub trigger: Trigger<M> }
#[derive(Serialize)] #[serde(bound(serialize = "M: Market"))] pub enum RetraceLimit<M: Market> { Pct(u64), Px(M::Px) }
#[derive(Serialize)] #[serde(bound(serialize = "M: Market"))] pub struct TrailingStopOrder<M: Market> {
    #[serde(skip_serializing_if = "is_default")] pub a: Option<M::Px>, #[serde(skip_serializing_if = "is_default")] pub b: Option<M::Px>, pub c: OrderCore<M>, pub r: RetraceLimit<M>,
}
#[derive(Serialize)] #[serde(bound(serialize = "M: Market"))] pub enum UntriggeredOrder<M: Market> { #[serde(rename = "s")] Trigger(TriggerOrder<M>), #[serde(rename = "t")] TrailingStop(TrailingStopOrder<M>) }

#[inline(never)]
pub fn write_all<T: Serialize>(v: &T, w: &mut Vec<u8>) {
    let _ = std::hint::black_box(rmp_serde::to_vec(v));
    let _ = std::hint::black_box(rmp_serde::to_vec_named(v));
    let mut s = rmp_serde::Serializer::new(Vec::new()).with_struct_map();
    let _ = std::hint::black_box(v.serialize(&mut s));
    std::hint::black_box(s.into_inner());
    let _ = std::hint::black_box(serde_json::to_vec(v));
    let _ = std::hint::black_box(serde_json::to_writer(w, v));
    let _ = std::hint::black_box(serde_json::to_value(v));
}
fn market<M: Market>(orders: &[UntriggeredOrder<M>], w: &mut Vec<u8>) {
    for o in orders {
        write_all(o, w);
        match o { UntriggeredOrder::TrailingStop(x) => { write_all(x, w); write_all(&x.c, w) } UntriggeredOrder::Trigger(x) => { write_all(x, w); write_all(&x.core, w); write_all(&x.trigger, w); } }
    }
    write_all(&orders, w);
}
pub fn orders<M: Market>() -> Vec<UntriggeredOrder<M>> { std::hint::black_box(Vec::new()) }
pub fn exercise_all(_: &[u8]) {
    let mut w = Vec::new();
    market::<PerpMarket>(&orders(), &mut w);
    market::<SpotMarket>(&orders(), &mut w);
    std::hint::black_box(w);
}
