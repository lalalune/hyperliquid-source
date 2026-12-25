//! MIT. Static #115 auxiliary records, with synthetic input supplied by the test cases.
//! The group layout is shared by a one-element array and a block vector.
//! Fill filtering, direction tags and scalar boundaries adapt the MIT code
//! cited in README.md. Unsupported action and ledger variants return errors.
#![allow(dead_code)]

use base::records::{put, Liner};
use chrono::NaiveDateTime;
use serde::{ser::SerializeStruct, Serialize, Serializer};
use std::hint::black_box;

#[repr(transparent)]
struct Digest(pub [u8; 32]);

#[inline(never)]
fn serialize_raw<S: Serializer>(out: &mut [u8], value: &[u8], s: S) -> Result<S::Ok, S::Error> {
    if value.is_empty() {
        s.serialize_str("0x")
    } else {
        s.serialize_str(impl_serde::serialize::to_hex_raw(out, value, false))
    }
}
impl Serialize for Digest {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        serialize_raw(&mut [0u8; 66], &self.0, s)
    }
}
#[repr(transparent)]
struct Address(pub [u8; 20]);
impl Serialize for Address {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        serialize_raw(&mut [0u8; 42], &self.0, s)
    }
}
struct Time(pub NaiveDateTime);
impl Serialize for Time {
    #[inline(always)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(&Iso(&self))
    }
}
#[repr(transparent)]
struct Height(pub u64);
impl Serialize for Height {
    #[cfg(projected)]
    #[inline(always)]
    fn append_value<M: serde::ser::SerializeMap + ?Sized>(
        &self,
        map: &mut M,
    ) -> Result<(), M::Error> {
        let n = self.0;
        map.serialize_value(&n)
    }
    #[inline(always)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_u64(self.0)
    }
}
#[repr(transparent)]
struct Word(pub u64);
impl Serialize for Word {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_newtype_struct("Word", &self.0)
    }
}
struct Iso<'a>(&'a &'a Time);
impl std::fmt::Display for Iso<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        std::fmt::Debug::fmt(&self.0 .0, f)
    }
}

#[repr(C)]
struct Group<T> {
    pub events: T,
    pub block_number: Height,
    pub local_time: Time,
    pub block_time: Time,
}
impl<T: Serialize> Serialize for Group<T> {
    #[inline(never)]
    fn serialize<V: Serializer>(&self, s: V) -> Result<V::Ok, V::Error> {
        let mut out = s.serialize_struct("BlockEvents", 4)?;
        out.serialize_field("local_time", &self.local_time)?;
        out.serialize_field("block_time", &self.block_time)?;
        out.serialize_field("block_number", &self.block_number)?;
        out.serialize_field("events", &self.events)?;
        out.end()
    }
}
// The standalone pair formats the address inline. The group reuses
// serialize_raw for addresses, client IDs and hashes.
#[repr(transparent)]
struct Direct([u8; 20]);
impl Serialize for Direct {
    #[inline(always)]
    fn serialize<V: Serializer>(&self, s: V) -> Result<V::Ok, V::Error> {
        let mut text = [0u8; 42];
        s.serialize_str(impl_serde::serialize::to_hex_raw(&mut text, &self.0, false))
    }
}
#[inline(never)]
fn nonzero_fees(a: &Number, b: &Number, c: &Number) -> usize {
    (!a.positive_zero()) as usize + (!b.positive_zero()) as usize + (!c.positive_zero()) as usize
}
// Finite examples only. Keep one digit after the point, including zero.
struct Number(f64);
impl Serialize for Number {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut text = format!("{:.10}", self.0);
        while text.ends_with('0') && !text.ends_with(".0") {
            text.pop();
        }
        s.serialize_str(if text == "-0.0" { "0.0" } else { &text })
    }
}
struct EvmHash([u8; 32]);
impl Serialize for EvmHash {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut buf = const_hex::Buffer::<32, true>::new();
        s.serialize_str(buf.format(&self.0))
    }
}
impl Number {
    fn positive_zero(&self) -> bool {
        let x = self.0.to_bits();
        let sign = 1u64 << 63;
        (if x & sign == 0 { x | sign } else { !x }).abs_diff(sign) == 0
    }
}
enum Side {
    B,
    A,
}
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
enum Method {
    Market,
    Backstop,
}
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Liquidation {
    #[serde(skip_serializing_if = "Option::is_none")]
    liquidated_user: Option<Address>,
    mark_px: Number,
    method: Method,
}
#[repr(C)]
struct Fill {
    twap_id: Option<TwapId>,
    priority_gas: Option<Number>,
    coin: Coin,
    dir: Label,
    fee_token: Coin,
    liquidation: Option<Liquidation>,
    px: Number,
    sz: Number,
    time: Height,
    start_position: Number,
    closed_pnl: Number,
    hash: Digest,
    oid: Oid,
    fee: Number,
    builder_fee: Number,
    tid: Height,
    fee_trial_escrow: Number,
    deployer_fee: Number,
    side: Side,
    crossed: Flag,
    cloid: Option<Client>,
    builder: Option<Address>,
}
#[derive(Serialize)]
struct Oid(u64);

#[derive(Serialize)]
struct Coin(String);
const _: () = assert!(std::mem::offset_of!(Fill, builder) == 0x113);
const _: () = assert!(std::mem::size_of::<Fill>() == 0x128);
const _: () = assert!(std::mem::offset_of!(Liquidation, method) == 0x1d);
impl Serialize for Fill {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut z = s.serialize_struct(
            "Fill",
            15 + nonzero_fees(
                &self.builder_fee,
                &self.fee_trial_escrow,
                &self.deployer_fee,
            ) + self.cloid.is_some() as usize
                + self.liquidation.is_some() as usize
                + self.builder.is_some() as usize
                + self.priority_gas.is_some() as usize,
        )?;
        macro_rules! put {
            ($k:literal,$x:ident) => {
                z.serialize_field($k, &self.$x)?
            };
        }
        put!("coin", coin);
        put!("px", px);
        put!("sz", sz);
        put!("side", side);
        put!("time", time);
        put!("startPosition", start_position);
        put!("dir", dir);
        put!("closedPnl", closed_pnl);
        hash(&mut z, &self.hash)?;
        put!("oid", oid);
        put!("crossed", crossed);
        put!("fee", fee);
        if !self.builder_fee.positive_zero() {
            put!("builderFee", builder_fee);
        }
        put!("tid", tid);
        if self.cloid.is_some() {
            put!("cloid", cloid);
        }
        if self.liquidation.is_some() {
            liquidation(&mut z, &self.liquidation)?;
        }
        fee_token(&mut z, &self.fee_token)?;
        if !self.fee_trial_escrow.positive_zero() {
            put!("feeTrialEscrow", fee_trial_escrow);
        }
        if self.builder.is_some() {
            put!("builder", builder);
        }
        put!("twapId", twap_id);
        if !self.deployer_fee.positive_zero() {
            put!("deployerFee", deployer_fee);
        }
        if self.priority_gas.is_some() {
            put!("priorityGas", priority_gas);
        }
        z.end()
    }
}
#[inline(never)]
fn hash<M: SerializeStruct>(map: &mut M, x: &Digest) -> Result<(), M::Error> {
    map.serialize_field("hash", x)
}
#[inline(never)]
fn liquidation<M: SerializeStruct>(map: &mut M, x: &Option<Liquidation>) -> Result<(), M::Error> {
    map.serialize_field("liquidation", x)
}
#[inline(never)]
fn fee_token<M: SerializeStruct>(map: &mut M, x: &Coin) -> Result<(), M::Error> {
    map.serialize_field("feeToken", x)
}
#[repr(transparent)]
struct Collection<T>(pub Vec<T>);
// Taking the slice before map.serialize_value reads the pointer and
// count before the colon. The plain Vec control reverses that order.
impl<T: Serialize> Serialize for Collection<T> {
    #[inline(always)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_seq(self.0.as_slice())
    }
    #[cfg(projected)]
    #[inline(always)]
    fn append_value<M: serde::ser::SerializeMap + ?Sized>(
        &self,
        map: &mut M,
    ) -> Result<(), M::Error> {
        let list = self.0.as_slice();
        map.serialize_value(list)
    }
}

#[repr(C)]
struct SideInfo {
    twap_id: Option<TwapId>,
    start_pos: Number,
    oid: Oid,
    user: Address,
    cloid: Option<Client>,
}
impl Serialize for SideInfo {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut out = s.serialize_struct("SideInfo", 5)?;
        out.serialize_field("user", &self.user)?;
        out.serialize_field("start_pos", &self.start_pos)?;
        out.serialize_field("oid", &self.oid)?;
        out.serialize_field("twap_id", &self.twap_id)?;
        out.serialize_field("cloid", &self.cloid)?;
        out.end()
    }
}

#[derive(Serialize)]
enum OutcomeAction {
    SplitOutcome,
    MergeOutcome,
    NegateOutcome,
    MergeQuestion,
}
#[derive(Serialize)]
enum TradeDirection {
    Na,
    LiquidatedCross(Side),
    LiquidatedIsolated(Side),
    Settlement,
    AutoDeleveraging,
    NetChildVaultPositions,
    LiquidatedMarket,
    SpotDustConversion,
    BoleBackstopLiquidation,
    BolePartialLiquidation,
    OutcomeUserAction(OutcomeAction),
}

#[repr(C)]
struct Trade {
    side_info: [SideInfo; 2],
    coin: Coin,
    px: Number,
    sz: Number,
    hash: Digest,
    time: Time,
    trade_dir_override: TradeDirection,
    side: Side,
}
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
enum BookDiff {
    New {
        sz: Number,
        #[serde(rename = "insertBefore", skip_serializing_if = "Option::is_none")]
        insert_before: Option<Oid>,
    },
    Update {
        #[serde(rename = "origSz")]
        original: Number,
        #[serde(rename = "newSz")]
        new: Number,
    },
    Remove,
}
#[repr(C)]
struct Order {
    raw_book_diff: BookDiff,
    coin: Coin,
    oid: Oid,
    px: Number,
    user: Address,
    side: Side,
}
#[repr(C)]
struct TwapState {
    stop_px: Option<Number>,
    coin: Coin,
    trigger: Option<Trigger>,
    sz: Number,
    executed_sz: Number,
    executed_ntl: Number,
    minutes: Height,
    timestamp: Height,
    user: Address,
    side: Side,
    reduce_only: Flag,
    randomize: Flag,
}
impl Serialize for TwapState {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut out = s.serialize_struct("TwapState", 12)?;
        out.serialize_field("coin", &self.coin)?;
        out.serialize_field("user", &self.user)?;
        out.serialize_field("side", &self.side)?;
        out.serialize_field("sz", &self.sz)?;
        out.serialize_field("executedSz", &self.executed_sz)?;
        out.serialize_field("executedNtl", &self.executed_ntl)?;
        out.serialize_field("minutes", &self.minutes)?;
        out.serialize_field("reduceOnly", &self.reduce_only)?;
        out.serialize_field("randomize", &self.randomize)?;
        out.serialize_field("timestamp", &self.timestamp)?;
        trigger(&mut out, &self.trigger)?;
        out.serialize_field("stopPx", &self.stop_px)?;
        out.end()
    }
}

#[inline(never)]
fn trigger<M: SerializeStruct>(map: &mut M, v: &Option<Trigger>) -> Result<(), M::Error> {
    map.serialize_field("trigger", v)
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
enum TwapStatus {
    Activated,
    Terminated,
    Finished,
    Error(String),
    WaitingForTrigger,
    Stopped,
}
#[repr(C)]
struct Twap {
    state: TwapState,
    status: TwapStatus,
    twap_id: TwapId,
    time: Time,
}

const _: () = assert!(std::mem::size_of::<Order>() == 88);
const _: () = assert!(std::mem::size_of::<Trade>() == 232);
const _: () = assert!(std::mem::size_of::<Twap>() == 168);

#[repr(C)]
struct RecordedOrder {
    coin: Coin,
    trigger_condition: Label,
    children: Collection<RecordedOrder>,
    order_type: Label,
    limit_px: Number,
    sz: Number,
    oid: Oid,
    timestamp: Height,
    trigger_px: Number,
    orig_sz: Number,
    side: Side,
    is_trigger: Flag,
    is_position_tpsl: Flag,
    reduce_only: Flag,
    cloid: Option<Client>,
    tif: Option<DurationCode>,
}
impl Serialize for RecordedOrder {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut out = s.serialize_struct("RecordedOrder", 16)?;
        out.serialize_field("coin", &self.coin)?;
        out.serialize_field("side", &self.side)?;
        out.serialize_field("limitPx", &self.limit_px)?;
        out.serialize_field("sz", &self.sz)?;
        out.serialize_field("oid", &self.oid)?;
        out.serialize_field("timestamp", &self.timestamp)?;
        out.serialize_field("triggerCondition", &self.trigger_condition)?;
        out.serialize_field("isTrigger", &self.is_trigger)?;
        out.serialize_field("triggerPx", &self.trigger_px)?;
        children(&mut out, &self.children)?;
        out.serialize_field("isPositionTpsl", &self.is_position_tpsl)?;
        out.serialize_field("reduceOnly", &self.reduce_only)?;
        out.serialize_field("orderType", &self.order_type)?;
        out.serialize_field("origSz", &self.orig_sz)?;
        tif(&mut out, &self.tif)?;
        out.serialize_field("cloid", &self.cloid)?;
        out.end()
    }
}

#[inline(never)]
fn children<M: SerializeStruct>(
    map: &mut M,
    v: &Collection<RecordedOrder>,
) -> Result<(), M::Error> {
    map.serialize_field("children", v)
}

#[inline(never)]
fn tif<M: SerializeStruct>(map: &mut M, v: &Option<DurationCode>) -> Result<(), M::Error> {
    map.serialize_field("tif", v)
}

#[derive(Serialize)]
enum DurationCode {
    Alo,
    Ioc,
    Gtc,
    FrontendMarket,
    LiquidationMarket,
}
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
enum Status {
    Open,
    Filled,
    Canceled,
    Triggered,
    Rejected,
    MarginCanceled,
    PerpMaxPositionCanceled,
    VaultWithdrawalCanceled,
    OpenInterestCapCanceled,
    SelfTradeCanceled,
    ReduceOnlyCanceled,
    SiblingFilledCanceled,
    DelistedCanceled,
    LiquidatedCanceled,
    OutcomeSettledCanceled,
    ScheduledCancel,
    InternalCancel,
    TickRejected,
    MinTradeNtlRejected,
    PerpMarginRejected,
    PerpMaxPositionRejected,
    ReduceOnlyRejected,
    BadAloPxRejected,
    IocCancelRejected,
    BadTriggerPxRejected,
    MarketOrderNoLiquidityRejected,
    PositionIncreaseAtOpenInterestCapRejected,
    PositionFlipAtOpenInterestCapRejected,
    TooAggressiveAtOpenInterestCapRejected,
    OpenInterestIncreaseRejected,
    InsufficientSpotBalanceRejected,
    OracleRejected,
    OutcomeSettledRejected,
    Hip3CrossMarginReduceOnly,
    Hip3CrossMarginDisabled,
    HaltedRejected,
    TooManyOpenOrdersRejected,
    InvalidPriorityRejected,
    PriorityAloReduceOnlyRejected,
    InsufficientWeiCanceled,
}
#[repr(C)]
struct Builder {
    s: Collection<Share>,
    f: Word,
    b: Address,
}
impl Serialize for Builder {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut out = s.serialize_struct("Builder", 2 + (!self.s.0.is_empty()) as usize)?;
        out.serialize_field("b", &self.b)?;
        out.serialize_field("f", &self.f)?;
        if !self.s.0.is_empty() {
            out.serialize_field("s", &self.s)?;
        }
        out.end()
    }
}

#[repr(C)]
struct OrderState {
    order: RecordedOrder,
    builder: Option<Builder>,
    time: Time,
    user: Address,
    hash: Option<Digest>,
    status: Status,
}

#[repr(C)]
struct BlockEvent {
    inner: LedgerUpdate,
    hash: Digest,
    time: Time,
}
#[repr(C)]
struct LedgerUpdate {
    users: Vec<Address>,
    delta: DeltaImage,
}
// A caller-provided 176-byte ledger delta image. Only the Withdraw
// variant is interpreted, using its 32-byte prefix.
#[repr(transparent)]
struct DeltaImage([u64; 22]);
#[derive(Serialize)]
struct Withdraw {
    #[serde(rename = "type")]
    tag: &'static str,
    usdc: Number,
    nonce: Word,
    fee: Number,
}
impl Serialize for DeltaImage {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        if self.0[0] != 1u64 << 63 {
            return Err(serde::ser::Error::custom("unhandled ledger delta"));
        }
        Withdraw {
            tag: "withdraw",
            usdc: Number(f64::from_bits(self.0[1])),
            nonce: Word(self.0[2]),
            fee: Number(f64::from_bits(self.0[3])),
        }
        .serialize(s)
    }
}
impl Serialize for LedgerUpdate {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeStructVariant;
        let mut data = s.serialize_struct_variant("Event", 3, "LedgerUpdate", 2)?;
        data.serialize_field("users", &self.users)?;
        data.serialize_field("delta", &self.delta)?;
        data.end()
    }
}

enum UpdateClass {
    Normal,
    Fallback,
}
impl Serialize for UpdateClass {
    #[inline(always)]
    fn serialize<V: Serializer>(&self, s: V) -> Result<V::Ok, V::Error> {
        match self {
            Self::Normal => s.serialize_str("Normal"),
            Self::Fallback => s.serialize_str("Fallback"),
        }
    }
}
// An ordered container of supplied examples. No selection or sorting policy.
type Prices = std::collections::VecDeque<(String, Number)>;
#[repr(C)]
#[derive(Serialize)]
struct OraclePrices {
    coin_to_mark_px: Prices,
    coin_to_oracle_px: Prices,
    coin_to_external_perp_px: Prices,
}
#[repr(C)]
struct Oracle {
    mark_px_inputs: Prices,
    spot_px_inputs: Prices,
    external_perp_px_inputs: Prices,
    oracle_pxs: OraclePrices,
    update_class: UpdateClass,
}

// Only the observed Noop arm at the start of the Action jump table.
#[repr(transparent)]
struct ActionImage([u64; 30]);
impl Serialize for ActionImage {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        if self.0[0] != 0x86 {
            return Err(serde::ser::Error::custom("unhandled action variant"));
        }
        let mut record = s.serialize_struct("Action", 1)?;
        record.serialize_field("type", "noop")?;
        record.end()
    }
}
#[repr(C)]
struct EvmEvent {
    action: ActionImage,
    nonce: Word,
    evm_tx_hash: EvmHash,
    user: Address,
}
const _: () = assert!(std::mem::size_of::<OrderState>() == 296);
const _: () = assert!(std::mem::size_of::<BlockEvent>() == 248);
const _: () = assert!(std::mem::size_of::<Oracle>() == 200);
const _: () = assert!(std::mem::size_of::<EvmEvent>() == 304);
impl Serialize for Trade {
    #[inline(never)]
    fn serialize<M: Serializer>(&self, s: M) -> Result<M::Ok, M::Error> {
        let mut row = s.serialize_struct("Trade", 8)?;
        row.serialize_field("coin", &self.coin)?;
        row.serialize_field("side", &self.side)?;
        row.serialize_field("time", &self.time)?;
        row.serialize_field("px", &self.px)?;
        row.serialize_field("sz", &self.sz)?;
        hash(&mut row, &self.hash)?;
        trade_dir_override(&mut row, &self.trade_dir_override)?;
        side_info(&mut row, &self.side_info)?;
        row.end()
    }
}
#[inline(never)]
fn trade_dir_override<M: SerializeStruct>(
    map: &mut M,
    value: &TradeDirection,
) -> Result<(), M::Error> {
    map.serialize_field("trade_dir_override", value)
}
#[inline(never)]
fn side_info<M: SerializeStruct>(map: &mut M, value: &[SideInfo; 2]) -> Result<(), M::Error> {
    map.serialize_field("side_info", value)
}
impl Serialize for Order {
    #[inline(never)]
    fn serialize<M: Serializer>(&self, s: M) -> Result<M::Ok, M::Error> {
        let mut row = s.serialize_struct("Order", 6)?;
        row.serialize_field("user", &self.user)?;
        row.serialize_field("oid", &self.oid)?;
        row.serialize_field("coin", &self.coin)?;
        row.serialize_field("side", &self.side)?;
        row.serialize_field("px", &self.px)?;
        raw_book_diff(&mut row, &self.raw_book_diff)?;
        row.end()
    }
}
#[inline(never)]
fn raw_book_diff<M: SerializeStruct>(map: &mut M, value: &BookDiff) -> Result<(), M::Error> {
    map.serialize_field("raw_book_diff", value)
}
impl Serialize for Twap {
    #[inline(never)]
    fn serialize<M: Serializer>(&self, s: M) -> Result<M::Ok, M::Error> {
        let mut row = s.serialize_struct("Twap", 4)?;
        row.serialize_field("time", &self.time)?;
        row.serialize_field("twap_id", &self.twap_id)?;
        row.serialize_field("state", &self.state)?;
        row.serialize_field("status", &self.status)?;
        row.end()
    }
}
impl Serialize for OrderState {
    #[inline(never)]
    fn serialize<M: Serializer>(&self, s: M) -> Result<M::Ok, M::Error> {
        let mut row = s.serialize_struct("OrderState", 6)?;
        row.serialize_field("time", &self.time)?;
        row.serialize_field("user", &self.user)?;
        row.serialize_field("hash", &self.hash)?;
        row.serialize_field("builder", &self.builder)?;
        status(&mut row, &self.status)?;
        order(&mut row, &self.order)?;
        row.end()
    }
}
#[inline(never)]
fn status<M: SerializeStruct>(map: &mut M, value: &Status) -> Result<(), M::Error> {
    map.serialize_field("status", value)
}
#[inline(never)]
fn order<M: SerializeStruct>(map: &mut M, value: &RecordedOrder) -> Result<(), M::Error> {
    map.serialize_field("order", value)
}
impl Serialize for BlockEvent {
    #[inline(never)]
    fn serialize<M: Serializer>(&self, s: M) -> Result<M::Ok, M::Error> {
        let mut row = s.serialize_struct("BlockEvent", 3)?;
        row.serialize_field("time", &self.time)?;
        row.serialize_field("hash", &self.hash)?;
        row.serialize_field("inner", &self.inner)?;
        row.end()
    }
}
impl Serialize for Oracle {
    #[inline(never)]
    fn serialize<M: Serializer>(&self, s: M) -> Result<M::Ok, M::Error> {
        let mut row = s.serialize_struct("Oracle", 5)?;
        row.serialize_field("update_class", &self.update_class)?;
        row.serialize_field("mark_px_inputs", &self.mark_px_inputs)?;
        row.serialize_field("spot_px_inputs", &self.spot_px_inputs)?;
        row.serialize_field("external_perp_px_inputs", &self.external_perp_px_inputs)?;
        oracle_pxs(&mut row, &self.oracle_pxs)?;
        row.end()
    }
}
#[inline(never)]
fn oracle_pxs<M: SerializeStruct>(map: &mut M, value: &OraclePrices) -> Result<(), M::Error> {
    map.serialize_field("oracle_pxs", value)
}
impl Serialize for EvmEvent {
    #[inline(never)]
    fn serialize<M: Serializer>(&self, s: M) -> Result<M::Ok, M::Error> {
        let mut row = s.serialize_struct("EvmEvent", 4)?;
        row.serialize_field("user", &self.user)?;
        row.serialize_field("nonce", &self.nonce)?;
        row.serialize_field("evm_tx_hash", &self.evm_tx_hash)?;
        row.serialize_field("action", &self.action)?;
        row.end()
    }
}

// Expose the same three entry points per family in both links.
macro_rules! streams {
    ($($line:ident, $single:ident, $batch:ident: $direct:ty, $grouped:ty;)*) => {
        $(
            #[inline(never)]
            fn $line(w: &mut Liner, now: &NaiveDateTime, value: &$direct) {
                put(w, now, value)
            }
            #[inline(never)]
            fn $single(w: &mut Liner, now: &NaiveDateTime, value: &Group<[$grouped; 1]>) {
                put(w, now, value)
            }
            #[inline(never)]
            fn $batch(w: &mut Liner, now: &NaiveDateTime, value: &Group<Collection<$grouped>>) {
                put(w, now, value)
            }
        )*
        mod rolling {
            use super::*;
            use base::records::Writer;
            $(
                #[inline(never)]
                pub(super) fn $line(w: &mut Writer, now: NaiveDateTime, value: &$direct) {
                    w.write(now,value)
                }
                #[inline(never)]
                pub(super) fn $single(w: &mut Writer, now: NaiveDateTime, value: &Group<[$grouped; 1]>) {
                    w.write(now,value)
                }
                #[inline(never)]
                pub(super) fn $batch(w: &mut Writer, now: NaiveDateTime, value: &Group<Collection<$grouped>>) {
                    w.write(now,value)
                }
            )*
        }
        pub fn retain() {
            $(
                black_box($line as *const ());
                black_box($single as *const ());
                black_box($batch as *const ());
                black_box(rolling::$line as *const ());
                black_box(rolling::$single as *const ());
                black_box(rolling::$batch as *const ());
            )*
        }
    }
}

streams! {
    trade_line, trade_single, trade_batch: Trade, Trade;
    fill_line, fill_single, fill_batch: (Direct, Fill), (Address, Fill);
    order_line, order_single, order_batch: Order, Order;
    twap_line, twap_single, twap_batch: Twap, Twap;
    state_line, state_single, state_batch: OrderState, OrderState;
    block_line, block_single, block_batch: BlockEvent, BlockEvent;
    oracle_line, oracle_single, oracle_batch: Oracle, Oracle;
    evm_line, evm_single, evm_batch: EvmEvent, EvmEvent;
}

#[derive(Serialize)]
struct TwapId(u64);

#[repr(transparent)]
struct Client(pub [u8; 16]);
impl Serialize for Client {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        serialize_raw(&mut [0u8; 34], &self.0, s)
    }
}

#[repr(transparent)]
struct Label(pub String);
impl Serialize for Label {
    #[inline(always)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&self.0)
    }
    #[cfg(projected)]
    #[inline(always)]
    fn append_value<M: serde::ser::SerializeMap + ?Sized>(
        &self,
        map: &mut M,
    ) -> Result<(), M::Error> {
        map.serialize_value(self.0.as_str())
    }
}

#[repr(transparent)]
#[derive(Clone, Copy)]
// Copy the scalar before writing the colon, following the compact flag probe.
struct Flag([bool; 1]);
impl From<bool> for Flag {
    fn from(v: bool) -> Self {
        Self([v])
    }
}
impl Serialize for Flag {
    #[inline(always)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_bool(self.0[0])
    }
    #[cfg(projected)]
    #[inline(always)]
    fn append_value<M: serde::ser::SerializeMap + ?Sized>(
        &self,
        map: &mut M,
    ) -> Result<(), M::Error> {
        let v = *self;
        map.serialize_value(&v)
    }
}

#[derive(Serialize)]
struct Trigger {
    px: Number,
    above: Flag,
}

#[repr(C)]
struct Share {
    s: Word,
    b: Address,
}
impl Serialize for Share {
    #[inline(never)]
    fn serialize<V: Serializer>(&self, s: V) -> Result<V::Ok, V::Error> {
        let mut a = s.serialize_struct("Share", 2)?;
        a.serialize_field("b", &self.b)?;
        a.serialize_field("s", &self.s)?;
        a.end()
    }
}

impl Serialize for Side {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::B => s.serialize_unit_variant("Side", 0, "B"),
            Self::A => s.serialize_unit_variant("Side", 1, "A"),
        }
    }
}
