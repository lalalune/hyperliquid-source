//! Scalars and nested payload types of `Action`.
//!
//! Field order, keys, enum variants and container kinds follow the target's serializers.
//! [`OutcomeDeployOperation`] and [`Rows`] are not modelled: they only reproduce size and
//! alignment, so their wire form here says nothing about the target's.
pub use crate::bytes::{Cloid, EvmBytes, Hash, H160, U256};
pub use crate::unvalidated::{Unvalidated, UnvalidatedCollection};
use serde::{Serialize, Serializer};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::num::NonZeroU32;

pub fn is_default<T: Default + PartialEq>(value: &T) -> bool {
    *value == T::default()
}

macro_rules! newtype {
    ($($name:ident $inner:ty),*) => {$(
        #[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Serialize)]
        pub struct $name(pub $inner);
    )*};
}
newtype!(Text String, DecimalString String, Nonce u64, Units u64, TokenIndex u64, Epoch u64, Oid u64, Index u64, ChainId u32, Asset u32, Leverage NonZeroU32,
         Amount String, AgentName String, EthTxHash Hash);

/// Account address. The target names this wrapper around its 20 bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct Address(pub H160);

macro_rules! opaque {
    ($($name:ident $words:literal),*) => {$(
        pub struct $name(pub [u64; $words]);

        impl Serialize for $name {
            fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
                s.collect_seq(self.0.iter())
            }
        }
    )*};
}
opaque!(Rows 3, OutcomeDeployOperation 4);

/// Sorted map kept as a ring while small and as a tree when large; written as pairs.
pub enum L1Map<K, V> {
    Ring(VecDeque<(K, V)>),
    Tree(BTreeMap<K, V>),
}

pub enum L1Iter<'a, K, V> {
    Ring(std::collections::vec_deque::Iter<'a, (K, V)>),
    Tree(std::collections::btree_map::Iter<'a, K, V>),
}

impl<'a, K, V> Iterator for L1Iter<'a, K, V> {
    type Item = (&'a K, &'a V);

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::Ring(rows) => rows.next().map(|(key, value)| (key, value)),
            Self::Tree(rows) => rows.next(),
        }
    }

    #[inline]
    fn size_hint(&self) -> (usize, Option<usize>) {
        match self {
            Self::Ring(rows) => rows.size_hint(),
            Self::Tree(rows) => rows.size_hint(),
        }
    }
}

impl<K: Serialize, V: Serialize> Serialize for L1Map<K, V> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_seq(match self {
            Self::Ring(rows) => L1Iter::Ring(rows.iter()),
            Self::Tree(rows) => L1Iter::Tree(rows.iter()),
        })
    }
}

#[derive(Serialize)]
pub enum Chain {
    Local,
    Sandbox,
    Testnet,
    Mainnet,
}

#[derive(Serialize)]
pub enum Abstraction {
    #[serde(rename = "e")]
    E,
    #[serde(rename = "i")]
    I,
    #[serde(rename = "z")]
    Z,
    #[serde(rename = "u")]
    UnifiedAccount,
    #[serde(rename = "p")]
    PortfolioMargin,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub enum BoleOperation {
    Borrow,
    Supply,
    Repay,
    Withdraw,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub enum GovChoice {
    Yes,
    No,
    Abstain,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub enum GovCategory {
    Accelerated,
    Constitutional,
    Ecosystem,
    Electoral,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub enum AddressEncoding {
    Hex,
    Base58,
}

pub enum DexOrSpot {
    Dex(u64),
    Spot,
}

impl Serialize for DexOrSpot {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::Dex(index) => s.serialize_u64(*index),
            Self::Spot => s.serialize_str("spot"),
        }
    }
}

#[derive(Serialize)]
pub struct Signature {
    pub r: U256,
    pub s: U256,
    pub v: u64,
}

#[allow(non_snake_case)]
#[derive(Serialize)]
pub struct ValidatorSignature {
    pub R_bytes: [u8; 32],
    pub s_bytes: [u8; 32],
}

#[derive(Serialize)]
pub struct Cancel {
    pub a: Asset,
    pub o: Oid,
}

#[derive(Serialize)]
pub struct CancelByCloid {
    pub asset: Asset,
    pub cloid: Cloid,
}

#[derive(Serialize)]
#[serde(untagged)]
pub enum OrderId {
    Oid(Oid),
    Cloid(Cloid),
}

#[derive(Serialize)]
pub struct Modify {
    pub oid: OrderId,
    pub order: Order,
}

/// Formats a price or size with eight implied decimals, without trailing zeros.
pub fn decimal(value: u64) -> String {
    assert!(value <= i64::MAX as u64, "decimal overflow");
    let text = format!("{}.{:08}", value / 100_000_000, value % 100_000_000);
    text.trim_end_matches('0').trim_end_matches('.').to_owned()
}

#[derive(Clone, Copy, Serialize)]
pub enum Tif {
    Alo,
    Ioc,
    Gtc,
    FrontendMarket,
    LiquidationMarket,
}

#[derive(Clone, Copy, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum Tpsl {
    Tp,
    Sl,
}

#[derive(Clone, Copy, Serialize)]
pub struct Limit {
    pub tif: Tif,
}

#[derive(Clone, Copy, Serialize)]
#[serde(into = "TriggerWire")]
pub struct Trigger {
    pub is_market: bool,
    pub trigger_px: u64,
    pub tpsl: Tpsl,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TriggerWire {
    pub is_market: bool,
    pub trigger_px: String,
    pub tpsl: Tpsl,
}

impl From<Trigger> for TriggerWire {
    fn from(trigger: Trigger) -> Self {
        Self {
            is_market: trigger.is_market,
            trigger_px: decimal(trigger.trigger_px),
            tpsl: trigger.tpsl,
        }
    }
}

#[derive(Clone, Copy, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum OrderType {
    Limit(Limit),
    Trigger(Trigger),
}

#[derive(Clone, Copy, Serialize)]
#[serde(into = "OrderWire")]
pub struct Order {
    pub asset: u32,
    pub is_buy: bool,
    pub limit_px: u64,
    pub sz: u64,
    pub reduce_only: bool,
    pub order_type: OrderType,
    pub cloid: Option<Cloid>,
}

#[derive(Serialize)]
pub struct OrderWire {
    pub a: u32,
    pub b: bool,
    pub p: String,
    pub s: String,
    pub r: bool,
    pub t: OrderType,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub c: Option<Cloid>,
}

impl From<Order> for OrderWire {
    fn from(order: Order) -> Self {
        Self {
            a: order.asset,
            b: order.is_buy,
            p: decimal(order.limit_px),
            s: decimal(order.sz),
            r: order.reduce_only,
            t: order.order_type,
            c: order.cloid,
        }
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub enum Grouping {
    Na,
    NormalTpsl,
    PositionTpsl,
    P(u32),
}

#[derive(Serialize)]
pub struct BuilderShare {
    pub b: Address,
    pub s: Epoch,
}

#[derive(Serialize)]
pub struct Builder {
    pub b: Address,
    pub f: Epoch,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub s: Option<Vec<BuilderShare>>,
}

#[derive(Clone, Copy, Serialize)]
#[serde(into = "TwapWire")]
pub struct Twap {
    pub asset: u32,
    pub is_buy: bool,
    pub sz: u64,
    pub reduce_only: bool,
    pub minutes: u64,
    pub randomize: bool,
}

#[derive(Serialize)]
pub struct TwapWire {
    pub a: u32,
    pub b: bool,
    pub s: String,
    pub r: bool,
    pub m: Index,
    pub t: bool,
}

impl From<Twap> for TwapWire {
    fn from(twap: Twap) -> Self {
        Self {
            a: twap.asset,
            b: twap.is_buy,
            s: decimal(twap.sz),
            r: twap.reduce_only,
            m: Index(twap.minutes),
            t: twap.randomize,
        }
    }
}

#[derive(Serialize)]
pub struct TwapTrigger {
    pub p: Text,
    pub a: bool,
}

#[derive(Serialize)]
pub struct TwapDetails {
    pub t: Option<TwapTrigger>,
    pub s: Option<Text>,
}

#[derive(Serialize)]
pub enum LiquidateRequest {
    Isolated {
        asset: Asset,
    },
    Cross {
        liquidator_to_assets: Option<L1Map<Address, BTreeSet<Asset>>>,
    },
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ScalarUpdates {
    pub usdt_usdc_px: Option<DecimalString>,
    pub native_px: Option<DecimalString>,
}

/// One validator of a bridge set, written as `power-validator-signer`.
#[derive(PartialEq, Eq, PartialOrd, Ord)]
pub struct ValidatorProfile {
    pub power: u64,
    pub validator: Address,
    pub signer: Address,
}

impl Serialize for ValidatorProfile {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&format!(
            "{}-{:?}-{:?}",
            self.power, self.validator, self.signer
        ))
    }
}

#[derive(Serialize)]
pub struct ValidatorSet {
    pub profiles: BTreeSet<ValidatorProfile>,
    pub epoch: Epoch,
}

#[derive(Serialize)]
pub enum EthEventKind {
    Deposit,
    InvalidatedWithdrawal,
    RequestedWithdrawal,
    FinalizedWithdrawal,
    FinalizedValidatorSetUpdate,
    RequestedValidatorSetUpdateEvent,
}

#[derive(Serialize)]
pub struct EthEventId {
    pub b: Index,
    pub t: Index,
    pub e: EthEventKind,
    pub i: Index,
    pub h: Hash,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MultiSigPayload {
    pub multi_sig_user: Address,
    pub outer_signer: Address,
    pub action: Box<crate::Action>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub enum RetracementWire {
    Pct(Text),
    Px(Text),
}
