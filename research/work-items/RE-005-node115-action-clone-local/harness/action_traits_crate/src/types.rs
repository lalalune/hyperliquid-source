//! Scalars and nested payload types of `Action`.
//!
//! Field order, keys, enum variants and container kinds follow the target's serializers.
pub use crate::bytes::{Cloid, EvmBytes, Hash, H160, U256};
pub use crate::unvalidated::{Unvalidated, UnvalidatedCollection};
use crate::vote_global::User;
use serde::{Serialize, Serializer};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::num::NonZeroU32;

pub fn is_default<T: Default + PartialEq>(value: &T) -> bool {
    *value == T::default()
}

/// Number type that is written as its number. The target compiled its serializer apart from the
/// structs that hold it, and a buffered copy shows no wrapper name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Plain<T>(pub T);

impl<T: Serialize> Serialize for Plain<T> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        self.0.serialize(s)
    }
}

macro_rules! newtype {
    ($($name:ident $inner:ty),*) => {$(
        #[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Debug)]
        pub struct $name(pub $inner);
    )*};
}
newtype!(Text String, DecimalString String, Nonce u64, Units u64, TokenIndex u64, Epoch u64, Oid u64, Index u64, ChainId u32, Asset u32, Leverage NonZeroU32,
         Decibps u64, PriorityRate u32, Amount String, AgentName String, EthTxHash Hash);

/// Account address. The target names this wrapper around its 20 bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct Address(pub H160);

/// Sorted map kept as a ring while small and as a tree when large; written as pairs.
#[derive(Clone, Debug, PartialEq)]
pub enum L1Map<K, V> {
    Ring(VecDeque<(K, V)>),
    Tree(BTreeMap<K, V>),
}

/// One of two iterators over the same items.
#[derive(Clone, Debug, PartialEq)]
pub enum Either<L, R> {
    Left(L),
    Right(R),
}

impl<L: Iterator, R: Iterator<Item = L::Item>> Iterator for Either<L, R> {
    type Item = L::Item;

    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::Left(left) => left.next(),
            Self::Right(right) => right.next(),
        }
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        match self {
            Self::Left(left) => left.size_hint(),
            Self::Right(right) => right.size_hint(),
        }
    }
}

/// Iterator over either representation of a map.
#[derive(Clone, Debug, PartialEq)]
pub struct Rows<I>(I);

impl<I: Iterator> Iterator for Rows<I> {
    type Item = I::Item;

    fn next(&mut self) -> Option<Self::Item> {
        self.0.next()
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        self.0.size_hint()
    }
}

impl<K, V> L1Map<K, V> {
    pub fn iter(&self) -> impl Iterator<Item = (&K, &V)> {
        Rows(match self {
            Self::Ring(rows) => Either::Left(rows.iter().map(|(key, value)| (key, value))),
            Self::Tree(rows) => Either::Right(rows.iter()),
        })
    }
}

impl<K: Serialize, V: Serialize> Serialize for L1Map<K, V> {
    #[cfg_attr(feature = "inline-maps", inline)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_seq(self.iter())
    }
}

#[derive(Serialize, Clone, Debug, PartialEq)]
pub enum Chain {
    Local,
    Sandbox,
    Testnet,
    Mainnet,
}

#[derive(Serialize, Clone, Debug, PartialEq)]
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

#[derive(Serialize, Clone, Debug, PartialEq)]
#[serde(rename_all = "camelCase")]
pub enum BoleOperation {
    Borrow,
    Supply,
    Repay,
    Withdraw,
}

#[derive(Serialize, Clone, Debug, PartialEq)]
#[serde(rename_all = "camelCase")]
pub enum GovChoice {
    Yes,
    No,
    Abstain,
}

#[derive(Serialize, Clone, Debug, PartialEq)]
#[serde(rename_all = "camelCase")]
pub enum GovCategory {
    Accelerated,
    Constitutional,
    Ecosystem,
    Electoral,
}

#[derive(Serialize, Clone, Debug, PartialEq)]
#[serde(rename_all = "camelCase")]
pub enum AddressEncoding {
    Hex,
    Base58,
}

#[derive(Serialize, Clone, Debug, PartialEq)]
pub struct Signature {
    pub r: U256,
    pub s: U256,
    pub v: u8,
}

#[allow(non_snake_case)]
#[derive(Serialize, Clone, Debug, PartialEq)]
pub struct ValidatorSignature {
    pub R_bytes: [u8; 32],
    pub s_bytes: [u8; 32],
}

#[derive(Serialize, Clone, Copy, Debug, PartialEq)]
pub struct Cancel {
    pub a: Asset,
    pub o: Oid,
}

#[derive(Serialize, Clone, Debug, PartialEq)]
pub struct CancelByCloid {
    pub asset: Asset,
    pub cloid: Cloid,
}

#[derive(Serialize, Clone, Debug, PartialEq)]
#[serde(untagged)]
pub enum OrderId {
    Oid(Oid),
    Cloid(Cloid),
}

#[derive(Serialize, Clone, Debug, PartialEq)]
pub struct ModifyWire {
    pub oid: OrderId,
    pub order: Order,
}

/// Formats a price or size with eight implied decimals, without trailing zeros.
///
/// Generic, so that it is compiled apart from this crate. As a plain function no order, trigger or
/// TWAP serializer equals the target's.
pub fn decimal<T: Into<u64>>(value: T) -> String {
    let value = value.into();
    assert!(value <= i64::MAX as u64, "decimal overflow");
    let text = format!("{}.{:08}", value / 100_000_000, value % 100_000_000);
    text.trim_end_matches('0').trim_end_matches('.').to_owned()
}

#[derive(Clone, Copy, Serialize, Debug, PartialEq)]
pub enum Tif {
    Alo,
    Ioc,
    Gtc,
    FrontendMarket,
    LiquidationMarket,
}

#[derive(Clone, Copy, Serialize, Debug, PartialEq)]
#[serde(rename_all = "camelCase")]
pub enum Tpsl {
    Tp,
    Sl,
}

#[derive(Clone, Serialize, Debug, PartialEq)]
#[serde(into = "TriggerWireSerde")]
pub struct Trigger {
    pub is_market: bool,
    pub trigger_px: u64,
    pub tpsl: Tpsl,
}

#[derive(Serialize, Clone, Debug, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct TriggerWireSerde {
    pub is_market: bool,
    pub trigger_px: String,
    pub tpsl: Tpsl,
}

impl From<Trigger> for TriggerWireSerde {
    fn from(trigger: Trigger) -> Self {
        let Trigger {
            is_market,
            trigger_px,
            tpsl,
        } = trigger;
        Self {
            is_market,
            trigger_px: decimal(trigger_px),
            tpsl,
        }
    }
}

#[derive(Clone, Serialize, Debug, PartialEq)]
#[serde(rename_all = "camelCase")]
pub enum OrderTypeWire {
    Limit { tif: Tif },
    Trigger(Trigger),
}

#[derive(Clone, Serialize, Debug, PartialEq)]
#[serde(into = "OrderWireSerde")]
pub struct Order {
    pub asset: u32,
    pub is_buy: bool,
    pub limit_px: u64,
    pub sz: u64,
    pub reduce_only: bool,
    pub order_type: OrderTypeWire,
    pub cloid: Option<Cloid>,
}

#[derive(Serialize, Clone, Debug, PartialEq)]
pub struct OrderWireSerde {
    pub a: u32,
    pub b: bool,
    pub p: String,
    pub s: String,
    pub r: bool,
    pub t: OrderTypeWire,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub c: Option<Cloid>,
}

impl From<Order> for OrderWireSerde {
    fn from(order: Order) -> Self {
        let Order {
            asset,
            is_buy,
            limit_px,
            sz,
            reduce_only,
            order_type,
            cloid,
        } = order;
        Self {
            a: asset,
            b: is_buy,
            p: decimal(limit_px),
            s: decimal(sz),
            r: reduce_only,
            t: order_type,
            c: cloid,
        }
    }
}

#[derive(Serialize, Clone, Debug, PartialEq)]
#[serde(rename_all = "camelCase")]
pub enum GroupingSerde {
    Na,
    NormalTpsl,
    PositionTpsl,
    P(PriorityRate),
}

#[derive(Serialize, Clone, Debug, PartialEq)]
pub struct SubBuilder {
    pub b: User,
    pub s: Decibps,
}

#[derive(Serialize, Clone, Debug, PartialEq)]
pub struct OrderBuilderInfo {
    pub b: User,
    pub f: Decibps,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub s: Vec<SubBuilder>,
}

#[derive(Clone, Serialize, Debug, PartialEq)]
#[serde(into = "TwapWireSerde")]
pub struct Twap {
    pub asset: u32,
    pub is_buy: bool,
    pub sz: u64,
    pub reduce_only: bool,
    pub minutes: u64,
    pub randomize: bool,
}

#[derive(Serialize, Clone, Debug, PartialEq)]
pub struct TwapWireSerde {
    pub a: u32,
    pub b: bool,
    pub s: String,
    pub r: bool,
    pub m: Index,
    pub t: bool,
}

impl From<Twap> for TwapWireSerde {
    fn from(twap: Twap) -> Self {
        let Twap {
            asset,
            is_buy,
            sz,
            reduce_only,
            minutes,
            randomize,
        } = twap;
        Self {
            a: asset,
            b: is_buy,
            s: decimal(sz),
            r: reduce_only,
            m: Index(minutes),
            t: randomize,
        }
    }
}

#[derive(Serialize, Clone, Debug, PartialEq)]
pub struct TwapTriggerWire {
    pub p: Text,
    pub a: bool,
}

#[derive(Serialize, Clone, Debug, PartialEq)]
pub struct TwapDetailsWire {
    pub t: Option<TwapTriggerWire>,
    pub s: Option<Text>,
}

#[derive(Serialize, Clone, Debug, PartialEq)]
pub enum LiquidateRequest {
    Cross {
        liquidator_to_assets: Option<L1Map<Address, BTreeSet<Asset>>>,
    },
    Isolated {
        asset: Asset,
    },
}

#[derive(Serialize, Clone, Debug, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct ScalarUpdates {
    pub usdt_usdc_px: Option<DecimalString>,
    pub native_px: Option<DecimalString>,
}

/// One validator of a bridge set, written as `power-validator-signer`.
#[derive(PartialEq, Eq, PartialOrd, Ord, Clone, Debug)]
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

#[derive(Serialize, Clone, Debug, PartialEq)]
pub struct ValidatorSet {
    pub profiles: BTreeSet<ValidatorProfile>,
    pub epoch: Epoch,
}

#[derive(Serialize, Clone, Debug, PartialEq)]
pub enum EthEventKind {
    Deposit,
    InvalidatedWithdrawal,
    RequestedWithdrawal,
    FinalizedWithdrawal,
    FinalizedValidatorSetUpdate,
    RequestedValidatorSetUpdateEvent,
}

#[derive(Serialize, Clone, Debug, PartialEq)]
pub struct EthEventId {
    pub b: u64,
    pub t: u64,
    pub e: EthEventKind,
    pub i: u64,
    pub h: Hash,
}

#[derive(Serialize, Clone, Debug, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct MultiSigPayload {
    pub multi_sig_user: Address,
    pub outer_signer: Address,
    pub action: Box<crate::Action>,
}

#[derive(Serialize, Clone, Debug, PartialEq)]
#[serde(rename_all = "camelCase")]
pub enum RetracementWire {
    Pct(Text),
    Px(Text),
}

// Cancel lists are cloned with one memcpy in #115 (CancelAction::clone, 0x5b50b60): the order id and asset
// newtypes are Copy there.
impl Copy for Asset {}
impl Copy for Oid {}
