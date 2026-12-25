//! Scalars and nested payload types of `Action`.
//!
//! Field order, keys, enum variants and container kinds follow the target's serializers; aliases and strictness follow its decoders.
pub use crate::bytes::{EvmBytes, H128, H160, H256, U256};
pub use crate::unvalidated::{Unvalidated, UnvalidatedCollection, UnvalidatedString};
use crate::vote_global::User;
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::num::NonZeroU32;

/// Number type without a wrapper name of its own in the code.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Plain<T>(pub T);

macro_rules! newtype {
    ($($name:ident $inner:ty),*) => {$(
        #[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Deserialize)]
        pub struct $name(pub $inner);
    )*};
}
newtype!(Hash H256, Cloid H128, DecimalString String, Nonce u64, Units u64, TokenNumber usize, Epoch u64, Oid u64, Index u64, ChainId u32, Asset u32, Leverage NonZeroU32,
         Decibps u64, PriorityRate u32, Amount String, AgentName String, EthTxHash Hash);

/// Account address. The target names this wrapper around its 20 bytes.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Deserialize)]
pub struct Address(pub H160);

/// Sorted map kept as a ring while small and as a tree when large; written as pairs.
pub enum L1Map<K, V> {
    Ring(VecDeque<(K, V)>),
    Tree(BTreeMap<K, V>),
}

#[derive(Deserialize)]
pub enum Chain {
    Local,
    Sandbox,
    Testnet,
    Mainnet,
}

#[derive(Deserialize)]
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

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum BoleOperation {
    Borrow,
    Supply,
    Repay,
    Withdraw,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum GovChoice {
    Yes,
    No,
    Abstain,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum GovCategory {
    Accelerated,
    Constitutional,
    Ecosystem,
    Electoral,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum AddressEncoding {
    Hex,
    Base58,
}

#[derive(Deserialize)]
pub struct Signature {
    pub r: U256,
    pub s: U256,
    pub v: u8,
}

#[allow(non_snake_case)]
#[derive(Deserialize)]
pub struct ValidatorSignature {
    pub R_bytes: [u8; 32],
    pub s_bytes: [u8; 32],
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Cancel {
    #[serde(alias = "asset")]
    pub a: Asset,
    #[serde(alias = "oid")]
    pub o: Oid,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CancelByCloid {
    pub asset: Asset,
    pub cloid: Cloid,
}

#[derive(Deserialize)]
#[serde(untagged)]
pub enum OidOrCloid {
    Oid(Oid),
    Cloid(Cloid),
}

#[derive(Deserialize)]
pub struct ModifyWire {
    pub oid: OidOrCloid,
    pub order: Order,
}

#[derive(Clone, Copy, Deserialize)]
pub enum Tif {
    Alo,
    Ioc,
    Gtc,
    FrontendMarket,
    LiquidationMarket,
}

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Tpsl {
    Tp,
    Sl,
}

#[derive(Clone, Deserialize)]
#[serde(try_from = "TriggerWireSerde")]
pub struct Trigger {
    pub is_market: bool,
    pub trigger_px: u64,
    pub tpsl: Tpsl,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TriggerWireSerde {
    pub is_market: bool,
    pub trigger_px: String,
    pub tpsl: Tpsl,
}

#[derive(Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum OrderTypeWire {
    Limit { tif: Tif },
    Trigger(Trigger),
}

#[derive(Clone, Deserialize)]
#[serde(try_from = "OrderWireSerde")]
pub struct Order {
    pub asset: u32,
    pub is_buy: bool,
    pub limit_px: u64,
    pub sz: u64,
    pub reduce_only: bool,
    pub order_type: OrderTypeWire,
    pub cloid: Option<Cloid>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OrderWireSerde {
    #[serde(alias = "asset")]
    pub a: u32,
    #[serde(alias = "isBuy")]
    pub b: bool,
    #[serde(alias = "limitPx")]
    pub p: String,
    #[serde(alias = "sz")]
    pub s: String,
    #[serde(alias = "reduceOnly")]
    pub r: bool,
    #[serde(alias = "orderType")]
    pub t: OrderTypeWire,
    #[serde(alias = "cloid")]
    pub c: Option<Cloid>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum GroupingSerde {
    Na,
    NormalTpsl,
    PositionTpsl,
    P(PriorityRate),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SubBuilder {
    pub b: User,
    pub s: Decibps,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OrderBuilderInfo {
    pub b: User,
    pub f: Decibps,
    // action-wire Builder omits `s` when there are no sub-builder shares
    // and its decoder accepts the two-field form, so `s` is optional here.
    #[serde(default)]
    pub s: Vec<SubBuilder>,
}

#[derive(Clone, Deserialize)]
#[serde(try_from = "TwapWireSerde")]
pub struct Twap {
    pub asset: u32,
    pub is_buy: bool,
    pub sz: u64,
    pub reduce_only: bool,
    pub minutes: u64,
    pub randomize: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TwapWireSerde {
    #[serde(alias = "asset")]
    pub a: u32,
    #[serde(alias = "isBuy")]
    pub b: bool,
    #[serde(alias = "sz")]
    pub s: String,
    #[serde(alias = "reduceOnly")]
    pub r: bool,
    #[serde(alias = "minutes")]
    pub m: Index,
    #[serde(alias = "randomize")]
    pub t: bool,
}

#[derive(Deserialize)]
pub struct TwapTriggerWire {
    pub p: UnvalidatedString,
    pub a: bool,
}

#[derive(Deserialize)]
pub struct TwapDetailsWire {
    pub t: Option<TwapTriggerWire>,
    pub s: Option<UnvalidatedString>,
}

#[derive(Deserialize)]
pub enum LiquidateRequest {
    Cross {
        liquidator_to_assets: Option<L1Map<Address, BTreeSet<Asset>>>,
    },
    Isolated {
        asset: Asset,
    },
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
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

#[derive(Deserialize)]
pub struct BridgeValidatorSet {
    pub profiles: BTreeSet<ValidatorProfile>,
    pub epoch: Epoch,
}

#[derive(Deserialize)]
pub enum EthEventKind {
    Deposit,
    InvalidatedWithdrawal,
    RequestedWithdrawal,
    FinalizedWithdrawal,
    FinalizedValidatorSetUpdate,
    RequestedValidatorSetUpdateEvent,
}

#[derive(Deserialize)]
pub struct EthEventId {
    #[serde(alias = "block_number")]
    pub b: u64,
    #[serde(alias = "tx_index")]
    pub t: u64,
    #[serde(alias = "event_type")]
    pub e: EthEventKind,
    #[serde(alias = "event_index")]
    pub i: u64,
    #[serde(alias = "tx_hash")]
    pub h: H256,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MultiSigPayload {
    pub multi_sig_user: Address,
    pub outer_signer: Address,
    pub action: Box<crate::Action>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum RetracementWire {
    Pct(UnvalidatedString),
    Px(Unvalidated<DecimalString>),
}
