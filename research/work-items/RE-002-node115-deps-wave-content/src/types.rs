//! Scalars and nested records of the payloads.
use serde::de::{self, Deserializer, MapAccess, SeqAccess, Visitor};
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;
use std::marker::PhantomData;
use std::num::NonZeroU32;

pub type Order = OrderWire;
pub type Twap = TwapWire;
macro_rules! newtype { ($($name:ident $inner:ty),*) => {$(
    #[derive(Deserialize, Clone, PartialEq, Eq, PartialOrd, Ord)]
    pub struct $name(pub $inner);
)*} }
newtype!(Text UnvalidatedCollection<String>, DecimalString String, Nonce u64, Units u64, SignedUnits i64, TokenIndex usize, Token TokenIndex, Epoch u64, Oid u64, Index u64, ChainId u32, Asset u32, Leverage NonZeroU32,
         Amount String, AgentName String, Hash H256, Cloid H128, EvmBytes String);
#[derive(Deserialize, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Address(pub H160);
#[derive(Deserialize)] pub struct Unvalidated<T>(pub T);
#[derive(Deserialize, Clone, PartialEq, Eq, PartialOrd, Ord)] pub struct UnvalidatedCollection<T>(pub T);
#[derive(Deserialize)] pub struct UnvalidatedVec<T>(pub UnvalidatedCollection<Vec<T>>);
#[derive(Deserialize)] pub struct UnvalidatedSet<T: Ord>(pub UnvalidatedCollection<BTreeSet<T>>);
#[derive(Deserialize)] #[serde(bound(deserialize = "K: Deserialize<'de> + Ord, V: Deserialize<'de>"))] pub struct UnvalidatedMap<K, V>(pub UnvalidatedCollection<L1Map<K, V>>);
#[derive(Deserialize)] pub struct Rows(pub L1Map<String, String>);
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct H128(pub [u8; 16]);
impl<'de> Deserialize<'de> for H128 {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let mut bytes = [0; 16];
        d.deserialize_str(HexBytes { len: ExpectedLen::Exact(&mut bytes) })?;
        Ok(H128(bytes))
    }
}
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct H160(pub [u8; 20]);
/// Accepted byte lengths of a hex string or byte sequence, with the output buffer.
enum ExpectedLen<'a> { Exact(&'a mut [u8]), #[allow(dead_code)] Between(usize, &'a mut [u8]) }
impl fmt::Display for ExpectedLen<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Exact(b) => write!(f, "length of {}", b.len() * 2),
            Self::Between(min, b) => write!(f, "length between ({}; {}]", min * 2, b.len() * 2),
        }
    }
}
struct HexBytes<'a> { len: ExpectedLen<'a> }
impl<'de> Visitor<'de> for HexBytes<'_> {
    type Value = usize;
    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "a (both 0x-prefixed or not) hex string or byte array containing {} bytes", self.len)
    }
    fn visit_str<E: de::Error>(self, v: &str) -> Result<usize, E> {
        let v = v.strip_prefix("0x").unwrap_or(v).as_bytes();
        let ok = match &self.len {
            ExpectedLen::Exact(b) => v.len() == 2 * b.len(),
            ExpectedLen::Between(min, b) => v.len() <= 2 * b.len() && v.len() > 2 * min,
        };
        if !ok { return Err(E::invalid_length(v.len(), &self)); }
        let out = match self.len { ExpectedLen::Exact(b) | ExpectedLen::Between(_, b) => b };
        for (i, pair) in v.chunks(2).enumerate() {
            let mut x = 0;
            for c in pair {
                x = x << 4 | match c { b'0'..=b'9' => c - b'0', b'a'..=b'f' => c - b'a' + 10, b'A'..=b'F' => c - b'A' + 10, _ => return Err(E::custom("invalid hex")) };
            }
            out[i] = x;
        }
        Ok(v.len() / 2)
    }
    fn visit_bytes<E: de::Error>(self, v: &[u8]) -> Result<usize, E> {
        let ok = match &self.len {
            ExpectedLen::Exact(b) => v.len() == b.len(),
            ExpectedLen::Between(min, b) => v.len() <= b.len() && v.len() > *min,
        };
        if !ok { return Err(E::invalid_length(v.len(), &self)); }
        match self.len { ExpectedLen::Exact(b) | ExpectedLen::Between(_, b) => b[..v.len()].copy_from_slice(v) }
        Ok(v.len())
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut s: A) -> Result<usize, A::Error> {
        let mut v = Vec::new();
        while let Some(b) = s.next_element::<u8>()? { v.push(b); }
        self.visit_bytes(&v)
    }
}
impl<'de> Deserialize<'de> for H160 {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let mut bytes = [0; 20];
        d.deserialize_str(HexBytes { len: ExpectedLen::Exact(&mut bytes) })?;
        Ok(H160(bytes))
    }
}
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct H256(pub [u8; 32]);
impl<'de> Deserialize<'de> for H256 {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let mut bytes = [0; 32];
        d.deserialize_str(HexBytes { len: ExpectedLen::Exact(&mut bytes) })?;
        Ok(H256(bytes))
    }
}

/// 256-bit integer read like `impl-serde`: up to 32 big-endian bytes.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct U256(pub alt_u256::U256);
fn deserialize_check_len<'a, 'de, D: Deserializer<'de>>(d: D, len: ExpectedLen<'a>) -> Result<usize, D::Error> { d.deserialize_str(HexBytes { len }) }
impl<'de> Deserialize<'de> for U256 {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let mut bytes = [0; 32];
        let wrote = deserialize_check_len(d, ExpectedLen::Between(0, &mut bytes))?;
        Ok(U256(bytes[0..wrote].into()))
    }
}
#[derive(Deserialize, Clone, Copy)] pub struct Signature { pub r: U256, pub s: U256, pub v: u8 }

/// `base/src/l1_map`: sorted ring up to 64 rows, tree above that.
pub enum L1Map<K, V> { Small(VecDeque<(K, V)>), Large(BTreeMap<K, V>) }

impl<K, V> Default for L1Map<K, V> { fn default() -> Self { Self::Small(VecDeque::new()) } }
impl<K: Ord, V> L1Map<K, V> {
    /// Rows of 272 bytes and more keep a ring only when empty.
    const RING_ROWS: usize = if std::mem::size_of::<(K, V)>() >= 272 { 0 } else { 64 };

    /// Sort rows by key and reject duplicates.
    pub fn from_unique_rows(mut rows: Vec<(K, V)>) -> Option<Self> {
        rows.sort_by(|a, b| a.0.cmp(&b.0));
        if rows.windows(2).any(|w| w[0].0 == w[1].0) {
            return None;
        }
        Some(Self::from_sorted_rows(rows))
    }

    fn from_sorted_rows(rows: Vec<(K, V)>) -> Self {
        if rows.len() > Self::RING_ROWS {
            Self::Large(rows.into_iter().collect())
        } else {
            let mut ring = VecDeque::from(rows);
            ring.shrink_to_fit();
            Self::Small(ring)
        }
    }
}

/// serde's preallocation bound: at most 1 MiB of rows.
fn cautious<T>(hint: Option<usize>) -> usize {
    std::cmp::min(hint.unwrap_or(0), (1024 * 1024) / std::mem::size_of::<T>())
}

impl<'de, K: Deserialize<'de> + Ord, V: Deserialize<'de>> Deserialize<'de> for L1Map<K, V> {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct Rows<K, V>(PhantomData<(K, V)>);
        impl<'de, K: Deserialize<'de> + Ord, V: Deserialize<'de>> Visitor<'de> for Rows<K, V> {
            type Value = L1Map<K, V>;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str("a map") }
            fn visit_seq<A: SeqAccess<'de>>(self, mut a: A) -> Result<L1Map<K, V>, A::Error> {
                let mut rows = Vec::with_capacity(cautious::<(K, V)>(a.size_hint()));
                while let Some(row) = a.next_element::<(K, V)>()? { rows.push(row); }
                L1Map::from_unique_rows(rows).ok_or_else(|| de::Error::custom("duplicate key"))
            }
            fn visit_map<A: MapAccess<'de>>(self, mut a: A) -> Result<L1Map<K, V>, A::Error> {
                let mut rows = Vec::with_capacity(cautious::<(K, V)>(a.size_hint()));
                while let Some(row) = a.next_entry::<K, V>()? { rows.push(row); }
                L1Map::from_unique_rows(rows).ok_or_else(|| de::Error::custom("duplicate key"))
            }
        }
        if d.is_human_readable() { d.deserialize_any(Rows(PhantomData)) } else { d.deserialize_seq(Rows(PhantomData)) }
    }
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
pub enum OrderId {
    Oid(Oid),
    Cloid(Cloid),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Modify {
    pub oid: OrderId,
    pub order: Order,
}

#[derive(Deserialize, Clone, Copy)]
pub enum Tif {
    Alo,
    Ioc,
    Gtc,
    FrontendMarket,
    LiquidationMarket,
}

#[derive(Deserialize, Clone, Copy)]
#[serde(rename_all = "camelCase")]
pub enum Tpsl {
    Tp,
    Sl,
}

#[derive(Deserialize, Clone, Copy)]
pub struct Limit {
    pub tif: Tif,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TriggerWire {
    pub is_market: bool,
    pub trigger_px: String,
    pub tpsl: Tpsl,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum OrderType {
    Limit(Limit),
    Trigger(TriggerWire),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OrderWire {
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
    pub t: OrderType,
    #[serde(alias = "cloid")]
    pub c: Option<Cloid>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Grouping {
    Na,
    NormalTpsl,
    PositionTpsl,
    P(u32),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BuilderShare {
    pub b: Address,
    pub s: Epoch,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Builder {
    pub b: Address,
    pub f: Epoch,
    pub s: Option<Vec<BuilderShare>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TwapWire {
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
#[serde(deny_unknown_fields)]
pub struct TwapTrigger {
    pub p: Text,
    pub a: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TwapDetails {
    pub t: Option<TwapTrigger>,
    pub s: Option<Text>,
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
#[derive(Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ValidatorProfile {
    pub power: u64,
    pub validator: Address,
    pub signer: Address,
}

#[derive(Deserialize)]
pub struct ValidatorSet {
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
    pub b: u64,
    pub t: u64,
    pub e: EthEventKind,
    pub i: u64,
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
    Pct(Text),
    Px(Text),
}
