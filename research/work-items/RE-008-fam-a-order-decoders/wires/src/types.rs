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
pub struct ModifyWire {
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
#[serde(rename_all = "camelCase")]
pub struct TriggerWireSerde {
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
pub struct OrderWireSerde {
    #[serde(alias = "asset")]
    pub a: Asset,
    #[serde(alias = "isBuy")]
    pub b: bool,
    #[serde(alias = "limitPx")]
    pub p: String,
    #[serde(alias = "sz")]
    pub s: String,
    #[serde(alias = "reduceOnly", default)]
    pub r: bool,
    #[serde(alias = "orderType")]
    pub t: OrderType,
    #[serde(alias = "cloid", default)]
    pub c: Option<Cloid>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum GroupingSerde {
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
pub struct TwapWireSerde {
    #[serde(alias = "asset")]
    pub a: Asset,
    #[serde(alias = "isBuy")]
    pub b: bool,
    #[serde(alias = "sz")]
    pub s: String,
    #[serde(alias = "reduceOnly", default)]
    pub r: bool,
    #[serde(alias = "minutes")]
    pub m: u64,
    #[serde(alias = "randomize", default)]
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

/// Error kinds of the action converters; only their number matters for the layout.
#[derive(Clone, Copy, Debug)] #[repr(u16)] #[rustfmt::skip]
pub enum Kind { K0, K1, K2, K3, K4, K5, K6, K7, K8, K9, K10, K11, K12, K13, K14, K15, K16, K17, K18, K19, K20, K21, K22, K23, K24, K25, K26, K27, K28, K29, K30, K31, K32, K33, K34, K35, K36, K37, K38, K39, K40, K41, K42, K43, K44, K45, K46, K47, K48, K49, K50, K51, K52, K53, K54, K55, K56, K57, K58, K59, K60, K61, K62, K63, K64, K65, K66, K67, K68, K69, K70, K71, K72, K73, K74, K75, K76, K77, K78, K79, K80, K81, K82, K83, K84, K85, K86, K87, K88, K89, K90, K91, K92, K93, K94, K95, K96, K97, K98, K99, K100, K101, K102, K103, K104, K105, K106, K107, K108, K109, K110, K111, K112, K113, K114, K115, K116, K117, K118, K119, K120, K121, K122, K123, K124, K125, K126, K127, K128, K129, K130, K131, K132, K133, K134, K135, K136, K137, K138, K139, K140, K141, K142, K143, K144, K145, K146, K147, K148, K149, K150, K151, K152, K153, K154, K155, K156, K157, K158, K159, K160, K161, K162, K163, K164, K165, K166, K167, K168, K169, K170, K171, K172, K173, K174, K175, K176, K177, K178, K179, K180, K181, K182, K183, K184, K185, K186, K187, K188, K189, K190, K191, K192, K193, K194, K195, K196, K197, K198, K199, K200, K201, K202, K203, K204, K205, K206, K207, K208, K209, K210, K211, K212, K213, K214, K215, K216, K217, K218, K219, K220, K221, K222, K223, K224, K225, K226, K227, K228, K229, K230, K231, K232, K233, K234, K235, K236, K237, K238, K239, K240, K241, K242, K243, K244, K245, K246, K247, K248, K249, K250, K251, K252, K253, K254, K255, K256, K257, K258, K259, K260, K261, K262, K263, K264, K265, K266, K267, K268, K269, K270, K271, K272, K273, K274, K275, K276, K277, K278, K279, K280, K281, K282, K283, K284, K285, K286, K287, K288, K289, K290, K291, K292, K293, K294, K295, K296, K297, K298, K299, K300, K301, K302, K303, K304, K305, K306, K307, K308, K309, K310, K311, K312, K313, K314, K315, K316, K317, K318, K319, K320, K321, K322, K323, K324, K325, K326, K327, K328, K329, K330, K331, K332, K333, K334, K335, K336, K337, K338, K339, K340, K341, K342, K343, K344, K345, K346, K347, K348, K349, K350, K351, K352, K353, K354, K355, K356, K357, K358, K359, K360, K361, K362, K363, K364, K365, K366, K367, K368, K369, K370, K371, K372, K373, K374, K375, K376, K377, K378, K379, K380, K381, K382, K383, K384, K385, K386, K387, K388, K389, K390, K391, K392, K393, K394, K395, K396, K397, K398, K399, K400, K401, K402, K403, K404, K405, K406, K407, K408, K409, K410, K411, K412, K413, K414, K415, K416, K417 }
/// Error of the action converters: a kind and an opaque payload.
#[repr(C, align(16))]
pub struct WireError { kind: Kind, code: u32, detail: [u64; 13] }
impl Drop for WireError { #[inline(never)] fn drop(&mut self) { std::hint::black_box(&mut self.detail); } }
impl fmt::Display for WireError { #[inline(never)] fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_fmt(format_args!("{:?}", self.kind)) } }
/// Reads a decimal text as a scaled integer.
#[inline(never)]
pub fn parse_scaled(s: String) -> Result<u64, WireError> {
    std::hint::black_box(&s).parse().map_err(|_| WireError { kind: std::hint::black_box(Kind::K7), code: 0, detail: std::hint::black_box([0; 13]) })
}
#[derive(Deserialize)]
#[serde(try_from = "TriggerWireSerde")]
pub struct TriggerWire { pub is_market: bool, pub trigger_px: u64, pub tpsl: Tpsl }
impl TryFrom<TriggerWireSerde> for TriggerWire { type Error = WireError;
    fn try_from(w: TriggerWireSerde) -> Result<Self, WireError> { let TriggerWireSerde { is_market, trigger_px, tpsl } = w; let trigger_px = parse_scaled(trigger_px)?; Ok(Self { is_market, trigger_px, tpsl }) } }
#[derive(Deserialize)]
#[serde(try_from = "OrderWireSerde")]
pub struct OrderWire { pub a: Asset, pub b: bool, pub p: u64, pub s: u64, pub r: bool, pub t: OrderType, pub c: Option<Cloid> }
impl TryFrom<OrderWireSerde> for OrderWire { type Error = WireError;
    #[inline(never)]
    fn try_from(w: OrderWireSerde) -> Result<Self, WireError> { let OrderWireSerde { a, b, p, s, r, t, c } = w; let p = parse_scaled(p)?; let s = parse_scaled(s)?; Ok(Self { a, b, p, s, r, t, c }) } }
#[derive(Deserialize)]
#[serde(try_from = "TwapWireSerde")]
pub struct TwapWire { pub a: Asset, pub b: bool, pub s: u64, pub r: bool, pub m: u64, pub t: bool }
impl TryFrom<TwapWireSerde> for TwapWire { type Error = WireError;
    fn try_from(w: TwapWireSerde) -> Result<Self, WireError> { let TwapWireSerde { a, b, s, r, m, t } = w; let s = parse_scaled(s)?; Ok(Self { a, b, s, r, m, t }) } }
/// Largest accepted priority rate.
pub const MAX_PRIORITY_RATE: u32 = 100_000_000;
#[derive(Deserialize)]
#[serde(try_from = "GroupingSerde")]
pub struct Grouping(pub GroupingSerde);
impl Default for Grouping { fn default() -> Self { Self(GroupingSerde::Na) } }
impl TryFrom<GroupingSerde> for Grouping { type Error = WireError;
    fn try_from(g: GroupingSerde) -> Result<Self, WireError> {
        if let GroupingSerde::P(rate) = g { if rate > MAX_PRIORITY_RATE {
            let mut e = std::mem::MaybeUninit::<WireError>::uninit();
            // SAFETY: kind and code are the only fields this error kind reads.
            unsafe { (&raw mut (*e.as_mut_ptr()).kind).write(Kind::K182); (&raw mut (*e.as_mut_ptr()).code).write(3); return Err(e.assume_init()); }
        } }
        Ok(Self(g))
    } }
