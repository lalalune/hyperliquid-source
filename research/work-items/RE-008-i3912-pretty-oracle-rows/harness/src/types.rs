use super::*;
use serde::Serialize;
/// Payloads with a separate writer: size and alignment only.
pub struct W<const N: usize>(pub [u64; N]);
pub struct D<const N: usize>(pub [u32; N]);
impl<const N: usize> Serialize for W<N> {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { self.0.as_slice().serialize(s) }
}
impl<const N: usize> Serialize for D<N> {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { self.0.as_slice().serialize(s) }
}

pub enum L1Map<K, V> { Small(VecDeque<(K, V)>), Large(BTreeMap<K, V>) }
pub enum Iter<'a, K, V> { Small(vec_deque::Iter<'a, (K, V)>), Large(btree_map::Iter<'a, K, V>) }
impl<K, V> L1Map<K, V> {
    pub fn iter(&self) -> Iter<'_, K, V> {
        match self { Self::Small(d) => Iter::Small(d.iter()), Self::Large(t) => Iter::Large(t.iter()) }
    }
}
#[inline(never)]
fn tree_next<'a, K, V>(t: &mut btree_map::Iter<'a, K, V>) -> Option<(&'a K, &'a V)> { t.next() }
impl<'a, K, V> Iterator for Iter<'a, K, V> {
    type Item = (&'a K, &'a V);
    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        match self { Self::Small(d) => d.next().map(|(k, v)| (k, v)), Self::Large(t) => tree_next(t) }
    }
    fn size_hint(&self) -> (usize, Option<usize>) {
        match self { Self::Small(d) => d.size_hint(), Self::Large(t) => t.size_hint() }
    }
}
impl<K: Serialize, V: Serialize> Serialize for L1Map<K, V> {
    #[inline(always)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.collect_seq(self.iter()) }
}

#[derive(Serialize, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "camelCase")]
pub enum SmallTag { A, B, C }
#[derive(Serialize, Clone, Copy)]
#[serde(rename_all = "lowercase")]
pub enum Side { Technical, Treasury }

/// A point in time writes itself as text.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct InnerTime(pub [u32; 3]);
impl std::fmt::Display for InnerTime {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result { write!(f, "{}:{}:{}", self.0[0], self.0[1], self.0[2]) }
}
impl Serialize for InnerTime {
    #[inline]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.collect_str(&&self) }
}
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Time(pub InnerTime);
impl Serialize for Time {
    #[inline(always)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { self.0.serialize(s) }
}
/// A derived integer newtype: its writer is a separate function.
#[derive(Serialize, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct N64(pub u64);
#[derive(Serialize)]
pub struct OraclePxs { pub pxs2: Vec<[OraclePx; 3]> }
/// One oracle price: the time writes itself as text and is left out at the epoch.
#[derive(Serialize)]
pub struct OraclePx { #[serde(skip_serializing_if = "InnerTime::is_epoch")] pub u: InnerTime, pub p: u64, pub d: u64 }
impl InnerTime { pub fn is_epoch(&self) -> bool { self.0 == [0xf6401a, 0, 0] } }
#[derive(Serialize)]
pub struct EthEventId { pub b: u64, pub t: u64, pub i: u64, pub h: [u64; 4], pub e: u8 }

#[derive(Serialize)]
pub enum StakingLink {
    Requested { staking_user: Address },
    TradingUser { staking_user: Address },
    StakingUser { trading_user: Address },
}
#[derive(Serialize)]
pub struct StakingLinks { pub user_to_staking_link: L1Map<Address, StakingLink> }

/// Written as the pair `[value, 0]`.
pub struct Half(pub f64);
impl Serialize for Half {
    #[inline]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { (self.0, 0u64).serialize(s) }
}
#[derive(Serialize)]
pub struct Relationships {
    #[serde(skip_serializing_if = "Vec::is_empty")] pub c: Vec<u64>,
    #[serde(skip_serializing_if = "Option::is_none")] pub p: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")] pub s: Option<u64>,
}
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MarginTier { pub lower_bound: u64, pub max_leverage: u8 }

#[derive(Serialize, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "camelCase")]
pub enum SpecialRefOracleKey { UsdtUsdcPx, NativePx }
#[derive(Serialize, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum OracleKind { Spot, Mark, ExternalPerp }
#[derive(Serialize, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ReferenceOracleKey {
    #[serde(rename = "s")] Special(SpecialRefOracleKey),
    #[serde(rename = "p")] Perp(u64, OracleKind),
}
#[derive(Serialize, Clone, Copy)]
pub enum TemplateType {
    #[serde(rename = "dateTime")] DateTime, #[serde(rename = "date")] Date, #[serde(rename = "string")] String,
    #[serde(rename = "shortString")] ShortString, #[serde(rename = "hlPerp")] HlPerp, #[serde(rename = "uInt")] UInt,
    #[serde(rename = "uDecimal")] UDecimal,
}
pub mod str2 {
    /// Two strings held in one record.
    #[derive(serde::Serialize)]
    pub struct Pair(pub String, pub String);
}
