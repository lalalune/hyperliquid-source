use super::*;
use serde::Serialize;
/// Payloads with a separate writer: size and alignment only.
pub struct W<const N: usize>(pub [u64; N]);
impl<const N: usize> Serialize for W<N> {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { self.0.as_slice().serialize(s) }
}
pub enum L1Map<K, V> { Small(VecDeque<(K, V)>), Large(BTreeMap<K, V>) }
pub enum Iter<'a, K, V> { Small(vec_deque::Iter<'a, (K, V)>), Large(btree_map::Iter<'a, K, V>) }
impl<K, V> L1Map<K, V> {
    pub fn is_empty(&self) -> bool { match self { Self::Small(d) => d.is_empty(), Self::Large(t) => t.is_empty() } }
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
pub struct Rows<T>(pub T);
#[inline(never)]
fn collect<K: Serialize, V: Serialize, S: Serializer>(s: S, rows: Rows<Iter<'_, K, V>>) -> Result<S::Ok, S::Error> { s.collect_seq(rows.0) }
impl<K: Serialize, V: Serialize> Serialize for L1Map<K, V> {
    #[inline]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let it = match self { Self::Small(d) => Iter::Small(d.iter()), Self::Large(t) => Iter::Large(t.iter()) };
        collect(s, Rows(it))
    }
}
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
    #[inline]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { self.0.serialize(s) }
}
/// Derived integer newtypes: their writers are separate functions.
#[derive(Serialize, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct N64(pub u64);
#[derive(Serialize)]
pub struct OraclePxs { pub pxs2: Vec<[[u64; 4]; 3]> }
#[derive(Serialize, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "camelCase")]
pub enum SpecialRefOracleKey { UsdtUsdcPx, NativePx }
#[derive(Serialize, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum OracleKind { Spot, Mark, ExternalPerp }
/// A deque behind an own writer.
pub struct QIter<T>(pub VecDeque<T>);
impl<T: Serialize> Serialize for QIter<T> {
    #[inline]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.collect_seq(self.0.iter()) }
}
/// Further integer newtypes: number writers with several users in one module stay separate functions.
#[derive(Serialize, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct M64(pub u64);
/// Thirty-two single bytes, written as a tuple.
pub type Bytes32 = [u8; 32];
