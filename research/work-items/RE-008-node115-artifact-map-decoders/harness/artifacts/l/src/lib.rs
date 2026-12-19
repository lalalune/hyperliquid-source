#![forbid(unsafe_code)]
#![allow(dead_code)]
#![recursion_limit = "512"]
use serde::de::{self, Deserialize, Deserializer, MapAccess, SeqAccess, Visitor};
use serde::Deserialize as De;
use std::collections::{BTreeMap, VecDeque};
use std::fmt;
use std::marker::PhantomData;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct H160(pub [u8; 20]);
impl std::hash::Hash for H160 { fn hash<H: std::hash::Hasher>(&self, h: &mut H) { h.write(&self.0) } }
/// A 16-byte identifier.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct H128(pub [u8; 16]);
impl std::hash::Hash for H128 { fn hash<H: std::hash::Hasher>(&self, h: &mut H) { h.write(&self.0) } }
impl<'de> Deserialize<'de> for H128 {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let mut bytes = [0; 16];
        d.deserialize_str(HexBytes { len: ExpectedLen::Exact(&mut bytes) })?;
        Ok(H128(bytes))
    }
}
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
/// A 20-byte account address.
#[derive(De, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Address(pub H160);
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Hash32(pub [u8; 32]);
impl<'de> Deserialize<'de> for Hash32 {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let mut bytes = [0; 32];
        d.deserialize_str(HexBytes { len: ExpectedLen::Exact(&mut bytes) })?;
        Ok(Hash32(bytes))
    }
}

/// `base/src/l1_map`: sorted ring up to 64 rows, tree above that.
enum Store<K, V> { Small(VecDeque<(K, V)>), Large(BTreeMap<K, V>) }
pub struct L1Map<K, V> { store: Store<K, V> }

impl<K, V> Default for L1Map<K, V> { fn default() -> Self { Self { store: Store::Small(VecDeque::new()) } } }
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
            Self { store: Store::Large(rows.into_iter().collect()) }
        } else {
            let mut ring = VecDeque::from(rows);
            ring.shrink_to_fit();
            Self { store: Store::Small(ring) }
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
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str("a map or a sequence of tuples") }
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


/// A 32-byte state, block or binary hash.
#[derive(De, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)] pub struct Hash(pub Hash32);

/// What a visor binary is identified by.
#[derive(De)] pub struct VisorMetadata { pub bh: Hash32 }
/// Programs a validator's owner publishes next to the node.
#[derive(De, Clone, Copy)] #[serde(rename_all = "kebab-case")] pub enum PublisherBinary { BridgeVoter, ReferenceOraclePublisher, OutcomeVoter, Visor }
#[derive(De)] pub struct PublisherBinaryMetadata { pub n: PublisherBinary, pub bh: Hash32 }
#[derive(De)] pub struct NodeMetadata { pub hv: u64, pub bh: Hash32 }
#[derive(De)] pub struct HotfixArgs { pub i: u64, pub sh: u64, pub eh: u64, pub rc: Hash32, pub sl: Hash, pub el: Hash, #[serde(default)] pub nf: Option<usize> }
#[derive(De)] pub struct HotfixMetadata { pub hv: u64, pub bh: Hash32, pub ha: HotfixArgs }
/// Votes of the validators and the thresholds a node release is adopted with.
#[derive(De)] pub struct NodeArtifact { pub vts: L1Map<Address, Address>, pub hf: f64, pub oqf: Option<f64> }
#[derive(De)] pub enum IndexedArtifactContentSerde {
    NodeMetadata(NodeMetadata), VisorMetadata(VisorMetadata), HotfixMetadata(HotfixMetadata), NodeArtifact(NodeArtifact), PublisherBinaryMetadata(PublisherBinaryMetadata),
}
#[derive(De)] pub struct IndexedArtifactSerde { pub hyperliquid_index: u64, pub c: IndexedArtifactContentSerde }

#[inline(never)]
fn use_it<T: serde::de::DeserializeOwned>(v: &serde_json::Value) { std::hint::black_box(serde_json::from_value::<T>(v.clone()).ok()); }
pub fn exercise_all(b: &[u8]) {
    let v: serde_json::Value = serde_json::from_slice(b).unwrap();
    use_it::<IndexedArtifactSerde>(&v);
}

macro_rules! r10 { ($e:expr) => {{ $e;$e;$e;$e;$e;$e;$e;$e;$e;$e; }} }
macro_rules! r1k { ($e:expr) => { { r10!({ r10!({ r10!($e); }); }); } } }
pub mod fill0 { /// Build device: a large non-generic unit for codegen-unit placement.
 pub fn fill(x: u64) { r1k!(std::hint::black_box(x)); r1k!(std::hint::black_box(x)); r10!(std::hint::black_box(x)); r10!(std::hint::black_box(x)); r10!(std::hint::black_box(x)); r10!(std::hint::black_box(x)); r10!(std::hint::black_box(x)); } }
pub mod fill1 { /// Build device: a large non-generic unit for codegen-unit placement.
 pub fn fill(x: u64) { r1k!(std::hint::black_box(x)); r1k!(std::hint::black_box(x)); r10!(std::hint::black_box(x)); r10!(std::hint::black_box(x)); r10!(std::hint::black_box(x)); r10!(std::hint::black_box(x)); r10!(std::hint::black_box(x)); } }
pub mod fill2 { /// Build device: a large non-generic unit for codegen-unit placement.
 pub fn fill(x: u64) { r1k!(std::hint::black_box(x)); r1k!(std::hint::black_box(x)); r10!(std::hint::black_box(x)); r10!(std::hint::black_box(x)); r10!(std::hint::black_box(x)); r10!(std::hint::black_box(x)); r10!(std::hint::black_box(x)); } }
pub mod fill3 { /// Build device: a large non-generic unit for codegen-unit placement.
 pub fn fill(x: u64) { r1k!(std::hint::black_box(x)); r1k!(std::hint::black_box(x)); r10!(std::hint::black_box(x)); r10!(std::hint::black_box(x)); r10!(std::hint::black_box(x)); r10!(std::hint::black_box(x)); r10!(std::hint::black_box(x)); } }
pub mod fill4 { /// Build device: a large non-generic unit for codegen-unit placement.
 pub fn fill(x: u64) { r1k!(std::hint::black_box(x)); r1k!(std::hint::black_box(x)); r10!(std::hint::black_box(x)); r10!(std::hint::black_box(x)); r10!(std::hint::black_box(x)); r10!(std::hint::black_box(x)); r10!(std::hint::black_box(x)); } }
pub mod fill5 { /// Build device: a large non-generic unit for codegen-unit placement.
 pub fn fill(x: u64) { r1k!(std::hint::black_box(x)); r1k!(std::hint::black_box(x)); r10!(std::hint::black_box(x)); r10!(std::hint::black_box(x)); r10!(std::hint::black_box(x)); r10!(std::hint::black_box(x)); r10!(std::hint::black_box(x)); } }
pub mod fill6 { /// Build device: a large non-generic unit for codegen-unit placement.
 pub fn fill(x: u64) { r1k!(std::hint::black_box(x)); r1k!(std::hint::black_box(x)); r10!(std::hint::black_box(x)); r10!(std::hint::black_box(x)); r10!(std::hint::black_box(x)); r10!(std::hint::black_box(x)); r10!(std::hint::black_box(x)); } }
pub mod fill7 { /// Build device: a large non-generic unit for codegen-unit placement.
 pub fn fill(x: u64) { r1k!(std::hint::black_box(x)); r1k!(std::hint::black_box(x)); r10!(std::hint::black_box(x)); r10!(std::hint::black_box(x)); r10!(std::hint::black_box(x)); r10!(std::hint::black_box(x)); r10!(std::hint::black_box(x)); } }
pub mod fill8 { /// Build device: a large non-generic unit for codegen-unit placement.
 pub fn fill(x: u64) { r1k!(std::hint::black_box(x)); r1k!(std::hint::black_box(x)); r10!(std::hint::black_box(x)); r10!(std::hint::black_box(x)); r10!(std::hint::black_box(x)); r10!(std::hint::black_box(x)); r10!(std::hint::black_box(x)); } }
pub mod fill9 { /// Build device: a large non-generic unit for codegen-unit placement.
 pub fn fill(x: u64) { r1k!(std::hint::black_box(x)); r1k!(std::hint::black_box(x)); r10!(std::hint::black_box(x)); r10!(std::hint::black_box(x)); r10!(std::hint::black_box(x)); r10!(std::hint::black_box(x)); r10!(std::hint::black_box(x)); } }
pub mod fill10 { /// Build device: a large non-generic unit for codegen-unit placement.
 pub fn fill(x: u64) { r1k!(std::hint::black_box(x)); r1k!(std::hint::black_box(x)); r10!(std::hint::black_box(x)); r10!(std::hint::black_box(x)); r10!(std::hint::black_box(x)); r10!(std::hint::black_box(x)); r10!(std::hint::black_box(x)); } }
pub mod fill11 { /// Build device: a large non-generic unit for codegen-unit placement.
 pub fn fill(x: u64) { r1k!(std::hint::black_box(x)); r1k!(std::hint::black_box(x)); r10!(std::hint::black_box(x)); r10!(std::hint::black_box(x)); r10!(std::hint::black_box(x)); r10!(std::hint::black_box(x)); r10!(std::hint::black_box(x)); } }
pub mod fill12 { /// Build device: a large non-generic unit for codegen-unit placement.
 pub fn fill(x: u64) { r1k!(std::hint::black_box(x)); r1k!(std::hint::black_box(x)); r10!(std::hint::black_box(x)); r10!(std::hint::black_box(x)); r10!(std::hint::black_box(x)); r10!(std::hint::black_box(x)); r10!(std::hint::black_box(x)); } }
pub mod fill13 { /// Build device: a large non-generic unit for codegen-unit placement.
 pub fn fill(x: u64) { r1k!(std::hint::black_box(x)); r1k!(std::hint::black_box(x)); r10!(std::hint::black_box(x)); r10!(std::hint::black_box(x)); r10!(std::hint::black_box(x)); r10!(std::hint::black_box(x)); r10!(std::hint::black_box(x)); } }
pub mod fill14 { /// Build device: a large non-generic unit for codegen-unit placement.
 pub fn fill(x: u64) { r1k!(std::hint::black_box(x)); r1k!(std::hint::black_box(x)); r10!(std::hint::black_box(x)); r10!(std::hint::black_box(x)); r10!(std::hint::black_box(x)); r10!(std::hint::black_box(x)); r10!(std::hint::black_box(x)); } }
