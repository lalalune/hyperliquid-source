#![forbid(unsafe_code)]
//! Independently authored: pretty JSON serialization of the risk SettledOutcomeHistory and of
//! three other (key, record) pair lists of the question book.
//! Build devices (not claims about the node) are marked as such below.
use serde::ser::SerializeMap;
use serde::{Serialize, Serializer};
use std::collections::BTreeSet;
use std::hint::black_box;

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

type PrettyMap<'a> = serde_json::ser::Compound<'a, &'a mut Vec<u8>, serde_json::ser::PrettyFormatter<'a>>;
type Pretty<'a> = serde_json::Serializer<&'a mut Vec<u8>, serde_json::ser::PrettyFormatter<'a>>;

/// Same 4-key layout as the QuestionSpec of RE-007-node115-risk-question-json (0x3c03c10).
#[derive(Serialize, Default)]
pub struct QuestionSpec {
    #[serde(rename = "N")]
    pub name: String,
    #[serde(rename = "D")]
    pub description: String,
    #[serde(rename = "u")]
    pub fallback: u64,
    #[serde(rename = "o")]
    pub outcomes: BTreeSet<(u64, u64)>,
}

/// Same 5-key layout as the Question of RE-007-node115-risk-question-json (0x3c0c1e0).
#[derive(Serialize, Default)]
pub struct Question {
    #[serde(rename = "N")]
    pub name: String,
    #[serde(rename = "D")]
    pub description: String,
    #[serde(rename = "u")]
    pub fallback: u64,
    #[serde(rename = "o")]
    pub outcomes: BTreeSet<u64>,
    #[serde(rename = "so")]
    pub settled: BTreeSet<(u64, u64)>,
}

#[derive(Serialize, Default)]
pub struct TaggedName {
    #[serde(rename = "t")]
    pub tag: std::cell::Cell<u64>,
    #[serde(rename = "n")]
    pub name: String,
}

#[derive(Serialize, Default)]
pub struct SideMap(pub [TaggedName; 2]);

#[derive(Serialize, Default)]
pub struct OutcomeDeployer(pub [u8; 20]);

/// Same 5-key layout as the OutcomeSpec of RE-007-node115-risk-question-json (0x3c050b0).
#[derive(Serialize, Default)]
pub struct OutcomeSpec {
    #[serde(rename = "s")]
    pub sides: SideMap,
    #[serde(rename = "n")]
    pub name: String,
    #[serde(rename = "d")]
    pub description: String,
    #[serde(rename = "D")]
    pub deployer: Option<OutcomeDeployer>,
    #[serde(rename = "f")]
    pub fee: f64,
}

/// 3-key struct serialized by 0x3c033f0 (o = OutcomeSpec +0x0, d = String +0x90, f = f64 +0xa8).
#[derive(Serialize, Default)]
pub struct OutcomeEntry {
    #[serde(rename = "o")]
    pub spec: OutcomeSpec,
    #[serde(rename = "f")]
    pub fee: f64,
    #[serde(rename = "d")]
    pub description: String,
}

/// Same field order as an indexmap 2.x Bucket { hash, key, value }; rustc places value first.
#[derive(Default)]
pub struct Bucket<T, K = Qid> {
    pub hash: usize,
    pub key: K,
    pub value: T,
}

impl<T: Serialize, K: Serialize> Serialize for Bucket<T, K> {
    #[inline]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeTuple;
        let mut t = s.serialize_tuple(2)?;
        t.serialize_element(&self.key)?;
        t.serialize_element(&self.value)?;
        t.end()
    }
}

/// 0x48-byte map: entries Vec at +0x0 (the only part the serializers read), then 0x30 bytes
/// of index table and hasher state (IndexMap<K, V, RandomState> has this size).
#[derive(Default)]
pub struct PairMap<T, K = Qid> {
    pub entries: Vec<Bucket<T, K>>,
    pub table: [usize; 4],
    pub hasher: std::collections::hash_map::RandomState,
}

impl<T: Serialize, K: Serialize> Serialize for PairMap<T, K> {
    #[inline]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_seq(&self.entries)
    }
}

/// u64 newtype used for map keys and for sotq values (a derived newtype, not a plain u64: see
/// negative c in the packet).
#[derive(Serialize, Default)]
pub struct Qid(pub u64);

/// A second u64 newtype: keys of the u64 -> u64 pair list at 0x4648350 (a field of the
/// question/outcome book serializer 0x3c0b390), a monomorph distinct from sotq with identical code.
pub mod values {
    /// Defined in its own module (own codegen unit), so its inlined u64 write calls that unit's
    /// copy of itoa's writer, as 0x4648350 calls a second copy (0x4301950) for its keys.
    #[derive(serde::Serialize, Default)]
    pub struct Qv(pub u64);

    /// Build device: as compact_u64, for this module's codegen unit.
    pub fn compact_u64(s: &mut serde_json::Serializer<&'static mut Vec<u8>>, v: u64) -> Result<(), serde_json::Error> {
        serde::Serializer::serialize_u64(s, v)
    }
}
pub use values::Qv;

/// SettledOutcomeHistory (RE-001-node115-settled-outcome-history-text): five fields, keys sots/sotq/sqts/sqp/sqpq.
#[derive(Serialize, Default)]
pub struct SettledOutcomeHistory {
    pub sots: PairMap<OutcomeEntry>,
    pub sotq: PairMap<Qid>,
    pub sqts: PairMap<QuestionSpec>,
    pub sqp: std::collections::VecDeque<u64>,
    pub sqpq: std::collections::VecDeque<Qid>,
}

/// One-field struct of the question/outcome book (0x4491020, reached through the key-folded
/// serialize_field 0x3d2d0e0 of 0x3c0b390). Its single key is ntt; the field type is unknown: the
/// target serializes it through 0x465f2b0 (an enum over ring-buffer storage of 0x98-byte elements).
/// VecDeque<OutcomeSpec> is a stand-in whose serialize_entry is likewise not inlined.
#[derive(Serialize, Default)]
pub struct Ntt {
    #[serde(rename = "ntt")]
    pub ntt: std::collections::VecDeque<OutcomeSpec>,
}

/// Pair lists of Question and OutcomeSpec records outside SettledOutcomeHistory (node 0x466e1a0, 0x464fb00).
pub fn entry<T: Serialize, K: Serialize>(m: &mut PrettyMap<'static>, k: &str, v: &PairMap<T, K>) -> Result<(), serde_json::Error> {
    m.serialize_entry(k, v)
}

/// Build device: a second format_escaped_str_contents caller keeps serialize_key<str> out of line.
pub fn collect(s: &mut Pretty<'static>, v: &std::net::Ipv4Addr) -> Result<(), serde_json::Error> {
    s.collect_str(v)
}

/// Build device: a CompactFormatter serialize_u64 gives itoa's u64 write a second caller, so the
/// Qid serializer stays small enough for ThinLTO to import and inline it into the entry.
pub fn compact_u64(s: &mut serde_json::Serializer<&'static mut Vec<u8>>, v: u64) -> Result<(), serde_json::Error> {
    s.serialize_u64(v)
}

fn main() {
    black_box(<SettledOutcomeHistory as Serialize>::serialize::<&'static mut Pretty<'static>> as fn(&SettledOutcomeHistory, &'static mut Pretty<'static>) -> Result<(), serde_json::Error>);
    black_box(entry::<Question, _> as fn(&mut PrettyMap<'static>, &str, &PairMap<Question>) -> _);
    black_box(entry::<OutcomeSpec, _> as fn(&mut PrettyMap<'static>, &str, &PairMap<OutcomeSpec>) -> _);
    black_box(values::compact_u64 as fn(&mut serde_json::Serializer<&'static mut Vec<u8>>, u64) -> _);
    black_box(entry::<Qid, Qv> as fn(&mut PrettyMap<'static>, &str, &PairMap<Qid, Qv>) -> _);
    black_box(<Ntt as Serialize>::serialize::<&'static mut Pretty<'static>> as fn(&Ntt, &'static mut Pretty<'static>) -> Result<(), serde_json::Error>);
    black_box(collect as fn(&mut Pretty<'static>, &std::net::Ipv4Addr) -> _);
    black_box(compact_u64 as fn(&mut serde_json::Serializer<&'static mut Vec<u8>>, u64) -> _);
}
