#![forbid(unsafe_code)]
//! Independently authored: pretty JSON serialize_entry of a list of (id, question spec) pairs.
//! Build devices (not claims about the node) are marked as such below.
use serde::ser::{SerializeMap, SerializeTuple};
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

/// The id newtype: serialized first, stored last in the element.
#[derive(Serialize, Default)]
pub struct Qid(pub u64);

/// One list element, written as the JSON pair [id, spec]. The 8-byte word between spec and id
/// is not read by any of the four serializers; its meaning is unknown.
#[derive(Default)]
pub struct QEntry<T> {
    pub spec: T,
    pub unread: u64,
    pub id: Qid,
}

impl<T: Serialize> Serialize for QEntry<T> {
    #[inline]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut t = s.serialize_tuple(2)?;
        t.serialize_element(&self.id)?;
        t.serialize_element(&self.spec)?;
        t.end()
    }
}

/// The compared instances: SerializeMap::serialize_entry::<str, Vec<QEntry<T>>> (node 0x4649b80,
/// 0x466e1a0, 0x464fb00, 0x465cac0).
pub fn entry<T: Serialize>(m: &mut PrettyMap<'static>, k: &str, v: &Vec<QEntry<T>>) -> Result<(), serde_json::Error> {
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
    black_box(entry::<QuestionSpec> as fn(&mut PrettyMap<'static>, &str, &Vec<QEntry<QuestionSpec>>) -> _);
    black_box(entry::<Question> as fn(&mut PrettyMap<'static>, &str, &Vec<QEntry<Question>>) -> _);
    black_box(entry::<OutcomeSpec> as fn(&mut PrettyMap<'static>, &str, &Vec<QEntry<OutcomeSpec>>) -> _);
    black_box(entry::<OutcomeEntry> as fn(&mut PrettyMap<'static>, &str, &Vec<QEntry<OutcomeEntry>>) -> _);
    black_box(collect as fn(&mut Pretty<'static>, &std::net::Ipv4Addr) -> _);
    black_box(compact_u64 as fn(&mut serde_json::Serializer<&'static mut Vec<u8>>, u64) -> _);
}
