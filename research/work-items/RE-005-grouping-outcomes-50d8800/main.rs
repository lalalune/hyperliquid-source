use serde::{Serialize, Serializer};
use std::hint::black_box;
#[global_allocator]
static HEAP: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[derive(Serialize)]
struct UnvalidatedCollection<T>(T);
#[derive(Serialize)]
struct Pair(String, String);
#[derive(Serialize)]
struct Index(u64);
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RegisterTokensAndQuestion {
    quote_token: Index,
    question_name_and_description: Pair,
    fallback_name_and_description: Pair,
    named_outcomes: UnvalidatedCollection<Vec<Pair>>,
}
#[repr(align(32))]
struct Block([u8; 32]);
fn main() {
    black_box(fallible::<OutcomeArgs> as fn(_, _) -> _);
    black_box(fallible::<SettleQuestion2> as fn(_, _) -> _);
    black_box(fallible::<Grouping> as fn(_, _) -> _);
    black_box(fallible::<Sides> as fn(_, _) -> _);
    let mut words: Vec<u64> = black_box(Vec::new());
    words.reserve(black_box(10));
    black_box(words);
    let mut z: Vec<()> = black_box(Vec::new());
    z.reserve(black_box(12));
    black_box(z);
    let mut large: Vec<[u8; 1025]> = black_box(Vec::new());
    large.reserve(black_box(2));
    black_box(large);
    let mut blocks: Vec<Block> = black_box(Vec::new());
    blocks.reserve(black_box(2));
    black_box(blocks);
}
#[derive(Serialize)]
struct SideMap([Text; 2]);
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct OutcomeSettlement {
    outcome: Index,
    settle_fraction: Text,
    details: Text,
    name_and_description: Pair,
    side_names: SideMap,
}
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct OutcomeArgs {
    quote_token: Index,
    name_and_description: Pair,
    side_names: SideMap,
}
fn fallible<T: Serialize>(x: &T, s: &mut rmp_serde::Serializer<&mut rmp_serde::encode::FallibleWriter>) -> Result<(),rmp_serde::encode::Error> {
    x.serialize(s)
}
struct Sides(&'static str, [Text; 2]);
impl Serialize for Sides {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_newtype_struct(self.0, &self.1)
    }
}

#[derive(Serialize)]
struct Text(String);
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SettleQuestion2 {
    question: Index,
    outcome_settlements: UnvalidatedCollection<std::collections::BTreeSet<OutcomeSettlement>>,
    name_and_description: Pair,
}
#[derive(Serialize)]
#[derive(Clone, Copy)]
struct PriorityRate(u32);
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
#[derive(Clone, Copy)]
enum GroupingSerde {
    Na,
    NormalTpsl,
    PositionTpsl,
    P(PriorityRate),
}
enum Grouping {
    Na,
    NormalTpsl,
    PositionTpsl,
    P(PriorityRate),
}
impl Serialize for Grouping {
    fn serialize<S: Serializer>(&self, s:S) -> Result<S::Ok, S::Error> {
        let group=match *self {
            Self::Na => GroupingSerde::Na,
            Self::NormalTpsl => GroupingSerde::NormalTpsl,
            Self::PositionTpsl => GroupingSerde::PositionTpsl,
            Self::P(p) => GroupingSerde::P(p),
        };
        group.serialize(s)
    }
}
