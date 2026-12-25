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
struct Named(&'static str, Vec<Pair>);
impl Serialize for Named {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_newtype_struct(self.0, &self.1)
    }
}
#[repr(align(32))]
struct Block([u8; 32]);
fn main() {
    black_box(fallible::<Template> as fn(_, _) -> _);
    black_box(fallible::<PricedTemplateInstance> as fn(_, _) -> _);
    black_box(fallible::<TemplateInstance> as fn(_, _) -> _);
    black_box(fallible::<OutcomeSettlement> as fn(_, _) -> _);
    black_box(fallible::<RegisterTokensAndQuestion> as fn(_, _) -> _);
    black_box(fallible::<Sides> as fn(_, _) -> _);
    black_box(fallible::<Named> as fn(_, _) -> _);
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
use std::collections::BTreeMap;

#[derive(Serialize, Ord, PartialOrd, Eq, PartialEq)]
struct Keyword(String);

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct TemplateInstance {
    id: Text,
    keyword_to_value: UnvalidatedCollection<L1Map<Keyword, Text>>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct PricedTemplateInstance {
    id: Text,
    keyword_to_value: UnvalidatedCollection<L1Map<Keyword, Text>>,
    deployer_fee_scale: Text,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase", rename_all_fields = "camelCase")]
enum UnvalidatedTemplateRole {
    StandaloneOutcome { side_names: SideMap },
    Question,
    QuestionOutcome { parent: Text },
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
enum HintKind {
    DateTime, Date, String, ShortString, HlPerp, UInt, UDecimal,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Template {
    id: Text,
    role: UnvalidatedTemplateRole,
    name_and_description: Pair,
    keyword_to_hint: UnvalidatedCollection<L1Map<Keyword, HintKind>>,
}
use std::collections::VecDeque;
pub enum L1Map<K, V> {
    Ring(VecDeque<(K, V)>),
    Tree(BTreeMap<K, V>),
}

/// One of two iterators over the same items.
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
    #[inline]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_seq(self.iter())
    }
}
