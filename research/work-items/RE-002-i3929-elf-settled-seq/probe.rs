#![allow(non_snake_case)]
use serde::de::{self, Deserialize, Deserializer, SeqAccess, Visitor};
use serde::Deserialize as De;
use std::{fmt, marker::PhantomData, collections::BTreeSet, hash::{Hash, BuildHasher}};
use indexmap::IndexMap;
fn cautious<T>(hint: Option<usize>) -> usize {
    std::cmp::min(hint.unwrap_or(0), (1024 * 1024) / std::mem::size_of::<T>())
}
#[derive(De)] pub struct User([u8; 20]);
type Token=u64;
type Outcome=usize;
#[derive(De, PartialOrd, Ord, PartialEq, Eq, Hash)] pub struct SettledOutcome(usize);
mod votes { pub type SideMap<T> = [T;2]; }
/// An insertion-ordered map stored as a sequence of pairs; a repeated key is an error.
pub struct SeqMap<K, V, S = std::hash::RandomState>(pub IndexMap<K, V, S>);
impl<K, V, S: Default> Default for SeqMap<K, V, S> { fn default() -> Self { SeqMap(IndexMap::with_hasher(S::default())) } }
/// The variant for small integer keys.
pub type FastSeqMap<K, V> = SeqMap<K, V, rustc_hash::FxBuildHasher>;
impl<'de, K: Deserialize<'de> + Eq + Hash, V: Deserialize<'de>, S: Default + BuildHasher> Deserialize<'de> for SeqMap<K, V, S> {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct Pairs<K, V, S>(PhantomData<(K, V, S)>);
        impl<'de, K: Deserialize<'de> + Eq + Hash, V: Deserialize<'de>, S: Default + BuildHasher> Visitor<'de> for Pairs<K, V, S> {
            type Value = SeqMap<K, V, S>;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { write!(f, "a sequenced map") }
            fn visit_seq<A: SeqAccess<'de>>(self, mut a: A) -> Result<SeqMap<K, V, S>, A::Error> {
                let mut map = IndexMap::with_capacity_and_hasher(cautious::<(K, V)>(a.size_hint()), S::default());
                while let Some((k, v)) = a.next_element()? {
                    if map.insert(k, v).is_some() { return Err(de::Error::custom("duplicate key".to_string())); }
                }
                Ok(SeqMap(map))
            }
        }
        d.deserialize_seq(Pairs(PhantomData))
    }
}
#[derive(De)] pub struct OutcomeSideSpec { pub t: Token, pub n: String }
#[derive(De)] pub struct OutcomeSpec { pub s: votes::SideMap<OutcomeSideSpec>, pub n: String, #[serde(default)] pub d: String, #[serde(default)] pub D: Option<User>, #[serde(default)] pub f: f64 }
#[derive(De)] pub struct SettledOutcomeSpec { pub o: OutcomeSpec, pub f: f64, pub d: String }
#[derive(De)] pub struct QuestionSpec { pub N: String, pub D: String, pub u: Outcome, pub o: BTreeSet<Outcome>, #[serde(default)] pub so: BTreeSet<SettledOutcome> }
const _: () = assert!(std::mem::size_of::<QuestionSpec>() == 104);
const _: () = assert!(std::mem::size_of::<SettledOutcomeSpec>() == 176);
pub fn exercise_all(b: &[u8]) {
    let s=std::str::from_utf8(b).unwrap_or("");
    let _=std::hint::black_box(serde_json::from_str::<SeqMap<usize, QuestionSpec>>(s));
    let _=std::hint::black_box(serde_json::from_str::<SeqMap<SettledOutcome, SettledOutcomeSpec>>(s));
}
