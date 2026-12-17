#![forbid(unsafe_code)]
//! RE-007. Model the o and so sets of the question book in node #115.
//! The two names distinguish serializer instances. Both keys have u64 layout.
use serde::{ser::SerializeMap, Serialize, Serializer};
use std::collections::BTreeSet;
use std::hint::black_box;

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

type Map<'a> = serde_json::ser::Compound<'a, &'a mut Vec<u8>, serde_json::ser::PrettyFormatter<'a>>;
type Pretty<'a> = serde_json::Serializer<&'a mut Vec<u8>, serde_json::ser::PrettyFormatter<'a>>;

#[derive(Serialize, Ord, PartialOrd, Eq, PartialEq)]
pub struct OutcomeId(u64);
#[derive(Serialize, Ord, PartialOrd, Eq, PartialEq)]
pub struct SettledId(u64);

#[derive(Serialize, Default)]
pub struct QuestionSpec {
    #[serde(rename = "N")]
    pub name: String,
    #[serde(rename = "D")]
    pub description: String,
    #[serde(rename = "u")]
    pub fallback: u64,
    #[serde(rename = "o")]
    pub outcomes: BTreeSet<SettledId>,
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
    pub outcomes: BTreeSet<OutcomeId>,
    #[serde(rename = "so")]
    pub settled: BTreeSet<SettledId>,
}

// Build devices keep serialize_key and the itoa writer shared across callers.
fn entry<T: Serialize>(m: &mut Map<'static>, k: &str, v: &T) -> Result<(), serde_json::Error> {
    m.serialize_entry(k, v)
}
fn collect(s: &mut Pretty<'static>, v: &std::net::Ipv4Addr) -> Result<(), serde_json::Error> {
    s.collect_str(v)
}
fn compact(
    s: &mut serde_json::Serializer<&'static mut Vec<u8>>,
    v: u64,
) -> Result<(), serde_json::Error> {
    s.serialize_u64(v)
}
fn main() {
    black_box(collect as fn(&mut Pretty<'static>, &std::net::Ipv4Addr) -> _);
    black_box(compact as fn(&mut serde_json::Serializer<&'static mut Vec<u8>>, u64) -> _);
    macro_rules! keep {
        ($t:ty) => {
            black_box(entry::<$t> as fn(&mut Map<'static>, &str, &$t) -> _);
        };
    }
    black_box(
        Question::serialize::<&'static mut Pretty<'static>>
            as fn(&Question, &'static mut Pretty<'static>) -> _,
    );
    black_box(
        QuestionSpec::serialize::<&'static mut Pretty<'static>>
            as fn(&QuestionSpec, &'static mut Pretty<'static>) -> _,
    );
    keep!(u64);
    keep!(String);
    keep!(Vec<u64>);
    keep!(Vec<String>);
    keep!(bool);
    keep!(Option<u64>);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn question_keys_are_integer_sequences() {
        let mut q = Question::default();
        q.outcomes
            .extend([OutcomeId(u64::MAX), OutcomeId(0), OutcomeId(0)]);
        q.settled.insert(SettledId(7));
        assert_eq!(
            serde_json::to_string_pretty(&q).unwrap(),
            r#"{
  "N": "",
  "D": "",
  "u": 0,
  "o": [
    0,
    18446744073709551615
  ],
  "so": [
    7
  ]
}"#
        );
    }

    #[test]
    fn spec_empty_and_singleton() {
        let mut spec = QuestionSpec::default();
        assert!(serde_json::to_string_pretty(&spec)
            .unwrap()
            .ends_with("\"o\": []\n}"));
        spec.outcomes.insert(SettledId(1));
        assert!(serde_json::to_string_pretty(&spec)
            .unwrap()
            .ends_with("\"o\": [\n    1\n  ]\n}"));
    }
}
