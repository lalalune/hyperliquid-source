#![forbid(unsafe_code)]
//! Independently authored: MessagePack (rmp-serde) serialization of a risk question-book Question.
use serde::Serialize;
use std::hint::black_box;

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

pub mod book {
    #[derive(serde::Serialize, PartialEq, Eq, Ord, PartialOrd)]
    pub struct Outcome(pub u64);
    #[derive(serde::Serialize, PartialEq, Eq, Ord, PartialOrd)]
    pub struct Settled(pub u64);
    use serde::Serialize;
    use std::collections::BTreeSet;

    #[derive(Serialize, Default)]
    pub struct QuestionSpec {
        #[serde(rename = "N")]
        pub name: String,
        #[serde(rename = "D")]
        pub description: String,
        #[serde(rename = "u")]
        pub fallback: std::cell::Cell<u64>,
        #[serde(rename = "o")]
        pub outcomes: BTreeSet<Settled>,
    }

    #[derive(Serialize, Default)]
    pub struct Question {
        #[serde(rename = "N")]
        pub name: String,
        #[serde(rename = "D")]
        pub description: String,
        #[serde(rename = "u")]
        pub fallback: std::cell::Cell<u64>,
        #[serde(rename = "o")]
        pub outcomes: BTreeSet<Outcome>,
        #[serde(rename = "so")]
        pub settled: BTreeSet<Settled>,
    }

    #[derive(Serialize, Default)]
    pub struct TaggedName {
        #[serde(rename = "t")]
        pub tag: std::cell::Cell<u64>,
        #[serde(rename = "n")]
        pub name: String,
    }
}
use book::{Question, QuestionSpec, TaggedName};

fn main() {
    black_box(rmp_serde::to_vec(&EmptyMap).unwrap());
    EmptyMap
        .serialize(&mut rmp_serde::Serializer::new(Vec::new()))
        .unwrap();
    let mut t = std::collections::BTreeMap::new();
    t.insert(1u64, TaggedName::default());
    let _ = black_box(rmp_serde::to_vec(black_box(&t)));
    let mut m = std::collections::BTreeMap::new();
    m.insert(1u64, QuestionSpec::default());
    let _ = black_box(rmp_serde::to_vec(black_box(&m)));
    let mut q = std::collections::BTreeMap::new();
    q.insert(1u64, Question::default());
    let _ = black_box(rmp_serde::to_vec(black_box(&q)));
    let _ = black_box(rmp_serde::to_vec(black_box(&Question::default())));
    let _ = black_box(rmp_serde::to_vec_named(black_box(&Question::default())));
    let _ = black_box(rmp_serde::to_vec(black_box(&QuestionSpec::default())));
    let _ = black_box(rmp_serde::to_vec_named(black_box(&QuestionSpec::default())));
    let _ = black_box(rmp_serde::to_vec(black_box(&TaggedName::default())));
    let _ = black_box(rmp_serde::to_vec_named(black_box(&TaggedName::default())));
}

// Keep the unknown-length path in use outside the set serializers.
struct EmptyMap;

impl Serialize for EmptyMap {
    #[inline(never)]
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeMap;
        s.serialize_map(None)?.end()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use book::{Outcome, Settled};

    fn writers<T: Serialize>(set: &T, expected: &[u8]) {
        assert_eq!(rmp_serde::to_vec(set).unwrap(), expected);
        let mut buf = rmp_serde::Serializer::new(Vec::new());
        set.serialize(&mut buf).unwrap();
        assert_eq!(buf.into_inner(), expected);
    }

    #[test]
    fn ordered_unsigned_sequences() {
        let mut q = Question::default();
        writers(&q.outcomes, &[0x90]);
        for k in [u64::MAX, 128, 127, 128, 0] {
            q.outcomes.insert(Outcome(k));
            q.settled.insert(Settled(k));
        }
        let bytes = [
            0x94, 0, 127, 0xcc, 128, 0xcf, 255, 255, 255, 255, 255, 255, 255, 255,
        ];
        writers(&q.outcomes, &bytes);
        writers(&q.settled, &bytes);
    }

    #[test]
    fn array_length_boundary() {
        let mut q = QuestionSpec::default();
        let mut expected = vec![0x9f];
        for i in 0..15 {
            q.outcomes.insert(Settled(i));
            expected.push(i as u8);
        }
        writers(&q.outcomes, &expected);
        q.outcomes.insert(Settled(15));
        let mut longer = vec![0xdc, 0, 16];
        longer.extend(0..16);
        writers(&q.outcomes, &longer);
    }

    #[test]
    fn distinct_fields() {
        let mut q = Question::default();
        q.outcomes.insert(Outcome(2));
        q.settled.insert(Settled(3));
        writers(&q, &[0x95, 0xa0, 0xa0, 0, 0x91, 2, 0x91, 3]);
        assert!(rmp_serde::to_vec_named(&q)
            .unwrap()
            .ends_with(&[0xa1, b'o', 0x91, 2, 0xa2, b's', b'o', 0x91, 3]));
    }
}
