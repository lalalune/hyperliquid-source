#![forbid(unsafe_code)]
use serde::{Serialize, Serializer};
use std::hint::black_box;

#[path = "../../../src/node115-risk-set-rmp/src/main.rs"]
#[allow(dead_code)]
mod questions;
use questions::book::{Question, QuestionSpec, TaggedName};
fn writers<T: Serialize + Default>() {
    let v = T::default();
    let _ = black_box(rmp_serde::to_vec(black_box(&v)));
    let _ = black_box(rmp_serde::to_vec_named(black_box(&v)));
    let mut m = std::collections::BTreeMap::new();
    m.insert(1u64, v);
    let _ = black_box(rmp_serde::to_vec(black_box(&m)));
}
/// Same field order as an indexmap 2.x Bucket { hash, key, value }; the value offset depends on T.
#[derive(Default)]
pub struct Bucket<T, K = u64> {
    pub hash: usize,
    pub key: K,
    pub value: T,
}

/// 0x48-byte map: entries Vec at +0x0 (the only part the serializers read), then 0x30 bytes
/// of index table and hasher state (IndexMap<K, V, RandomState> has this size).
#[derive(Default)]
pub struct PairMap<T, K = u64> {
    pub entries: Vec<Bucket<T, K>>,
    pub table: [usize; 4],
    pub hasher: std::collections::hash_map::RandomState,
}

impl<T: Serialize, K: Serialize> Serialize for PairMap<T, K> {
    #[inline]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_seq(self)
    }
}

pub struct Entries<'a, T, K>(std::slice::Iter<'a, Bucket<T, K>>);
impl<'a, T, K> Iterator for Entries<'a, T, K> {
    type Item = (&'a K, &'a T);
    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        self.0.next().map(|b| (&b.key, &b.value))
    }
    fn size_hint(&self) -> (usize, Option<usize>) {
        self.0.size_hint()
    }
}
impl<'a, T, K> IntoIterator for &'a PairMap<T, K> {
    type Item = (&'a K, &'a T);
    type IntoIter = Entries<'a, T, K>;
    fn into_iter(self) -> Self::IntoIter {
        Entries(self.entries.iter())
    }
}
struct EmptyMap;

impl Serialize for EmptyMap {
    #[inline(never)]
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeMap;
        s.serialize_map(None)?.end()
    }
}

fn main() {
    black_box(rmp_serde::to_vec(&EmptyMap).unwrap());
    EmptyMap
        .serialize(&mut rmp_serde::Serializer::new(Vec::new()))
        .unwrap();

    let _ = black_box(rmp_serde::to_vec(
        black_box(&PairMap::<Question>::default()),
    ));
    let _ = black_box(rmp_serde::to_vec(black_box(&PairMap::<
        QuestionSpec,
        HistoryKey,
    >::default())));
    writers::<[u8; 20]>();

    writers::<Question>();
    writers::<QuestionSpec>();
    writers::<TaggedName>();
    let _ = black_box(rmp_serde::to_vec(black_box(
        &PairMap::<HistoryValue>::default(),
    )));
}

#[cfg(test)]
mod checks {
    use super::*;
    use std::mem::{offset_of, size_of};

    #[test]
    fn question_pair_layout() {
        assert_eq!(size_of::<Bucket<Question>>(), 120);
        assert_eq!(offset_of!(Bucket<Question>, key), 112);
        assert_eq!(offset_of!(Bucket<Question>, value), 0);
    }

    #[test]
    fn question_key_and_header() {
        let mut table = PairMap::<Question>::default();
        assert_eq!(rmp_serde::to_vec(&table).unwrap(), [0x90]);
        table.entries.push(Bucket {
            key: u64::MAX,
            hash: 4,
            value: Question::default(),
        });
        let mut expected = vec![0x91, 0x92, 0xcf];
        expected.extend_from_slice(&u64::MAX.to_be_bytes());
        expected.extend_from_slice(&[0x95, 0xa0, 0xa0, 0, 0x90, 0x90]);
        assert_eq!(rmp_serde::to_vec(&table).unwrap(), expected);
    }
}

// Model the second scalar as a newtype. Its original Rust name remains unknown.
#[derive(Default, Serialize)]
struct HistoryValue(u64);

#[test]
fn history_pair_layout_and_wire() {
    use std::mem::{offset_of, size_of};
    type Row = Bucket<HistoryValue>;
    assert_eq!(size_of::<Row>(), 24);
    assert_eq!(offset_of!(Row, key), 8);
    assert_eq!(offset_of!(Row, value), 16);
    let mut table = PairMap::<HistoryValue>::default();
    assert_eq!(rmp_serde::to_vec(&table).unwrap(), [0x90]);
    for (key, value) in [(128, 127), (0, u64::MAX)] {
        table.entries.push(Bucket {
            key,
            hash: usize::MAX,
            value: HistoryValue(value),
        });
    }
    let mut expected = vec![0x92, 0x92, 0xcc, 128, 127, 0x92, 0, 0xcf];
    expected.extend_from_slice(&u64::MAX.to_be_bytes());
    assert_eq!(rmp_serde::to_vec(&table).unwrap(), expected);
    let mut data = Vec::new();
    table
        .serialize(
            &mut rmp_serde::Serializer::new(&mut data)
                .with_bytes(rmp_serde::config::BytesMode::ForceAll),
        )
        .unwrap();
    assert_eq!(data, expected);
}

#[derive(Default, Serialize)]
struct HistoryKey(u64);

#[test]
fn spec_layout_and_wire() {
    use std::mem::{offset_of, size_of};
    type Row = Bucket<QuestionSpec, HistoryKey>;
    assert_eq!(size_of::<Row>(), 96);
    assert_eq!(offset_of!(Row, key), 88);
    assert_eq!(offset_of!(Row, value), 0);
    let mut table = PairMap::<QuestionSpec, HistoryKey>::default();
    table.entries.push(Bucket {
        key: HistoryKey(256),
        hash: 42,
        value: QuestionSpec::default(),
    });
    let expected = [0x91, 0x92, 0xcd, 1, 0, 0x94, 0xa0, 0xa0, 0, 0x90];
    assert_eq!(rmp_serde::to_vec(&table).unwrap(), expected);
    let mut data = Vec::new();
    table
        .serialize(
            &mut rmp_serde::Serializer::new(&mut data)
                .with_bytes(rmp_serde::config::BytesMode::ForceAll),
        )
        .unwrap();
    assert_eq!(data, expected);
}
