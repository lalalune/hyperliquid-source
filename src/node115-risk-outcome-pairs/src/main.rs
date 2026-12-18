#![forbid(unsafe_code)]
use serde::{Serialize, Serializer};
use std::hint::black_box;

#[allow(dead_code)]
#[path = "../../../src/node115-risk-settled-rmp/src/main.rs"]
mod outcome;
use outcome::{OutcomeDeployer, OutcomeEntry, OutcomeSpec, SideMap, TaggedName};

fn writers<T: Serialize + Default>() {
    let v = T::default();
    let _ = black_box(rmp_serde::to_vec(black_box(&v)));
    let _ = black_box(rmp_serde::to_vec_named(black_box(&v)));
    let mut m = std::collections::BTreeMap::new();
    m.insert(1u64, v);
    let _ = black_box(rmp_serde::to_vec(black_box(&m)));
}
/// Same field order as an indexmap 2.x Bucket { hash, key, value }; rustc places value first.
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

    let _ = black_box(rmp_serde::to_vec(black_box(
        &PairMap::<OutcomeEntry>::default(),
    )));
    let _ = black_box(rmp_serde::to_vec(black_box(
        &PairMap::<OutcomeSpec>::default(),
    )));
    writers::<[u8; 20]>();
    writers::<OutcomeEntry>();
    writers::<OutcomeSpec>();
    writers::<TaggedName>();
    writers::<SideMap>();
    writers::<OutcomeDeployer>();
}

#[cfg(test)]
mod pairs {
    use super::*;
    use std::mem::{offset_of, size_of};

    #[test]
    fn strides_and_key_offsets() {
        assert_eq!(size_of::<Bucket<OutcomeEntry>>(), 192);
        assert_eq!(offset_of!(Bucket<OutcomeEntry>, key), 184);
        assert_eq!(size_of::<Bucket<OutcomeSpec>>(), 160);
        assert_eq!(offset_of!(Bucket<OutcomeSpec>, key), 152);
        assert_eq!(offset_of!(Bucket<OutcomeEntry>, value), 0);
        assert_eq!(offset_of!(Bucket<OutcomeSpec>, value), 0);
    }

    #[test]
    fn ordered_pairs_skip_hash() {
        let mut m = PairMap::<OutcomeSpec>::default();
        assert_eq!(rmp_serde::to_vec(&m).unwrap(), [0x90]);
        let mut expected = vec![0x92];
        for (key, name) in [(u64::MAX, "last"), (0, "first")] {
            let value = OutcomeSpec { name: name.into(), ..Default::default() };
            expected.push(0x92);
            if key == 0 {
                expected.push(0);
            } else {
                expected.push(0xcf);
                expected.extend_from_slice(&key.to_be_bytes());
            }
            expected.extend(rmp_serde::to_vec(&value).unwrap());
            m.entries.push(Bucket { hash: 123, key, value });
        }
        assert_eq!(rmp_serde::to_vec(&m).unwrap(), expected);
        m.entries[0].hash = usize::MAX;
        assert_eq!(rmp_serde::to_vec(&m).unwrap(), expected);
    }
}
