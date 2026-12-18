use serde::{Serialize, ser::SerializeStructVariant};
use serde_json::ser::{Compound, PrettyFormatter};
use std::hint::black_box;
type Fields<'a> = Compound<'a, &'a mut Vec<u8>, PrettyFormatter<'a>>;
type Pretty<'a> = serde_json::Serializer<&'a mut Vec<u8>, PrettyFormatter<'a>>;
#[global_allocator]
static GLOBAL: jem_abi::Jemalloc = jem_abi::Jemalloc;

// L1Map iterator adapted from RE-001-node115-pretty-entries (MIT).
pub mod l1_map {
    //! `base/src/l1_map`: a sorted ring while small and a tree when large, written as pairs.
    use serde::{Serialize, Serializer};
    use std::collections::{BTreeMap, VecDeque, btree_map, vec_deque};
    pub enum L1Map<K, V> {
        Small(VecDeque<(K, V)>),
        Large(BTreeMap<K, V>),
    }
    impl<K, V> Default for L1Map<K, V> {
        fn default() -> Self {
            Self::Small(VecDeque::new())
        }
    }
    pub struct Iter<'a, K, V> {
        entries: Entries<'a, K, V>,
    }
    enum Entries<'a, K, V> {
        Small(vec_deque::Iter<'a, (K, V)>),
        Large(btree_map::Iter<'a, K, V>),
    }
    impl<'a, K, V> Iterator for Entries<'a, K, V> {
        type Item = (&'a K, &'a V);
        fn next(&mut self) -> Option<Self::Item> {
            match self {
                Entries::Small(e) => e.next().map(|(k, v)| (k, v)),
                Entries::Large(e) => tree_next(e),
            }
        }
        fn size_hint(&self) -> (usize, Option<usize>) {
            match self {
                Entries::Small(e) => e.size_hint(),
                Entries::Large(e) => e.size_hint(),
            }
        }
    }
    impl<'a, K, V> Iterator for Iter<'a, K, V> {
        type Item = (&'a K, &'a V);
        fn next(&mut self) -> Option<Self::Item> {
            self.entries.next()
        }
        fn size_hint(&self) -> (usize, Option<usize>) {
            self.entries.size_hint()
        }
    }
    impl<K, V> L1Map<K, V> {
        pub fn len(&self) -> usize {
            match self {
                L1Map::Small(e) => e.len(),
                L1Map::Large(e) => e.len(),
            }
        }
        pub fn iter(&self) -> Iter<'_, K, V> {
            Iter {
                entries: match self {
                    L1Map::Small(e) => Entries::Small(e.iter()),
                    L1Map::Large(e) => Entries::Large(e.iter()),
                },
            }
        }
    }
    impl<K: PartialEq, V: PartialEq> PartialEq for L1Map<K, V> {
        #[inline(never)]
        fn eq(&self, other: &Self) -> bool {
            self.len() == other.len() && self.iter().eq(other.iter())
        }
    }
    impl<K: Serialize, V: Serialize> Serialize for L1Map<K, V> {
        #[inline(always)]
        fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
            s.collect_seq(self.iter())
        }
    }
    #[inline(never)]
    fn tree_next<'a, K, V>(t: &mut btree_map::Iter<'a, K, V>) -> Option<(&'a K, &'a V)> {
        t.next()
    }
}

use l1_map::L1Map;
#[derive(Serialize)]
#[allow(dead_code)]
enum Mode {
    #[serde(rename = "e")]
    E,
    #[serde(rename = "a")]
    A,
    #[serde(rename = "d")]
    D,
}
#[derive(Serialize)]
struct Change {
    m: Option<Mode>,
    n: Option<u64>,
    r: Option<String>,
    k: Option<bool>,
    c: Option<bool>,
}
#[inline(never)]
fn oracle(fields: &mut Fields, value: &L1Map<String, Change>) -> serde_json::Result<()> {
    SerializeStructVariant::serialize_field(fields, "o", value)
}
#[inline(never)]
fn indexed(fields: &mut Fields, value: &L1Map<u64, Change>) -> serde_json::Result<()> {
    SerializeStructVariant::serialize_field(fields, "s", value)
}
fn main() {
    black_box(rates as *const ());
    black_box(Rates::serialize::<&mut Pretty> as *const ());
    black_box(<Fields as SerializeStruct>::serialize_field::<String> as *const ());
    use serde::ser::SerializeStruct;
    black_box(<Fields as SerializeStruct>::serialize_field::<Option<Mode>> as *const ());
    use serde::ser::SerializeMap;
    black_box(Fields::serialize_key::<str> as *const ());
    black_box(oracle as *const ());
    black_box(indexed as *const ());
    black_box(Change::serialize::<&mut Pretty> as *const ());
    black_box(Vec::<u64>::reserve as *const ());
}
#[derive(Serialize)]
struct Rates {
    min_rate: String,
    max_rate: String,
    kink_rate: String,
    kink_utilization: String,
}
#[inline(never)]
fn rates(fields: &mut Fields, value: &Option<Rates>) -> serde_json::Result<()> {
    fields.serialize_field("y", value)
}
#[test]
fn field_shapes() {
    use std::collections::{BTreeMap, VecDeque};
    let item = || Change {
        m: Some(Mode::E),
        n: Some(u64::MAX),
        r: None,
        k: Some(false),
        c: None,
    };
    let mut out = Vec::new();
    let mut serializer = serde_json::Serializer::pretty(&mut out);
    let mut fields =
        serde::Serializer::serialize_struct_variant(&mut serializer, "Set", 0, "TT", 2).unwrap();
    oracle(
        &mut fields,
        &L1Map::Small(VecDeque::from([("X".to_owned(), item())])),
    )
    .unwrap();
    indexed(&mut fields, &L1Map::Large(BTreeMap::from([(5, item())]))).unwrap();
    fields.end().unwrap();
    let value: serde_json::Value = serde_json::from_slice(&out).unwrap();
    assert_eq!(value["TT"]["o"][0][0], "X");
    assert_eq!(value["TT"]["s"][0][0], 5);
    assert_eq!(value["TT"]["s"][0][1]["m"], "e");
    assert_eq!(value["TT"]["o"][0][1]["n"], u64::MAX);
    assert_eq!(std::mem::size_of::<(String, Change)>(), 72);
    assert_eq!(std::mem::size_of::<(u64, Change)>(), 56);
    out.clear();
    let mut serializer = serde_json::Serializer::pretty(&mut out);
    let mut fields =
        serde::Serializer::serialize_struct_variant(&mut serializer, "Bole", 0, "r", 2).unwrap();
    rates(&mut fields, &None).unwrap();
    rates(
        &mut fields,
        &Some(Rates {
            min_rate: "1".into(),
            max_rate: "2".into(),
            kink_rate: "1.5".into(),
            kink_utilization: "0.8".into(),
        }),
    )
    .unwrap();
    fields.end().unwrap();
    let data = String::from_utf8(out).unwrap();
    assert!(data.contains("\"y\": null"));
    assert!(data.contains("\"kink_utilization\": \"0.8\""));
}
