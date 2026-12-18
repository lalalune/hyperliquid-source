// Adapted from RE-001-node115-pretty-collections and the tagged call population
// of RE-005-node115-pretty-newtype-entry (MIT). Only entry writers are measured.
use serde::{Serialize, Serializer};
#[derive(Serialize)]
pub struct N64(pub u64);
pub mod l1_map {
    //! `base/src/l1_map`: a sorted ring while small and a tree when large, written as pairs.
    use serde::{Serialize, Serializer};
    use std::collections::{btree_map, vec_deque, BTreeMap, VecDeque};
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
pub struct Key(pub u64);
impl Serialize for Key {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        write_key(s, self.0)
    }
}
#[inline(never)]
fn write_key<S: Serializer>(s: S, key: u64) -> Result<S::Ok, S::Error> {
    s.serialize_u64(key)
}

pub struct Wide([u64; 27]);
impl Serialize for Wide {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        self.0.serialize(s)
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct S0_0 {
    pub m: std::collections::BTreeMap<String, u64>,
    pub h: Hx,
    pub f0: u64,
}
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct S0_1 {
    pub f0: String,
    pub f1: bool,
}
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct S0_2 {
    pub f0: bool,
    pub f1: Vec<u64>,
    pub f2: u64,
}
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct S0_3 {
    pub f0: Vec<u64>,
    pub f1: u64,
    pub f2: String,
    pub f3: bool,
}
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct S0_4 {
    pub f0: u64,
    pub nonce: Nonce,
    pub t32: T32,
    pub pair: [u64; 2],
    pub bounded: [std::num::NonZeroU64; 2],
    pub nz: (std::num::NonZeroU64, std::num::NonZeroU64),
    pub pair2: (Nonce, Nonce),
    pub sides: [String; 2],
    pub opt: Option<l1_map::L1Map<Key, Wide>>,
    pub second: l1_map::L1Map<Key, Wide>,
}
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct S0_5 {
    pub f0: String,
    pub f1: bool,
}
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct S0_6 {
    pub f0: bool,
    pub f1: Vec<u64>,
    pub f2: u64,
}
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct S0_7 {
    pub f0: Vec<u64>,
    pub f1: u64,
    pub f2: String,
    pub f3: bool,
}
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct S0_8 {
    pub f0: u64,
}
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct S0_9 {
    pub f0: String,
    pub f1: bool,
}
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct S0_10 {
    pub f0: bool,
    pub f1: Vec<u64>,
    pub f2: u64,
}
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct S0_11 {
    pub f0: Vec<u64>,
    pub f1: u64,
    pub f2: String,
    pub f3: bool,
}
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct S0_12 {
    pub f0: u64,
}
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct S0_13 {
    pub f0: String,
    pub f1: bool,
}
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct S0_14 {
    pub f0: bool,
    pub f1: Vec<u64>,
    pub f2: u64,
}
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct S0_15 {
    pub f0: Vec<u64>,
    pub f1: u64,
    pub f2: String,
    pub f3: bool,
}
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct S0_16 {
    pub f0: u64,
}
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct S0_17 {
    pub f0: String,
    pub f1: bool,
}
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct S0_18 {
    pub f0: bool,
    pub f1: Vec<u64>,
    pub f2: u64,
}
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct S0_19 {
    pub f0: Vec<u64>,
    pub f1: u64,
    pub f2: String,
    pub f3: bool,
}
#[derive(Serialize)]
#[serde(tag = "type")]
pub enum E0 {
    W0 { g0: u64 },
    W1 { g0: String, g1: bool },
    W2 { g0: bool, g1: u64, g2: String },
    W3 { g0: u64 },
    W4 { g0: String, g1: bool },
    W5 { g0: bool, g1: u64, g2: String },
    W6 { g0: u64 },
    W7 { g0: String, g1: bool },
    W8 { g0: bool, g1: u64, g2: String },
    W9 { g0: u64 },
    W10 { g0: String, g1: bool },
    W11 { g0: bool, g1: u64, g2: String },
    W12 { g0: u64 },
    W13 { g0: String, g1: bool },
    W14 { g0: bool, g1: u64, g2: String },
    W15 { g0: u64 },
    W16 { g0: String, g1: bool },
    W17 { g0: bool, g1: u64, g2: String },
    W18 { g0: u64 },
    W19 { g0: String, g1: bool },
    V0(S0_0),
    V1(S0_1),
    V2(S0_2),
    V3(S0_3),
    V4(S0_4),
    V5(S0_5),
    V6(S0_6),
    V7(S0_7),
    V8(S0_8),
    V9(S0_9),
    V10(S0_10),
    V11(S0_11),
    V12(S0_12),
    V13(S0_13),
    V14(S0_14),
    V15(S0_15),
    V16(S0_16),
    V17(S0_17),
    V18(S0_18),
    V19(S0_19),
}
#[unsafe(no_mangle)]
pub fn ser0(x: &E0) -> Vec<u8> {
    serde_json::to_vec(x).unwrap()
}
#[unsafe(no_mangle)]
pub fn serp0(x: &E0) -> Vec<u8> {
    serde_json::to_vec_pretty(x).unwrap()
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct S1_0 {
    pub f0: String,
}
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct S1_1 {
    pub c: char,
    pub h: Hx,
    pub f0: bool,
    pub f1: Vec<u64>,
}
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct S1_2 {
    pub f0: Vec<u64>,
    pub f1: u64,
    pub f2: String,
}
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct S1_3 {
    pub f0: u64,
    pub f1: String,
    pub f2: bool,
    pub f3: Vec<u64>,
}
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct S1_4 {
    pub f0: String,
}
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct S1_5 {
    pub f0: bool,
    pub f1: Vec<u64>,
}
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct S1_6 {
    pub f0: Vec<u64>,
    pub f1: u64,
    pub f2: String,
}
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct S1_7 {
    pub f0: u64,
    pub f1: String,
    pub f2: bool,
    pub f3: Vec<u64>,
}
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct S1_8 {
    pub f0: String,
}
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct S1_9 {
    pub f0: bool,
    pub f1: Vec<u64>,
}
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct S1_10 {
    pub f0: Vec<u64>,
    pub f1: u64,
    pub f2: String,
}
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct S1_11 {
    pub f0: u64,
    pub f1: String,
    pub f2: bool,
    pub f3: Vec<u64>,
}
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct S1_12 {
    pub f0: String,
}
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct S1_13 {
    pub f0: bool,
    pub f1: Vec<u64>,
}
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct S1_14 {
    pub f0: Vec<u64>,
    pub f1: u64,
    pub f2: String,
}
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct S1_15 {
    pub f0: u64,
    pub f1: String,
    pub f2: bool,
    pub f3: Vec<u64>,
}
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct S1_16 {
    pub f0: String,
}
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct S1_17 {
    pub f0: bool,
    pub f1: Vec<u64>,
}
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct S1_18 {
    pub f0: Vec<u64>,
    pub f1: u64,
    pub f2: String,
}
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct S1_19 {
    pub f0: u64,
    pub f1: String,
    pub f2: bool,
    pub f3: Vec<u64>,
}
#[derive(Serialize)]
#[serde(tag = "type")]
pub enum E1 {
    W0 { g0: u64 },
    W1 { g0: String, g1: bool },
    W2 { g0: bool, g1: u64, g2: String },
    W3 { g0: u64 },
    W4 { g0: String, g1: bool },
    W5 { g0: bool, g1: u64, g2: String },
    W6 { g0: u64 },
    W7 { g0: String, g1: bool },
    W8 { g0: bool, g1: u64, g2: String },
    W9 { g0: u64 },
    W10 { g0: String, g1: bool },
    W11 { g0: bool, g1: u64, g2: String },
    W12 { g0: u64 },
    W13 { g0: String, g1: bool },
    W14 { g0: bool, g1: u64, g2: String },
    W15 { g0: u64 },
    W16 { g0: String, g1: bool },
    W17 { g0: bool, g1: u64, g2: String },
    W18 { g0: u64 },
    W19 { g0: String, g1: bool },
    V0(S1_0),
    V1(S1_1),
    V2(S1_2),
    V3(S1_3),
    V4(S1_4),
    V5(S1_5),
    V6(S1_6),
    V7(S1_7),
    V8(S1_8),
    V9(S1_9),
    V10(S1_10),
    V11(S1_11),
    V12(S1_12),
    V13(S1_13),
    V14(S1_14),
    V15(S1_15),
    V16(S1_16),
    V17(S1_17),
    V18(S1_18),
    V19(S1_19),
}
#[unsafe(no_mangle)]
pub fn ser1(x: &E1) -> Vec<u8> {
    serde_json::to_vec(x).unwrap()
}
#[unsafe(no_mangle)]
pub fn serp1(x: &E1) -> Vec<u8> {
    serde_json::to_vec_pretty(x).unwrap()
}

#[derive(Serialize)]
pub struct Nonce(pub u64);
#[derive(Serialize)]
#[serde(transparent)]
pub struct T32(pub u32);
pub struct Hx(pub u64);
impl Serialize for Hx {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(&format_args!("0x{:x}", self.0))
    }
}

#[test]
fn shapes_and_boundaries() {
    use std::{collections::VecDeque, num::NonZeroU64};
    let lo = NonZeroU64::new(1).unwrap();
    let hi = NonZeroU64::new(u64::MAX).unwrap();
    assert_eq!(
        serde_json::to_string_pretty(&[lo, hi]).unwrap(),
        "[\n  1,\n  18446744073709551615\n]"
    );
    assert_eq!(
        serde_json::to_vec_pretty(&(lo, hi)).unwrap(),
        serde_json::to_vec_pretty(&[lo, hi]).unwrap()
    );
    assert!(NonZeroU64::new(0).is_none());
    assert_eq!(
        serde_json::to_string_pretty(&["", "\"\n"]).unwrap(),
        "[\n  \"\",\n  \"\\\"\\n\"\n]"
    );
    assert_eq!(std::mem::size_of::<(Key, Wide)>(), 224);
    let mut value: Option<l1_map::L1Map<Key, Wide>> = None;
    assert_eq!(serde_json::to_vec_pretty(&value).unwrap(), b"null");
    value = Some(l1_map::L1Map::Small(VecDeque::new()));
    assert_eq!(serde_json::to_vec_pretty(&value).unwrap(), b"[]");
    value = Some(l1_map::L1Map::Small(VecDeque::from([(
        Key(5),
        Wide([1; 27]),
    )])));
    assert_eq!(
        serde_json::to_vec_pretty(&value).unwrap(),
        serde_json::to_vec_pretty(&[(5, [1u64; 27])]).unwrap()
    );
}
