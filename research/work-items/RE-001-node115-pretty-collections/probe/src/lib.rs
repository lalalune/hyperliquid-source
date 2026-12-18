// Adapted from RE-001-node115-nested-map-pretty (MIT).
use serde::ser::SerializeStruct;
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
        fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
            s.collect_seq(self.iter())
        }
    }
    #[inline(never)]
    fn tree_next<'a, K, V>(t: &mut btree_map::Iter<'a, K, V>) -> Option<(&'a K, &'a V)> {
        t.next()
    }
}
use l1_map::Iter;
type Pretty<'a, 'b> =
    &'a mut serde_json::Serializer<&'b mut Vec<u8>, serde_json::ser::PrettyFormatter<'b>>;
type Compact<'a, 'b> = &'a mut serde_json::Serializer<&'b mut Vec<u8>>;
// The compact writers are not compared. They give the itoa and string helpers the second set of
// callers without which LLVM inlines them into the pretty writers.
macro_rules! compact { ($($n:ident: $k:ty, $v:ty;)*) => { $(
    #[unsafe(no_mangle)]
    pub fn $n(s: Compact<'_, '_>, it: Iter<'_, $k, $v>) -> serde_json::Result<()> { s.collect_seq(it) }
)* } }
macro_rules! pairs { ($($n:ident: $k:ty, $v:ty;)*) => { $(
    #[unsafe(no_mangle)]
    pub fn $n(s: Pretty<'_, '_>, it: Iter<'_, $k, $v>) -> serde_json::Result<()> { s.collect_seq(it) }
)* } }

type Word = std::num::NonZeroU64;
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

pairs! { pair:Key,N64; plain:Key,u64; bounded:Key,Word; }
compact! { c_pair:Key,N64; c_plain:Key,u64; c_bounded:Key,Word; }

#[test]
fn extremes_and_empty() {
    use l1_map::L1Map;
    use std::collections::{BTreeMap, VecDeque};
    let mut storage = VecDeque::new();
    for n in [0, 1, 9999, 10000, u64::MAX] {
        storage.push_back((Key(n), N64(u64::MAX - n)));
    }
    let expected: Vec<_> = storage.iter().map(|(k, v)| (k.0, v.0)).collect();
    let rows = L1Map::Small(storage);
    let mut out = Vec::new();
    pair(&mut serde_json::Serializer::pretty(&mut out), rows.iter()).unwrap();
    assert_eq!(out, serde_json::to_vec_pretty(&expected).unwrap());
    let empty: L1Map<Key, N64> = L1Map::Large(BTreeMap::new());
    out.clear();
    pair(&mut serde_json::Serializer::pretty(&mut out), empty.iter()).unwrap();
    assert_eq!(out, b"[]");
}
#[repr(C)]
pub struct TokenInfo {
    head: [u64; 6],
    name: String,
    decimals: [u8; 8],
    spots: Vec<usize>,
    full_name: Option<String>,
    tail: [u8; 0x158 - 0x80],
}
impl Serialize for TokenInfo {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut row = s.serialize_struct("TokenInfo", 3)?;
        row.serialize_field("spec", &self.name)?;
        row.serialize_field("spots", &self.spots)?;
        row.serialize_field("full_name", &self.full_name)?;
        row.end()
    }
}
#[unsafe(no_mangle)]
pub fn tokens(s: Pretty<'_, '_>, v: &Vec<TokenInfo>) -> serde_json::Result<()> {
    s.collect_seq(v)
}

#[test]
fn token_stride() {
    assert_eq!(std::mem::size_of::<TokenInfo>(), 0x158);
    assert_eq!(std::mem::offset_of!(TokenInfo, spots), 0x50);
    let mut items = Vec::new();
    for i in 0..3 {
        let mut out = Vec::new();
        tokens(&mut serde_json::Serializer::pretty(&mut out), &items).unwrap();
        assert_eq!(out, serde_json::to_vec_pretty(&items).unwrap());
        items.push(TokenInfo {
            head: [0; 6],
            name: i.to_string(),
            decimals: [0; 8],
            spots: vec![i],
            full_name: None,
            tail: [0; 0x158 - 0x80],
        });
    }
}
