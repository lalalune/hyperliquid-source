// Adapted from RE-001-node115-nested-map-pretty (MIT).
use serde::{Serialize, Serializer};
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
// Also instantiate compact serializers as uncredited calling context.
macro_rules! compact { ($($n:ident: $k:ty, $v:ty;)*) => { $(
    #[unsafe(no_mangle)]
    pub fn $n(s: Compact<'_, '_>, it: Iter<'_, $k, $v>) -> serde_json::Result<()> { s.collect_seq(it) }
)* } }
macro_rules! pairs { ($($n:ident: $k:ty, $v:ty;)*) => { $(
    #[unsafe(no_mangle)]
    pub fn $n(s: Pretty<'_, '_>, it: Iter<'_, $k, $v>) -> serde_json::Result<()> { s.collect_seq(it) }
)* } }

#[derive(Serialize)]
pub enum Void {}
pairs! { twelve: Void,[u32;3]; zero:Void,(); other:[u32;3],Void; }
compact! { c_twelve: Void,[u32;3]; c_zero:Void,(); c_other:[u32;3],Void; }

#[test]
fn empty_both_representations() {
    use l1_map::L1Map;
    use std::collections::{BTreeMap, VecDeque};
    assert_eq!(std::mem::size_of::<(Void, [u32; 3])>(), 12);
    assert_eq!(std::mem::size_of::<(Void, ())>(), 0);
    for map in [L1Map::Small(VecDeque::new()), L1Map::Large(BTreeMap::new())] {
        let mut out = Vec::new();
        twelve(&mut serde_json::Serializer::pretty(&mut out), map.iter()).unwrap();
        assert_eq!(out, b"[]");
    }
    for map in [L1Map::Small(VecDeque::new()), L1Map::Large(BTreeMap::new())] {
        let mut out = Vec::new();
        zero(&mut serde_json::Serializer::pretty(&mut out), map.iter()).unwrap();
        assert_eq!(out, b"[]");
    }
}
