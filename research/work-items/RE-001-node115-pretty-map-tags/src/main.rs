// Map iteration adapted from RE-002-node115-trading-state-encoders (MIT).
use serde::{Serialize, Serializer};
use std::hint::black_box;
#[global_allocator]
static GLOBAL: jem_abi::Jemalloc = jem_abi::Jemalloc;
mod l1_map {
    //! `base/src/l1_map`: a sorted ring while small, a tree when large; written as pairs.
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
        fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
            s.collect_seq(self.iter())
        }
    }
    #[inline(never)]
    fn tree_next<'a, K, V>(t: &mut btree_map::Iter<'a, K, V>) -> Option<(&'a K, &'a V)> {
        t.next()
    }
}
use l1_map::L1Map as Map;

// Preserve pair widths and field offsets. No claim on the inner encodings.
#[derive(Eq, PartialEq, Ord, PartialOrd)]
struct Key<const ID: usize, const K: usize>([u8; K]);
impl<const ID: usize, const K: usize> Serialize for Key<ID, K> {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_bytes(&self.0)
    }
}
type Row0 = Map<Key<0, 24>, [u8; 8]>;
impl serde_json::ser::Tagged for Row0 {
    const TAG: &'static str = "c";
}
const _: () = assert!(size_of::<(Key<0, 24>, [u8; 8])>() == 32);
type Row1 = Map<Key<1, 24>, [u8; 8]>;
impl serde_json::ser::Tagged for Row1 {
    const TAG: &'static str = "j";
}
const _: () = assert!(size_of::<(Key<1, 24>, [u8; 8])>() == 32);
type Row2 = Map<Key<2, 24>, [u8; 8]>;
impl serde_json::ser::Tagged for Row2 {
    const TAG: &'static str = "h";
}
const _: () = assert!(size_of::<(Key<2, 24>, [u8; 8])>() == 32);
type Row3 = Map<Key<3, 24>, [u8; 24]>;
impl serde_json::ser::Tagged for Row3 {
    const TAG: &'static str = "ggg";
}
const _: () = assert!(size_of::<(Key<3, 24>, [u8; 24])>() == 48);
type Row4 = Map<Key<4, 32>, [u8; 1]>;
impl serde_json::ser::Tagged for Row4 {
    const TAG: &'static str = "r";
}
const _: () = assert!(size_of::<(Key<4, 32>, [u8; 1])>() == 33);
type Row5 = Map<Key<5, 24>, [u8; 24]>;
impl serde_json::ser::Tagged for Row5 {
    const TAG: &'static str = "u";
}
const _: () = assert!(size_of::<(Key<5, 24>, [u8; 24])>() == 48);
type Row6 = Map<Key<6, 24>, [u8; 8]>;
impl serde_json::ser::Tagged for Row6 {
    const TAG: &'static str = "n";
}
const _: () = assert!(size_of::<(Key<6, 24>, [u8; 8])>() == 32);
type Row7 = Map<Key<7, 24>, [u8; 24]>;
impl serde_json::ser::Tagged for Row7 {
    const TAG: &'static str = "iii";
}
const _: () = assert!(size_of::<(Key<7, 24>, [u8; 24])>() == 48);
type Row8 = Map<Key<8, 8>, [u8; 8]>;
impl serde_json::ser::Tagged for Row8 {
    const TAG: &'static str = "xx";
}
const _: () = assert!(size_of::<(Key<8, 8>, [u8; 8])>() == 16);
type Row9 = Map<Key<9, 20>, [u8; 1]>;
impl serde_json::ser::Tagged for Row9 {
    const TAG: &'static str = "s";
}
const _: () = assert!(size_of::<(Key<9, 20>, [u8; 1])>() == 21);
fn main() {
    black_box(serde_json::ser::emit_tag::<Row0> as *const ());
    black_box(serde_json::ser::emit_tag::<Row1> as *const ());
    black_box(serde_json::ser::emit_tag::<Row2> as *const ());
    black_box(serde_json::ser::emit_tag::<Row3> as *const ());
    black_box(serde_json::ser::emit_tag::<Row4> as *const ());
    black_box(serde_json::ser::emit_fixed::<Row5, 1> as *const ());
    black_box(serde_json::ser::emit_fixed::<Row6, 1> as *const ());
    black_box(serde_json::ser::emit_fixed::<Row7, 3> as *const ());
    black_box(serde_json::ser::emit_fixed::<Row8, 2> as *const ());
    black_box(serde_json::ser::emit_dynamic::<Row9> as *const ());
}

#[test]
fn both_map_states_write_pairs() {
    use std::collections::VecDeque;
    let empty: Map<u8, u8> = Map::default();
    assert_eq!(serde_json::to_string_pretty(&empty).unwrap(), "[]");
    let rows = [(0u8, 255u8), (255, 0)];
    let small = Map::Small(VecDeque::from(rows));
    let large = Map::Large(rows.into_iter().collect());
    let reference = serde_json::to_string_pretty(&rows).unwrap();
    for map in [small, large] {
        assert_eq!(serde_json::to_string_pretty(&map).unwrap(), reference);
    }
}
