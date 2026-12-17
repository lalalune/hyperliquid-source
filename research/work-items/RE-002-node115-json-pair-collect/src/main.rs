#![forbid(unsafe_code)]
use serde::{ser::SerializeStruct, Serialize, Serializer};
use std::collections::{btree_map, vec_deque, BTreeMap, VecDeque};
use std::hint::black_box;
#[global_allocator]
static GLOBAL: jem_abi::Jemalloc = jem_abi::Jemalloc;

#[repr(transparent)]
pub struct Field<const N: usize>([u64; N]);

impl<const N: usize> Serialize for Field<N> {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut obj = s.serialize_struct("Field", 1)?;
        obj.serialize_field("items", self.0.as_slice())?;
        obj.end()
    }
}

#[derive(Ord, PartialOrd, Eq, PartialEq)]
#[repr(u64)]
pub enum Tag {
    Left,
    Right,
}
impl Serialize for Tag {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::Left => s.serialize_unit_variant("Tag", 0, "Left"),
            Self::Right => s.serialize_unit_variant("Tag", 1, "Right"),
        }
    }
}

pub struct Group([u64; 3]);
#[inline(never)]
fn write_group<S: Serializer>(s: S, g: &Group) -> Result<S::Ok, S::Error> {
    s.collect_seq(g.0.iter())
}
impl Serialize for Group {
    #[inline]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        write_group(s, self)
    }
}
pub enum Entries<K, V> {
    Tree(BTreeMap<K, V>),
    Deque(VecDeque<(K, V)>),
}
enum Iter<'a, K, V> {
    Deque(vec_deque::Iter<'a, (K, V)>),
    Tree(btree_map::Iter<'a, K, V>),
}
#[inline(never)]
fn next_tree<'a, K, V>(it: &mut btree_map::Iter<'a, K, V>) -> Option<(&'a K, &'a V)> {
    it.next()
}
impl<'a, K, V> Iterator for Iter<'a, K, V> {
    type Item = (&'a K, &'a V);
    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::Deque(d) => d.next().map(|(k, v)| (k, v)),
            Self::Tree(t) => next_tree(t),
        }
    }
    fn size_hint(&self) -> (usize, Option<usize>) {
        match self {
            Self::Deque(d) => d.size_hint(),
            Self::Tree(t) => t.size_hint(),
        }
    }
}
impl<K: Serialize, V: Serialize> Serialize for Entries<K, V> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let it = match self {
            Self::Deque(d) => Iter::Deque(d.iter()),
            Self::Tree(t) => Iter::Tree(t.iter()),
        };
        s.collect_seq(it)
    }
}

#[inline(never)]
fn instance<const K: usize, const V: usize>() {
    let pair: Entries<Field<K>, Field<V>> = black_box(Entries::Tree(BTreeMap::new()));
    let _ = black_box(serde_json::to_vec(&pair));
    let _ = black_box(serde_json::to_vec_pretty(&pair));
}
#[inline(never)]
fn grouped<K: Serialize>() {
    let pair: Entries<K, Group> = black_box(Entries::Tree(BTreeMap::new()));
    let _ = black_box(serde_json::to_vec_pretty(&pair));
}
fn main() {
    grouped::<Tag>();
    grouped::<Field<1>>();
    instance::<8, 5>();
    instance::<8, 9>();
    instance::<1, 3>();
    instance::<1, 2>();
    instance::<3, 10>();
    instance::<1, 16>();
    instance::<3, 4>();
    instance::<1, 10>();
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::size_of;

    fn check<T: Serialize>(actual: T, expected: serde_json::Value) {
        let pretty = serde_json::to_vec_pretty(&actual).unwrap();
        let compact = serde_json::to_vec(&actual).unwrap();
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&pretty).unwrap(),
            expected
        );
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&compact).unwrap(),
            expected
        );
    }

    #[test]
    fn layouts() {
        assert_eq!(size_of::<(Tag, Group)>(), 32);
        assert_eq!(size_of::<(Field<1>, Group)>(), 32);
        assert_eq!(size_of::<(Field<8>, Field<5>)>(), 104);
        assert_eq!(size_of::<(Field<8>, Field<9>)>(), 136);
    }

    #[test]
    fn pair_order() {
        let mut tree = BTreeMap::new();
        tree.insert(Tag::Right, Group([4, 5, 6]));
        tree.insert(Tag::Left, Group([1, 2, 3]));
        check(
            Entries::Tree(tree),
            serde_json::json!([["Left", [1, 2, 3]], ["Right", [4, 5, 6]]]),
        );
        let mut q = VecDeque::new();
        q.push_front((Field([3]), Group([13, 14, 15])));
        q.push_front((Field([4]), Group([21, 22, 23])));
        check(
            Entries::Deque(q),
            serde_json::json!([[{"items":[4]},[21,22,23]],[{"items":[3]},[13,14,15]]]),
        );
        check(
            Entries::<Field<8>, Field<5>>::Tree(BTreeMap::new()),
            serde_json::json!([]),
        );
    }
}
