#![forbid(unsafe_code)]
//! RE-001 (derived from RE-008 fields.rs). Independent ABI probes for reference fields of node #115.
//! SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
//! A stride identifies the entry layout visible to the iterator. Generic
//! key and value types below do not name the original payloads.

use serde::{ser::SerializeMap, Serialize, Serializer};
use serde_json::ser::{Compound, PrettyFormatter};
use std::collections::{btree_map, vec_deque, BTreeMap, VecDeque};

pub enum Table<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}

enum Iter<'a, K, V> {
    Large(btree_map::Iter<'a, K, V>),
    Small(vec_deque::Iter<'a, (K, V)>),
}

impl<'a, K, V> Iterator for Iter<'a, K, V> {
    type Item = (&'a K, &'a V);

    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::Small(s) => s.next().map(|(k, v)| (k, v)),
            Self::Large(l) => l.next(),
        }
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        match self {
            Self::Small(s) => s.size_hint(),
            Self::Large(l) => l.size_hint(),
        }
    }
}

struct Entries<T>(T);

impl<K: Serialize, V: Serialize> Serialize for Table<K, V> {
    #[inline]
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let it = match self {
            Self::Small(d) => Iter::Small(d.iter()),
            Self::Large(m) => Iter::Large(m.iter()),
        };
        collect(serializer, Entries(it))
    }
}

// The called routines begin a JSON array (0x5b). Their nested payload
// encoding is outside the entry writer comparison.
#[inline(never)]
fn collect<K: Serialize, V: Serialize, S: Serializer>(
    serializer: S,
    items: Entries<Iter<'_, K, V>>,
) -> Result<S::Ok, S::Error> {
    serializer.collect_seq(items.0)
}

#[repr(transparent)]
pub struct Field<const N: usize>(pub [u64; N]);

impl<const N: usize> Serialize for Field<N> {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        self.0.as_slice().serialize(s)
    }
}

type Pretty<'a> = Compound<'a, &'a mut Vec<u8>, PrettyFormatter<'a>>;

macro_rules! field {
    ($name:ident, $stride:literal, $k:ty, $v:ty) => {
        const _: () = assert!(std::mem::size_of::<($k, $v)>() == $stride);
        pub fn $name(
            q: &mut Pretty<'_>,
            key: &'static str,
            v: &Table<$k, $v>,
        ) -> serde_json::Result<()> {
            q.serialize_entry(key, v)
        }
    };
}

field!(entry8, 8, u64, Field<0>);
field!(entry16, 16, u64, Field<1>);
field!(entry24, 24, u64, Field<2>);
field!(entry32, 32, u64, Field<3>);
field!(entry40, 40, u64, Field<4>);
field!(entry48, 48, u64, Field<5>);
field!(entry56, 56, u64, Field<6>);
field!(entry64, 64, u64, Field<7>);
field!(entry72, 72, u64, Field<8>);
field!(entry80, 80, u64, Field<9>);
field!(entry88, 88, u64, Field<10>);
field!(entry96, 96, u64, Field<11>);
field!(entry104, 104, u64, Field<12>);
field!(entry112, 112, u64, Field<13>);
field!(entry120, 120, u64, Field<14>);
field!(entry128, 128, u64, Field<15>);
field!(entry136, 136, u64, Field<16>);
field!(entry144, 144, u64, Field<17>);
field!(entry152, 152, u64, Field<18>);
field!(entry160, 160, u64, Field<19>);
field!(entry168, 168, u64, Field<20>);
field!(entry176, 176, u64, Field<21>);
field!(entry184, 184, u64, Field<22>);
field!(entry192, 192, u64, Field<23>);
field!(entry200, 200, u64, Field<24>);
field!(entry208, 208, u64, Field<25>);
field!(entry216, 216, u64, Field<26>);
field!(entry224, 224, u64, Field<27>);
field!(entry232, 232, u64, Field<28>);
field!(entry240, 240, u64, Field<29>);
field!(entry248, 248, u64, Field<30>);
field!(entry256, 256, u64, Field<31>);
field!(entry264, 264, u64, Field<32>);
field!(entry272, 272, u64, Field<33>);
field!(entry280, 280, u64, Field<34>);
field!(entry288, 288, u64, Field<35>);
field!(entry296, 296, u64, Field<36>);
field!(entry304, 304, u64, Field<37>);
field!(entry312, 312, u64, Field<38>);
field!(entry320, 320, u64, Field<39>);
field!(entry328, 328, u64, Field<40>);
field!(entry336, 336, u64, Field<41>);
field!(entry344, 344, u64, Field<42>);
field!(entry352, 352, u64, Field<43>);
field!(entry360, 360, u64, Field<44>);
field!(entry368, 368, u64, Field<45>);
field!(entry376, 376, u64, Field<46>);
field!(entry384, 384, u64, Field<47>);

pub fn empty_field(q: &mut Pretty<'_>, key: &'static str, v: &()) -> serde_json::Result<()> {
    q.serialize_entry(key, v)
}

// Keep the general RawVec reserve ABI at field writer call sites.
pub fn extend(v: &mut Vec<u64>, s: &[u64]) {
    v.extend_from_slice(s)
}
pub fn large(v: &mut Vec<[u8; 1025]>, n: usize) {
    v.reserve(n)
}
pub fn empty(v: &mut Vec<()>, n: usize) {
    v.reserve(n)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn order_and_two_deque_slices() {
        let mut deque = VecDeque::with_capacity(2);
        deque.push_back((0_u64, Field([0, 0])));
        deque.push_back((2, Field([4, 5])));
        deque.pop_front();
        deque.push_back((1, Field([6, 7])));
        assert!(!deque.as_slices().1.is_empty());
        let table = Table::Small(deque);
        assert_eq!(
            serde_json::to_string(&table).unwrap(),
            "[[2,[4,5]],[1,[6,7]]]"
        );
        let sorted = Table::Large(BTreeMap::from([(2, Field([4, 5])), (1, Field([6, 7]))]));
        assert_eq!(
            serde_json::to_string(&sorted).unwrap(),
            "[[1,[6,7]],[2,[4,5]]]"
        );
    }
    #[test]
    fn empty_and_zero_sized_elements() {
        let mut v = VecDeque::new();
        assert_eq!(
            serde_json::to_string(&Table::<(), ()>::Large(BTreeMap::new())).unwrap(),
            "[]"
        );
        v.push_back(((), ()));
        v.push_back(((), ()));
        assert_eq!(
            serde_json::to_string(&Table::Small(v)).unwrap(),
            "[[null,null],[null,null]]"
        );
    }
}
