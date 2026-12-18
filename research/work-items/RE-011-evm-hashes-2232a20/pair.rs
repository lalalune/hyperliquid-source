use serde::Serialize;
use std::collections::{BTreeMap, VecDeque};

#[derive(Clone)]
pub enum L1Map<K, V> {
    Large(BTreeMap<K, V>),
    Small(VecDeque<(K, V)>),
}

enum L1MapIterInner<'a, K, V> {
    Large(std::collections::btree_map::Iter<'a, K, V>),
    Small(std::collections::vec_deque::Iter<'a, (K, V)>),
}

pub struct L1MapIter<'a, K, V>(L1MapIterInner<'a, K, V>);

impl<'a, K, V> Iterator for L1MapIter<'a, K, V> {
    type Item = (&'a K, &'a V);
    #[inline(always)]
    fn next(&mut self) -> Option<Self::Item> {
        match &mut self.0 {
            L1MapIterInner::Large(it) => it.next(),
            L1MapIterInner::Small(it) => it.next().map(|(k, v)| (k, v)),
        }
    }
    fn size_hint(&self) -> (usize, Option<usize>) {
        match &self.0 {
            L1MapIterInner::Large(it) => it.size_hint(),
            L1MapIterInner::Small(it) => it.size_hint(),
        }
    }
}

impl<'a, K, V> ExactSizeIterator for L1MapIter<'a, K, V> {
    fn len(&self) -> usize {
        match &self.0 {
            L1MapIterInner::Large(it) => it.len(),
            L1MapIterInner::Small(it) => it.len(),
        }
    }
}

impl<K, V> L1Map<K, V> {
    #[inline]
    pub fn iter(&self) -> L1MapIter<'_, K, V> {
        let inner = match self {
            L1Map::Large(m) => L1MapIterInner::Large(m.iter()),
            L1Map::Small(d) => L1MapIterInner::Small(d.iter()),
        };
        L1MapIter(inner)
    }
}

impl<K: Serialize, V: Serialize> Serialize for L1Map<K, V> {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_seq(self.iter())
    }
}

use std::hint::black_box;

#[derive(Serialize)]
struct State {
    #[cfg(extra_pair)]
    pair: (bool, Key),
    entries: L1Map<Key, Value>,
    keys: (Key, Key),
    fields: (Value, Value),
    many: Vec<(Key, Value)>,
    extra: (bool, Value),
}
fn main() {
    let f = black_box(rmp_serde::to_vec::<State>);
    let v: Option<State> = black_box(None);
    if let Some(value) = v {
        let _ = black_box(f(&value));
    }
}
type Key = alloy_primitives::U256;
type Value = alloy_primitives::B256;
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[cfg(test)]
mod tests {
    use super::*;
    fn pair(i: u8) -> (Key, Value) {
        (Key::from(i), Value::repeat_byte(i))
    }
    fn check(m: L1Map<Key, Value>, order: &[u8]) {
        let mut want = match order.len() {
            0..=15 => vec![0x90 + order.len() as u8],
            16 => vec![0xdc, 0, 16],
            _ => unreachable!(),
        };
        for &n in order {
            want.extend([0x92, 0xc4, 32]);
            want.extend([0; 31]);
            want.extend([n, 0xc4, 32]);
            want.extend([n; 32]);
        }
        assert_eq!(m.iter().size_hint(), (order.len(), Some(order.len())));
        assert_eq!(rmp_serde::to_vec(&m).unwrap(), want);
        assert_eq!(rmp_serde::to_vec_named(&m).unwrap(), want);
    }
    #[test]
    fn tree_bounds() {
        for n in [0, 1, 15, 16] {
            check(
                L1Map::Large((0..n).rev().map(pair).collect()),
                &(0..n).collect::<Vec<_>>(),
            );
        }
    }
    #[test]
    fn split_ring() {
        check(L1Map::Small(VecDeque::new()), &[]);
        let mut q = VecDeque::with_capacity(4);
        q.extend([pair(4), pair(5), pair(2), pair(7)]);
        q.pop_front();
        q.push_back(pair(1));
        assert!(!q.as_slices().1.is_empty());
        check(L1Map::Small(q), &[5, 2, 7, 1]);
    }
    #[test]
    fn short_sink() {
        let m = L1Map::Small(VecDeque::from([pair(1)]));
        for size in [0, 1, 2, 69] {
            assert!(rmp_serde::encode::write(&mut &mut vec![0; size][..], &m).is_err());
        }
    }
}
