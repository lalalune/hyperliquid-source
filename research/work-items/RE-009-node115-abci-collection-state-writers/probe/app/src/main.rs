//! Instantiations of the state writer for a small ordered map, alone and paired with a u64.
use serde::{Serialize, Serializer};
use std::collections::{btree_map, vec_deque, BTreeMap, VecDeque};
use std::hint::black_box;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

/// Two-state ordered map: rows in a ring buffer while small, a tree otherwise.
pub enum SmallMap<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}

pub enum Iter<'a, K, V> {
    Small(vec_deque::Iter<'a, (K, V)>),
    Large(btree_map::Iter<'a, K, V>),
}

impl<'a, K, V> Iterator for Iter<'a, K, V> {
    type Item = (&'a K, &'a V);
    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Iter::Small(i) => i.next().map(|(k, v)| (k, v)),
            Iter::Large(i) => i.next(),
        }
    }
}

/// Newtype over the two-state iterator; building the inner value first reproduces the node.
pub struct Rows<'a, K, V>(Iter<'a, K, V>);

impl<'a, K, V> Iterator for Rows<'a, K, V> {
    type Item = (&'a K, &'a V);
    fn next(&mut self) -> Option<Self::Item> {
        self.0.next()
    }
}

impl<K, V> SmallMap<K, V> {
    pub fn iter(&self) -> Rows<'_, K, V> {
        let inner = match self {
            SmallMap::Small(d) => Iter::Small(d.iter()),
            SmallMap::Large(m) => Iter::Large(m.iter()),
        };
        Rows(inner)
    }
}

impl<K: Serialize, V: Serialize> Serialize for SmallMap<K, V> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_seq(self.iter())
    }
}

pub type Rows96 = SmallMap<u64, [u64; 11]>;
pub type Rows80 = SmallMap<u64, [u64; 9]>;

#[inline(never)]
fn save_all(h: u64, a: &Rows96, b: &Rows80, p: &str) -> anyhow::Result<()> {
    fu::write_value(&a, p)?;
    fu::write_value(&b, p)?;
    fu::write_value(&(h, &a), p)?;
    fu::write_value(&(h, &b), p)
}

fn main() {
    println!("{:?}", fu::compact(black_box(&(1_u64, 2_u64, vec![3_u64]))));
    let p = std::env::args().nth(1).unwrap_or_default();
    let a = SmallMap::Small(VecDeque::new());
    let b = SmallMap::Large(BTreeMap::new());
    println!("{:?}", save_all(black_box(1), black_box(&a), black_box(&b), black_box(&p)));
    let a = SmallMap::Large(BTreeMap::new());
    let b = SmallMap::Small(VecDeque::new());
    println!("{:?}", save_all(black_box(1), black_box(&a), black_box(&b), black_box(&p)));
}
