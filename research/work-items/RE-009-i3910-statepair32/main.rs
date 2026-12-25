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
    Large(Tree<'a, K, V>),
}

impl<'a, K, V> Iterator for Iter<'a, K, V> {
    type Item = (&'a K, &'a V);
    fn size_hint(&self) -> (usize, Option<usize>) {
        match self {
            Iter::Small(i) => i.size_hint(),
            Iter::Large(i) => i.size_hint(),
        }
    }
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
    fn size_hint(&self) -> (usize, Option<usize>) {
        self.0.size_hint()
    }
    fn next(&mut self) -> Option<Self::Item> {
        self.0.next()
    }
}

impl<K, V> SmallMap<K, V> {
    pub fn iter(&self) -> Rows<'_, K, V> {
        let inner = match self {
            SmallMap::Small(d) => Iter::Small(d.iter()),
            SmallMap::Large(m) => Iter::Large(Tree(m.iter())),
        };
        Rows(inner)
    }
}

impl<K: Serialize, V: Serialize> Serialize for SmallMap<K, V> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_seq(self.iter())
    }
}

mod book;
type Core = book::Snapshot<book::order::Order>;
type Wide = book::Snapshot<book::order::OrderWithPriority>;
const _: () = {
    assert!(std::mem::size_of::<(Symbol, Core)>() == 96);
    assert!(std::mem::size_of::<(Symbol, Wide)>() == 96);
};
#[derive(Serialize)]
pub struct Symbol(String);
type Books<O> = SmallMap<Symbol, O>;
#[inline(never)]
#[no_mangle]
pub fn save_core(h: u64, rows: &Books<Core>, p: &str) -> anyhow::Result<()> {
    fu::write_value(&rows, p)?;
    fu::write_value(&(h, &rows), p)
}
#[inline(never)]
#[no_mangle]
pub fn save_wide(h: u64, rows: &Books<Wide>, p: &str) -> anyhow::Result<()> {
    fu::write_value(&rows, p)?;
    fu::write_value(&(h, &rows), p)
}
struct Stamp(u64);
impl Serialize for Stamp {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(&self.0)
    }
}
fn main() {
    let _ = black_box(serde_json::to_vec_pretty(&Stamp(black_box(1))));
    println!("{:?}", fu::compact(black_box(&(1_u64, 2_u64, vec![3_u64]))));
    let p = std::env::args().nth(1).unwrap_or_default();
    let a: Books<Core> = SmallMap::Small(VecDeque::new());
    let b: Books<Wide> = SmallMap::Large(BTreeMap::new());
    println!(
        "{:?}",
        save_core(black_box(1), black_box(&a), black_box(&p))
    );
    println!(
        "{:?}",
        save_wide(black_box(1), black_box(&b), black_box(&p))
    );
}

pub struct Tree<'a, K, V>(btree_map::Iter<'a, K, V>);
impl<'a, K, V> Iterator for Tree<'a, K, V> {
    type Item = (&'a K, &'a V);
    fn size_hint(&self) -> (usize, Option<usize>) {
        self.0.size_hint()
    }
    #[inline(never)]
    fn next(&mut self) -> Option<Self::Item> {
        self.0.next()
    }
}
