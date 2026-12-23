// L1Map and Tree adapted from RE-002-i3929-json-collect-seq-p10 (MIT).
#[cfg(bare)]
type Cap = u64;
#[cfg(not(bare))]
type Cap = Option<u64>;
use serde::{Serialize, Serializer};
use std::collections::{btree_map, BTreeMap, VecDeque};
use std::hint::black_box;
/// Sorted map kept as a ring while small and as a tree when large; written as pairs.
pub enum L1Map<K, V> {
    Ring(VecDeque<(K, V)>),
    Tree(BTreeMap<K, V>),
}
/// Tree iterator whose step stays out of line, as btree_map::Iter::next does in the node,
/// where many callers share each instance.
pub struct Tree<'a, K, V>(btree_map::Iter<'a, K, V>);
impl<'a, K, V> Iterator for Tree<'a, K, V> {
    type Item = (&'a K, &'a V);
    #[inline(never)]
    fn next(&mut self) -> Option<Self::Item> {
        self.0.next()
    }
    fn size_hint(&self) -> (usize, Option<usize>) {
        self.0.size_hint()
    }
}

pub enum Iter<'a, K, V> {
    Ring(std::collections::vec_deque::Iter<'a, (K, V)>),
    Tree(Tree<'a, K, V>),
}
impl<'a, K, V> Iterator for Iter<'a, K, V> {
    type Item = (&'a K, &'a V);

    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::Ring(it) => it.next().map(|(k, v)| (k, v)),
            Self::Tree(it) => it.next(),
        }
    }
    fn size_hint(&self) -> (usize, Option<usize>) {
        match self {
            Self::Ring(it) => it.size_hint(),
            Self::Tree(it) => it.size_hint(),
        }
    }
}
impl<K, V> L1Map<K, V> {
    pub fn iter(&self) -> impl Iterator<Item = (&K, &V)> {
        match self {
            Self::Ring(r) => Iter::Ring(r.iter()),
            Self::Tree(t) => Iter::Tree(Tree(t.iter())),
        }
    }
}
impl<K: Serialize, V: Serialize> Serialize for L1Map<K, V> {
    #[inline]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_seq(self.iter())
    }
}

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[derive(Serialize)]
pub enum Inner {
    One(L1Map<String, u64>),
    Two(L1Map<String, u8>),
    Three(L1Map<String, Cap>),
    Four(L1Map<String, bool>),
    Five(L1Map<u64, bool>),
    Six(L1Map<String, Option<String>>),
    Seven(L1Map<String, String>),
    Eight(L1Map<String, u32>),
    Nine(L1Map<String, i64>),
    Ten(L1Map<String, u64>),
}
#[derive(Serialize)]
#[serde(tag = "type")]
pub enum Action {
    Deploy(Inner),
    Vote(Inner),
}
struct Displayed<'a>(&'a u64);
impl Serialize for Displayed<'_> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self.0)
    }
}
fn main() {
    black_box(Vec::<u64>::reserve as fn(&mut Vec<u64>, usize));
    macro_rules! hold {
        ($t:ty) => {
            black_box(serde_json::to_vec::<$t> as fn(&_) -> _);
            black_box(serde_json::to_vec_pretty::<$t> as fn(&_) -> _);
        };
    }
    hold!(Action);
    hold!(Displayed);
    hold!(L1Map<String,u64>);
    hold!(L1Map<String,u8>);
    hold!(L1Map<String,Cap>);
    hold!(L1Map<String,bool>);
    hold!(L1Map<u64,bool>);
    hold!(L1Map<String,Option<String>>);
    hold!(L1Map<String,String>);
    hold!(L1Map<String,u32>);
    hold!(L1Map<String,i64>);
}
