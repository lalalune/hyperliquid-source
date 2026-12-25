// MIT. Adapted from RE-009-node115-abci-history-split-search/split.rs and
// RE-007-risk-spot-split/split.rs. Pair fields are opaque layout stand-ins.
use std::collections::{BTreeMap, VecDeque};

#[cfg(not(test))]
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

type Value = (u64, u64);
type Row = (i32, Value);
type Tree = BTreeMap<i32, Value>;

pub enum L1Map<K, V> {
    Ring(VecDeque<(K, V)>),
    Tree(BTreeMap<K, V>),
}

impl L1Map<i32, Value> {
    fn demote(&mut self) {
        if let Self::Tree(tree) = self
            && tree.len() < 32
        {
            *self = Self::Ring(std::mem::take(tree).into_iter().collect());
        }
    }

    /// Mutate this map to keep the strict prefix. Return the inclusive suffix.
    #[inline(never)]
    pub fn split_off(&mut self, bound: &i32) -> Self {
        let mut suffix = match self {
            Self::Ring(rows) => {
                let cut = rows.partition_point(|(key, _)| key < bound);
                Self::Ring(rows.split_off(cut))
            }
            Self::Tree(tree) => Self::Tree(tree.split_off(bound)),
        };
        self.demote();
        suffix.demote();
        suffix
    }
}

fn main() {
    use std::hint::black_box;
    // Keep shared BTreeMap specializations visible during ThinLTO.
    black_box(Tree::append as fn(&mut _, &mut _));
    black_box(Tree::from_iter::<Vec<Row>> as fn(_) -> _);
    black_box(Tree::from_iter::<std::vec::IntoIter<Row>> as fn(_) -> _);
    black_box(L1Map::<i32, Value>::split_off as fn(_, _) -> _);
}

#[cfg(test)]
mod cases;
