//! RE-010, node 115. Layout hypothesis for the register_validator insertion.
use std::collections::{btree_map, BTreeMap, VecDeque};

type Key = [u8; 32];
type Address = [u8; 20];

pub enum Weights {
    Small(VecDeque<(Address, u64)>),
    Large(BTreeMap<Address, u64>),
}

pub struct Value(pub Weights, pub Address, pub Address);
type Queue = VecDeque<(Key, Value)>;

pub enum Slot<'a> {
    Small(&'a mut Queue, usize, Key),
    Tree(btree_map::VacantEntry<'a, Key, Value>),
}

pub enum Stored<'a> {
    Small(&'a mut Queue, usize),
    Tree(btree_map::OccupiedEntry<'a, Key, Value>),
}

pub struct Occupied<'a>(pub Stored<'a>);

#[inline(never)]
pub fn store(slot: Slot, value: Value) -> Occupied {
    Occupied(match slot {
        Slot::Small(q, i, k) => {
            q.insert(i, (k, value));
            Stored::Small(q, i)
        }
        Slot::Tree(t) => Stored::Tree(t.insert_entry(value)),
    })
}

// Separate users keep both standard-library operations out of line.
pub fn tree(t: btree_map::VacantEntry<Key, Value>, v: Value) -> btree_map::OccupiedEntry<Key, Value> {
    t.insert_entry(v)
}

pub fn queue(q: &mut Queue, i: usize, k: Key, v: Value) {
    q.insert(i, (k, v))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample(byte: u8) -> Value {
        Value(Weights::Small(VecDeque::from([([byte; 20], 1)])), [byte; 20], [byte + 1; 20])
    }

    #[test]
    fn layouts_and_deque_edges() {
        use std::mem::{offset_of, size_of};
        assert_eq!((size_of::<Slot>(), size_of::<Occupied>()), (64, 32));
        assert_eq!((size_of::<Value>(), size_of::<(Key, Value)>()), (72, 104));
        assert_eq!((offset_of!(Value, 1), offset_of!(Value, 2)), (32, 52));
        let mut q = Queue::new();
        for (i, b) in [(0, 2), (0, 0), (1, 1), (3, 3)] {
            let Stored::Small(rows, ix) = store(Slot::Small(&mut q, i, [b; 32]), sample(b)).0
                else { panic!() };
            assert_eq!(ix, i);
            assert_eq!(rows[ix].0, [b; 32]);
            assert_eq!(rows[ix].1.2, [b + 1; 20]);
        }
        assert_eq!(q.iter().map(|r| r.0[0]).collect::<Vec<_>>(), [0, 1, 2, 3]);
    }

    #[test]
    fn tree_leaf_and_split() {
        let mut tree = BTreeMap::new();
        for b in 0..16 {
            let btree_map::Entry::Vacant(t) = tree.entry([b; 32]) else { panic!() };
            let Stored::Tree(o) = store(Slot::Tree(t), sample(b)).0 else { panic!() };
            assert_eq!(o.key(), &[b; 32]);
            let Weights::Small(weights) = &o.get().0 else { panic!() };
            assert_eq!(weights.front(), Some(&([b; 20], 1)));
            o.into_mut().1 = [99; 20];
            assert_eq!(tree[&[b; 32]].1, [99; 20]);
        }
    }

    #[test]
    #[should_panic]
    fn past_end() {
        let mut q = Queue::new();
        store(Slot::Small(&mut q, 1, [0; 32]), sample(0));
    }
}
