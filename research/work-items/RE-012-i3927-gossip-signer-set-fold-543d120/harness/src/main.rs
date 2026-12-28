//! Clean-room reconstruction of node #115 gossip signer-set fold (`0x543d120..0x543d2a3`, 387 B, NO-LSDA). MIT.
#![forbid(unsafe_code)]

use base::*;
use std::collections::{BTreeSet, btree_map, vec_deque};
use std::hint::black_box;
use std::mem::ManuallyDrop;

mod helpers_bt {
    use base::Checkpoint;
    use std::collections::btree_map;
    use std::hint::black_box;

    /// Stand-in for `<btree_map::Iter<u64, Checkpoint> as DoubleEndedIterator>::next_back` (`0x514e680`).
    #[inline(never)]
    pub fn bt_next_back_cp<'a>(
        it: &mut btree_map::Iter<'a, u64, Checkpoint>,
    ) -> Option<(&'a u64, &'a Checkpoint)> {
        black_box(it.next_back())
    }
}

mod helpers_fold {
    use base::{Address, Owned};
    use std::collections::BTreeSet;
    use std::hint::black_box;

    /// Stand-in for `<Map<Owned<Address, u64>, _> as Iterator>::fold` (`0x543d2b0`, matched in `RE-012-i3927-node-runtime-1226-peers`).
    #[inline(never)]
    pub fn inner_fold_opaque(iter: Owned<Address, u64>, set: &mut BTreeSet<Address>) {
        black_box((iter, set));
    }
}

pub enum LocalIter<'a> {
    Small(vec_deque::Iter<'a, (u64, Checkpoint)>),
    Large(btree_map::Iter<'a, u64, Checkpoint>),
}

impl<'a> Iterator for LocalIter<'a> {
    type Item = (&'a u64, &'a Checkpoint);

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::Small(r) => r.next().map(|(k, v)| (k, v)),
            Self::Large(t) => t.next(),
        }
    }
}

impl<'a> DoubleEndedIterator for LocalIter<'a> {
    #[inline]
    fn next_back(&mut self) -> Option<Self::Item> {
        match self {
            Self::Small(r) => r.next_back().map(|(k, v)| (k, v)),
            Self::Large(t) => helpers_bt::bt_next_back_cp(t),
        }
    }
}

fn make_iter(rows: &L1Map<u64, Checkpoint>) -> LocalIter<'_> {
    match rows {
        L1Map::Small(r) => LocalIter::Small(r.iter()),
        L1Map::Large(t) => LocalIter::Large(t.iter()),
    }
}

fn conv_owned(m: L1Map<Address, u64>) -> Owned<Address, u64> {
    let o = m.into_iter();
    ManuallyDrop::into_inner(ManuallyDrop::new(o))
}

/// Instantiates `<Map<Take<Rev<LocalIter>>, _> as Iterator>::fold` matching node #115 `0x543d120..0x543d2a3`.
pub fn gossip_signer_set_fold(
    set: &mut BTreeSet<Address>,
    rows: &L1Map<u64, Checkpoint>,
    chain: &u8,
    ctx: &Context,
) {
    let it = make_iter(rows).rev().take(2).map(|(_, c)| {
        let m = ManuallyDrop::into_inner(ManuallyDrop::new(weights(c, *chain, ctx)));
        conv_owned(m)
    });
    let f: fn(_, (), _) = black_box(Iterator::fold as fn(_, (), _));
    f(it, (), move |(), iter| helpers_fold::inner_fold_opaque(iter, set));
}

fn main() {
    black_box(
        gossip_signer_set_fold
            as fn(&mut BTreeSet<Address>, &L1Map<u64, Checkpoint>, &u8, &Context),
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::{BTreeMap, VecDeque};

    fn cp(tag: u64) -> Checkpoint {
        Checkpoint { rest: [tag; 9] }
    }

    fn addr(b: u8) -> Address {
        Address([b; 20])
    }

    #[test]
    fn small_ring_rev_take_two_order() {
        let mut dq = VecDeque::new();
        dq.push_back((10, cp(1)));
        dq.push_back((20, cp(2)));
        dq.push_back((30, cp(3)));
        let rows = L1Map::Small(dq);
        let picked: Vec<(u64, u64)> = make_iter(&rows)
            .rev()
            .take(2)
            .map(|(k, c)| (*k, c.rest[0]))
            .collect();
        assert_eq!(picked, vec![(30, 3), (20, 2)]);
    }

    #[test]
    fn large_btree_rev_take_two_order() {
        let mut bt = BTreeMap::new();
        bt.insert(100, cp(10));
        bt.insert(200, cp(20));
        bt.insert(300, cp(30));
        let rows = L1Map::Large(bt);
        let picked: Vec<(u64, u64)> = make_iter(&rows)
            .rev()
            .take(2)
            .map(|(k, c)| (*k, c.rest[0]))
            .collect();
        assert_eq!(picked, vec![(300, 30), (200, 20)]);
    }

    #[test]
    fn empty_and_single_row_bounds() {
        let empty: L1Map<u64, Checkpoint> = L1Map::Small(VecDeque::new());
        assert_eq!(make_iter(&empty).rev().take(2).count(), 0);

        let mut one = BTreeMap::new();
        one.insert(7, cp(77));
        let single = L1Map::Large(one);
        let picked: Vec<u64> = make_iter(&single).rev().take(2).map(|(_, c)| c.rest[0]).collect();
        assert_eq!(picked, vec![77]);
    }

    #[test]
    fn conv_owned_preserves_small_and_large_entries() {
        let mut dq = VecDeque::new();
        dq.push_back((addr(1), 10));
        dq.push_back((addr(2), 20));
        let small_keys: BTreeSet<Address> = conv_owned(L1Map::Small(dq)).map(|(a, _)| a).collect();
        assert_eq!(small_keys, BTreeSet::from([addr(1), addr(2)]));

        let mut bt = BTreeMap::new();
        bt.insert(addr(3), 30);
        bt.insert(addr(4), 40);
        let large_keys: BTreeSet<Address> = conv_owned(L1Map::Large(bt)).map(|(a, _)| a).collect();
        assert_eq!(large_keys, BTreeSet::from([addr(3), addr(4)]));
    }
}
