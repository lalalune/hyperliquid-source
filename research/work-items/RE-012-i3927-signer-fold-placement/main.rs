//! RE-012 #3927. Reconstruct the outer fold with an observable signer union.
#![forbid(unsafe_code)]

#[allow(dead_code)]
#[path = "../RE-012-i3927-gossip-signer-set-fold-543d120/harness/src/main.rs"]
mod prior;
use base::*;
use prior::LocalIter;
use std::collections::BTreeSet;
use std::hint::black_box;
use std::mem::ManuallyDrop;

mod merge {
    use super::*;

    #[inline(never)]
    pub fn insert_keys(iter: Owned<Address, u64>, set: &mut &mut BTreeSet<Address>) {
        base::extend_set(iter, set);
    }
}

fn into_weights(m: L1Map<Address, u64>) -> Owned<Address, u64> {
    ManuallyDrop::into_inner(ManuallyDrop::new(m.into_iter()))
}

pub fn gossip_signer_set_fold(
    set: &mut BTreeSet<Address>,
    rows: &L1Map<u64, Checkpoint>,
    chain: &u8,
    ctx: &Context,
) {
    let it = match rows {
        L1Map::Small(r) => LocalIter::Small(r.iter()),
        L1Map::Large(t) => LocalIter::Large(t.iter()),
    };
    let mut sink = set;
    let receiver = &mut sink;
    let mapped = it.rev().take(2).map(|(_, c)| {
        let m = ManuallyDrop::into_inner(ManuallyDrop::new(weights(c, *chain, ctx)));
        into_weights(m)
    });
    let fold: fn(_, (), _) = black_box(Iterator::fold as fn(_, (), _));
    fold(mapped, (), move |(), iter| {
        merge::insert_keys(iter, receiver)
    });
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
    use std::cell::RefCell;
    use std::collections::{BTreeMap, VecDeque};

    thread_local! {
        static VISITED: RefCell<Vec<(u64, u8)>> = const { RefCell::new(Vec::new()) };
    }

    fn row(tag: u64) -> (u64, Checkpoint) {
        (tag, Checkpoint { rest: [tag; 9] })
    }

    fn project(cp: &Checkpoint, flag: u8) -> L1Map<Address, u64> {
        let tag = cp.rest[0];
        VISITED.with_borrow_mut(|seen| seen.push((tag, flag)));
        if tag == 0 {
            L1Map::Small(VecDeque::new())
        } else if tag % 2 == 0 {
            L1Map::Large(BTreeMap::from([
                (Address([2; 20]), 0),
                (Address([3; 20]), 42),
            ]))
        } else {
            L1Map::Small(VecDeque::from([
                (Address([1; 20]), 5),
                (Address([2; 20]), 9),
            ]))
        }
    }

    fn check(history: L1Map<u64, Checkpoint>, expected: &[u64], keys: &[u8]) {
        let mut set = BTreeSet::from([Address([9; 20])]);
        gossip_signer_set_fold(&mut set, &history, &17, &(project as Context));
        let visited = VISITED.with_borrow_mut(std::mem::take);
        assert_eq!(
            visited,
            expected.iter().map(|t| (*t, 17)).collect::<Vec<_>>()
        );
        assert_eq!(set, keys.iter().map(|k| Address([*k; 20])).collect());
    }

    #[test]
    fn wrapped_history_merges_both_map_variants() {
        let mut q = VecDeque::with_capacity(4);
        for t in 0..q.capacity() {
            q.push_back(row(t as u64));
        }
        q.pop_front();
        q.pop_back();
        q.push_back(row(40));
        q.push_back(row(41));
        assert_eq!(q.as_slices().1.len(), 1);
        check(L1Map::Small(q), &[41, 40], &[1, 2, 3, 9]);
    }

    #[test]
    fn tree_order_and_duplicate_signers() {
        check(
            L1Map::Large(BTreeMap::from([row(7), row(9), row(4)])),
            &[9, 7],
            &[1, 2, 9],
        );
    }

    #[test]
    fn empty_projection_still_consumes_a_row() {
        check(
            L1Map::Small(VecDeque::from([row(1), row(2), row(0)])),
            &[0, 2],
            &[2, 3, 9],
        );
    }

    #[test]
    fn short_histories_preserve_the_seed() {
        check(L1Map::Large(BTreeMap::new()), &[], &[9]);
        check(L1Map::Small(VecDeque::from([row(1)])), &[1], &[1, 2, 9]);
    }
}
