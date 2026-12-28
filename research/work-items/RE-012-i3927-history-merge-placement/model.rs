// SPDX-License-Identifier: MIT
//! RE-012 #3927. Offline compiler probe for the two node #115 NV history merges.
#![allow(dead_code)]

mod l1_map;
use l1_map::{Entry, L1Map};
use std::collections::{BTreeSet, btree_set};

type Jail = BTreeSet<[u8; 20]>;

#[derive(Clone)]
struct Stakes(L1Map<[u8; 20], u64>, Jail);

struct History<V> {
    map: L1Map<u64, V>,
    base: u64,
}

impl<V: Clone> History<V> {
    #[inline(never)]
    fn extend(&mut self, rows: &[(u64, V)]) {
        for (round, snapshot) in rows {
            let e = self.map.entry(*round);
            match e {
                Entry::Occupied(stored) => drop(stored.get().clone()),
                Entry::Vacant(_) => {
                    let v = snapshot.clone();
                    let Entry::Vacant(slot) = e else {
                        unreachable!()
                    };
                    slot.insert(v);
                }
            }
        }
        while self.map.len() > 30 {
            self.map.pop_first();
        }
    }
}

// Keep a second iterator user so dying_next remains a distinct helper.
#[inline(never)]
fn release(iter: btree_set::IntoIter<[u8; 20]>) {
    drop(iter);
}

fn main() {
    std::hint::black_box((
        History::<Jail>::extend as *const (),
        History::<Stakes>::extend as *const (),
        release as *const (),
    ));
}
