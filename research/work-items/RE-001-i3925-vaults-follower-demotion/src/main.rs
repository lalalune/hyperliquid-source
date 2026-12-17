// SPDX-License-Identifier: MIT
#![forbid(unsafe_code)]
use std::collections::{BTreeMap, VecDeque, btree_map};
use std::hint::black_box;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

type Account = [u8; 20];
#[cfg(not(feature = "plain"))]
type Marker = std::num::NonZeroU32;
#[cfg(feature = "plain")]
type Marker = u32;

// Only the layout and the zero niche are inferred. Other payload bytes
// are opaque, including the first 12-byte copy made during insertion.
#[repr(C)]
#[derive(Debug, PartialEq, Eq, Clone)]
struct State {
    words: [u64; 3],
    first: [u32; 3],
    marker: Marker,
    tail: [u32; 2],
}

#[inline(never)]
fn demote(tree: BTreeMap<Account, State>) -> VecDeque<(Account, State)> {
    tree.into_iter().collect()
}

fn main() {
    black_box(demote as fn(_) -> _);
    black_box(std::mem::drop::<btree_map::IntoIter<Account, State>> as fn(_));
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn row_layout() {
        assert_eq!(size_of::<State>(), 48);
        assert_eq!(std::mem::offset_of!(State, marker), 36);
        assert_eq!(size_of::<(Account, State)>(), 72);
        assert_eq!(std::mem::offset_of!((Account, State), 1), 24);
    }

    #[test]
    fn ordered_rows_survive_demotion() {
        for n in [0u8, 1, 11, 12, 31] {
            let tree: BTreeMap<_, _> = (0..n)
                .rev()
                .map(|k| {
                    let v = u32::from(k);
                    let state = State {
                        words: [u64::from(k), u64::MAX, 0],
                        first: [v, v + 1, v + 2],
                        marker: (v + 1).try_into().unwrap(),
                        tail: [u32::MAX - v, v],
                    };
                    ([k; 20], state)
                })
                .collect();
            let rows = demote(tree.clone());
            assert_eq!(rows.len(), usize::from(n));
            for (i, (key, value)) in rows.iter().enumerate() {
                assert_eq!(key, &[i as u8; 20]);
                assert_eq!(value, &tree[key]);
            }
        }
    }
}
