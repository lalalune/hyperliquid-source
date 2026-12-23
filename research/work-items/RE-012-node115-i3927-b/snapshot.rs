// SPDX-License-Identifier: MIT
use std::collections::{BTreeMap, VecDeque};

type Part = [u8; 20];

#[derive(Clone)]
pub enum Rows {
    Ring(VecDeque<(Part, Part)>),
    Tree(BTreeMap<Part, Part>),
}

#[derive(Clone)]
#[repr(C)]
pub struct Snapshot {
    before: [u64; 2],
    rows: Rows,
    after: [u64; 2],
}

#[repr(C)]
pub struct State {
    opaque: [u8; 0x6a8],
    lock_word: u64,
    snapshot: Snapshot,
}

// Caller supplies a read borrow for the duration of the clone.
#[unsafe(no_mangle)]
pub fn snapshot(state: &State) -> Snapshot {
    state.snapshot.clone()
}

#[unsafe(no_mangle)]
pub fn release(value: Snapshot) {
    drop(value)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn copy(rows: Rows) -> Snapshot {
        let state = State {
            opaque: [0; 0x6a8],
            lock_word: 16,
            snapshot: Snapshot {
                before: [1, 2],
                rows,
                after: [7, 8],
            },
        };
        let result = snapshot(&state);
        assert_eq!(result.before, [1, 2]);
        assert_eq!(result.after, [7, 8]);
        result
    }

    #[test]
    fn wrapped_ring() {
        let mut q = VecDeque::with_capacity(4);
        for i in 0..6 {
            if i >= 4 {
                q.pop_front();
            }
            q.push_back(([i; 20], [9; 20]));
        }
        assert!(!q.as_slices().1.is_empty());
        let Rows::Ring(r) = copy(Rows::Ring(q)).rows else {
            panic!()
        };
        assert_eq!(r.iter().map(|p| p.0[0]).collect::<Vec<_>>(), [2, 3, 4, 5]);
        assert!(r.as_slices().1.is_empty());
    }

    #[test]
    fn empty_leaf_and_internal() {
        for n in [0, 1, 11, 12, 35] {
            let t = (0..n).rev().map(|i| ([i; 20], [i + 1; 20])).collect();
            let Rows::Tree(r) = copy(Rows::Tree(t)).rows else {
                panic!()
            };
            assert_eq!(r.len(), n as usize);
            for i in 0..n {
                assert_eq!(r[&[i; 20]], [i + 1; 20]);
            }
        }
    }
}

const _: () = {
    assert!(size_of::<Rows>() == 32);
    assert!(size_of::<Snapshot>() == 64);
    assert!(std::mem::offset_of!(State, snapshot) == 0x6b0);
};
