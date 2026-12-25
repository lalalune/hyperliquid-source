// SPDX-License-Identifier: MIT
use base::{Address, L1Map};
use std::collections::{BTreeSet, VecDeque};
use vote_quorum_probe::{quorum_28aa050, Share, Sig, Votes, Weights};

fn key(i: u16) -> Address {
    let mut k = [0x89; 20];
    k[18..].copy_from_slice(&i.to_be_bytes());
    Address(k)
}

fn map<T>(rows: impl Iterator<Item = (Address, T)>, tree: bool) -> L1Map<Address, T> {
    if tree {
        return L1Map::Large(rows.collect());
    }
    // Position the first element at the end of a nonempty ring.
    let mut rows = rows;
    let mut ring = VecDeque::with_capacity(rows.size_hint().0 + 1);
    if let Some(first) = rows.next() {
        ring.push_front(first);
        ring.extend(rows);
        if ring.len() > 1 {
            assert!(!ring.as_slices().1.is_empty());
        }
    }
    L1Map::Small(ring)
}

fn check(weights: &[usize], first: &[u16], second: &[u16], q: f64, expected: bool) {
    let members: BTreeSet<_> = [key(500), key(501)].into();
    for flags in 0..8 {
        let votes = |ids: &[u16], mask| {
            map(
                ids.iter().map(|&i| {
                    (
                        key(i),
                        Sig {
                            r: [0; 4],
                            s: [0; 4],
                            v: 0,
                        },
                    )
                }),
                flags & mask != 0,
            )
        };
        let v = Votes {
            first: votes(first, 1),
            second: votes(second, 2),
        };
        let w = Weights(map(
            weights.iter().enumerate().map(|(i, &x)| (key(i as u16), x)),
            flags & 4 != 0,
        ));
        assert_eq!(
            quorum_28aa050(&v, &w, &Share(q), &&members),
            expected,
            "flags={flags}"
        );
    }
}

#[test]
fn independent_projections() {
    check(&[7, 3], &[0], &[500], 0.25, true);
    check(&[7, 3], &[0], &[0], 0.25, false);
    check(&[7, 3], &[0], &[500], 0.5, false);
    check(&[7, 3], &[0], &[500, 501], 0.5, true);
    check(&[7, 3], &[0], &[], -0.0, true);
    check(&[7, 3], &[0], &[500, 501], f64::NAN, false);
    check(&[2, 1], &[0, 8, 9, 10], &[], -0.0, false);
    check(&[], &[], &[], 0.0, false);
}

#[test]
fn wide_and_saturated() {
    let m = usize::MAX;
    check(&[m - 1, 2], &[0, 1], &[], 0.0, true);
    check(&[m / 3 * 2, m], &[0], &[], 0.0, false);
    check(&[m / 3 * 2 + 1, m], &[0], &[], 0.0, true);
    check(&[1; 60], &(0..40).collect::<Vec<_>>(), &[500], 0.25, false);
    check(&[1; 60], &(0..41).collect::<Vec<_>>(), &[500], 0.25, true);
}
