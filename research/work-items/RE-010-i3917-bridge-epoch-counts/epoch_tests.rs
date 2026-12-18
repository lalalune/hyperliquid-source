use super::*;

fn map<K: Ord, V>(tree: bool, rows: Vec<(K, V)>) -> L1Map<K, V> {
    if tree {
        L1Map::Large(rows.into_iter().collect())
    } else {
        L1Map::Small(rows.into())
    }
}

fn check<V: Clone>(value: V, stride: usize) {
    type Item<V> = Record<(), Digest, NoVoter, V>;
    assert_eq!(std::mem::size_of::<(u64, Item<V>)>(), 48);
    assert_eq!(std::mem::offset_of!(Item<V>, status), 32);
    assert_eq!(std::mem::size_of::<((), Votes<Digest, NoVoter, V>)>(), 64);
    assert_eq!(std::mem::size_of::<(Digest, V)>(), stride);
    let who = Signer::First(Digest([7; 32]));
    let miss = Signer::First(Digest([8; 32]));
    for inner in [false, true] {
        for members in [false, true] {
            let record = |closed| {
                let votes = Votes {
                    first: map(members, vec![(Digest([7; 32]), value.clone())]),
                    second: L1Map::<NoVoter, V>::default(),
                };
                Record {
                    status: if closed { Status::Done(()) } else { Status::Open },
                    votes: map(inner, vec![((), votes)]),
                }
            };
            for outer in [false, true] {
                for closed in [false, true] {
                    let rows = map(outer, vec![(0u64, record(closed))]);
                    assert_eq!(tally::count(&rows, &who), usize::from(!closed));
                    assert_eq!(tally::count(&rows, &miss), 0);
                }
            }
            for n in [0u64, 2198, 2199, 2200] {
                let rows = (0..=n).map(|i| (i, record(i == 0))).collect();
                let count = tally::count(&map(true, rows), &who);
                assert_eq!(count, n as usize);
                assert_eq!(count >= MAX, n > 2199);
            }
        }
    }
}

#[test]
fn vote_rows() {
    check((), 32);
}

#[test]
fn signature_rows() {
    check(Signature([0; 9]), 104);
}

#[test]
fn outer_overflow() {
    assert_eq!([usize::MAX - 1, 2, 1].into_iter().sat_sum(), usize::MAX);
}
