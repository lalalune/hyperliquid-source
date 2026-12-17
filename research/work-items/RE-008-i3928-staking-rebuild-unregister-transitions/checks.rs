extern crate alloc;
#[path = "logical.rs"]
mod logical;
pub use logical::{Address, BlockingRecord, Status, Validator};
#[path = "representation_unregister.rs"]
mod recovery;
#[path = "retirement_transition.rs"]
mod retirement_transition;
use recovery::{Rows, State};
use retirement_transition::{Followups, History, Retirement};
use std::collections::{BTreeMap, VecDeque};
fn key(n: usize) -> Address {
    let mut k = [0; 20];
    k[16..].copy_from_slice(&(n as u32).to_be_bytes());
    k
}
fn rows<V: Clone>(values: Vec<(Address, V)>, tree: bool, wrap: bool) -> Rows<V> {
    if tree {
        Rows::Tree(values.into_iter().collect())
    } else {
        let mut q = VecDeque::with_capacity(values.len() + 3);
        if wrap && !values.is_empty() {
            for _ in 0..q.capacity() - 1 {
                q.push_back(values[0].clone());
            }
            q.clear();
            // clear resets head; rotate a retained sentinel to force a nonzero head.
            for _ in 0..q.capacity() - 1 {
                q.push_back(values[0].clone());
            }
            while q.len() > 1 {
                q.pop_front();
            }
            for x in values {
                q.push_back(x);
            }
            q.pop_front();
        } else {
            q.extend(values);
        }
        Rows::Compact(q)
    }
}
fn flat<V: Clone>(r: &Rows<V>) -> BTreeMap<Address, V> {
    match r {
        Rows::Tree(t) => t.clone(),
        Rows::Compact(q) => q.iter().cloned().collect(),
    }
}
fn tree<V>(r: &Rows<V>) -> bool {
    matches!(r, Rows::Tree(_))
}
fn fflat(f: &Followups) -> BTreeMap<Address, Retirement> {
    match f {
        Followups::Tree(t) => t.clone(),
        Followups::Compact(q) => q.iter().cloned().collect(),
    }
}
fn logical(s: &State) -> logical::State {
    logical::State {
        blocking_records: flat(&s.blocking),
        validators: flat(&s.validators),
        auxiliary: flat(&s.auxiliary),
        timestamps: flat(&s.timestamps),
        history: match &s.retirement.history {
            History::Compact(q) => q
                .iter()
                .map(|(key, p)| logical::HistoryRow {
                    key: *key,
                    payload: p.to_vec(),
                })
                .collect(),
            History::Tree(t) => t
                .iter()
                .map(|(key, p)| logical::HistoryRow {
                    key: *key,
                    payload: p.to_vec(),
                })
                .collect(),
        },
        related_keys: s.retirement.retired.clone(),
        followups: fflat(&s.retirement.followups)
            .into_iter()
            .map(|(k, v)| {
                (
                    k,
                    logical::Followup {
                        history_key: v.history_key,
                        action_key: v.owner,
                    },
                )
            })
            .collect(),
    }
}
#[test]
fn cross_product_and_sequence() {
    let mut cases = 0;
    let mut wrapped = 0;
    for n in [0, 1, 2, 30, 31, 32, 33, 63, 64, 65] {
        for mask in 0..64 {
            for mode in 0..6 {
                let owner = key(if mode == 1 { n + 5 } else { n / 2 });
                let signer = key(1000);
                let base: Vec<_> = (0..n).map(|i| (key(i), i as u64)).collect();
                let b = base
                    .iter()
                    .map(|(k, _)| {
                        (
                            *k,
                            BlockingRecord {
                                words: [u64::MAX, 2, 3, 4, if mode == 2 { 1 } else { 0 }],
                            },
                        )
                    })
                    .collect();
                let v = base
                    .iter()
                    .map(|(k, _)| {
                        (
                            *k,
                            Validator {
                                related_key: signer,
                                payload: vec![k[19], 7, 8],
                            },
                        )
                    })
                    .collect();
                let a = base
                    .iter()
                    .filter(|(k, _)| mode != 3 || *k != owner)
                    .map(|(k, x)| (*k, [*x, 77]))
                    .collect();
                let t = base
                    .iter()
                    .filter(|(k, _)| mode != 4 || *k != owner)
                    .map(|(k, x)| (*k, [*x, 88, 99]))
                    .collect();
                let mut f: BTreeMap<_, _> = base
                    .iter()
                    .map(|(k, x)| {
                        (
                            *k,
                            Retirement {
                                history_key: *x,
                                owner: *k,
                            },
                        )
                    })
                    .collect();
                if mode == 5 && n > 0 {
                    f.pop_first();
                    f.insert(
                        signer,
                        Retirement {
                            history_key: 9,
                            owner: key(77),
                        },
                    );
                }
                let history = if mask & 32 == 0 {
                    History::Compact([(u64::MAX, [3; 72]), (7, [4; 72])].into())
                } else {
                    History::Tree([(7, [4; 72]), (u64::MAX, [3; 72])].into())
                };
                let mut s = State {
                    blocking: rows(b, mask & 1 != 0, true),
                    validators: rows(v, mask & 2 != 0, true),
                    auxiliary: rows(a, mask & 4 != 0, true),
                    timestamps: rows(t, mask & 8 != 0, true),
                    retirement: retirement_transition::State {
                        history,
                        retired: [signer].into(),
                        followups: if mask & 16 != 0 {
                            Followups::Tree(f)
                        } else {
                            Followups::Compact(f.into_iter().collect())
                        },
                    },
                };
                if let Rows::Compact(q) = &s.validators {
                    if !q.as_slices().1.is_empty() {
                        wrapped += 1;
                    }
                }
                for action in [owner, owner, key(n + 10)] {
                    let before = s.clone();
                    let mut reference = logical(&s);
                    let expected = logical::unregister(&mut reference, action);
                    let fbefore = fflat(&s.retirement.followups);
                    let fwas = matches!(s.retirement.followups, Followups::Tree(_));
                    assert_eq!(s.unregister(action), expected);
                    assert_eq!(logical(&s), reference);
                    if expected != Status::Accepted {
                        assert_eq!(s, before);
                    } else {
                        assert_eq!(s.blocking, before.blocking);
                        assert_eq!(
                            tree(&s.validators),
                            tree(&before.validators) && reference.validators.len() >= 32
                        );
                        assert_eq!(
                            tree(&s.auxiliary),
                            tree(&before.auxiliary) && reference.auxiliary.len() >= 32
                        );
                        assert_eq!(
                            tree(&s.timestamps),
                            tree(&before.timestamps) && reference.timestamps.len() >= 32
                        );
                        let expected_tree = (fwas && fbefore.len() >= 32)
                            || (!fwas && fbefore.len() >= 64 && !fbefore.contains_key(&signer));
                        assert_eq!(
                            matches!(s.retirement.followups, Followups::Tree(_)),
                            expected_tree
                        );
                    }
                    cases += 1;
                }
            }
        }
    }
    assert!(wrapped > 0);
    println!("{cases} full-state transitions; {wrapped} wrapped validator inputs");
}
#[test]
fn tail_distinction_empty_history_and_no_gate_conversion() {
    let k = key(1);
    let mut near = k;
    near[19] = 2;
    let mut s = State {
        blocking: Rows::Tree(BTreeMap::new()),
        validators: Rows::Tree(
            [(
                k,
                Validator {
                    related_key: near,
                    payload: vec![3],
                },
            )]
            .into(),
        ),
        auxiliary: Rows::Tree(BTreeMap::new()),
        timestamps: Rows::Tree(BTreeMap::new()),
        retirement: retirement_transition::State {
            history: History::Compact(VecDeque::new()),
            retired: Default::default(),
            followups: Followups::Tree(BTreeMap::new()),
        },
    };
    if let Rows::Tree(b) = &mut s.blocking {
        b.insert(
            near,
            BlockingRecord {
                words: [0, 0, 0, 0, u64::MAX],
            },
        );
    }
    let blocked = s.clone();
    assert_eq!(s.unregister(near), Status::Blocked);
    assert_eq!(s, blocked);
    if let Rows::Tree(b) = &mut s.blocking {
        b.clear();
    }
    let before = s.clone();
    assert_eq!(s.unregister(near), Status::MissingValidator);
    assert_eq!(s, before);
    assert_eq!(s.unregister(k), Status::Accepted);
    assert_eq!(
        fflat(&s.retirement.followups)[&near],
        Retirement {
            history_key: 0,
            owner: k
        }
    );
    assert!(matches!(s.blocking, Rows::Tree(_)));
    assert!(!tree(&s.auxiliary));
    assert!(!tree(&s.timestamps));
}
