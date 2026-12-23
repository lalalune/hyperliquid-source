// MIT. Synthetic transitions through both rebuilt Rust entry points.
use std::num::NonZeroU64;
use ty::{L1Map, NaiveDateTime, Snapshot, Snapshots, Validator};
use writer::maybe_snapshot;

fn time(secs: u32) -> NaiveDateTime {
    NaiveDateTime {
        ymdf: (1970 << 13) | 16 | 10,
        secs,
        frac: 0,
    }
}

fn snapshot(tree: bool, count: u8, seed: u8) -> Snapshot {
    let rows = (0..count).map(|i| {
        let mut signer = [seed; 20];
        signer[19] = i;
        (
            [i; 32],
            Validator {
                keys: L1Map::Small(Default::default()),
                signer,
                tail: [0; 5],
            },
        )
    });
    Snapshot {
        validators: if tree {
            L1Map::Large(rows.collect())
        } else {
            L1Map::Small(rows.collect())
        },
        time: time(9),
    }
}

fn has(state: &Snapshots, seed: u8, index: u8) -> bool {
    let mut id = [seed; 20];
    id[19] = index;
    reader::is_active_validator(state, &reader::Address::from(id))
}

fn main() {
    let mut cases = 0;
    for outer in [false, true] {
        for inner in [false, true] {
            for count in [0, 2, 3, 4, 31] {
                for force in [0, 1, 255] {
                    for round in [6, 7, 9, u64::MAX] {
                        for secs in [0, 9, 10] {
                            let history =
                                [(7, snapshot(inner, 1, 40)), (8, snapshot(inner, 1, 41))];
                            let mut s = Snapshots {
                                by_epoch: if outer {
                                    L1Map::Large(history.into_iter().collect())
                                } else {
                                    L1Map::Small(history.into_iter().collect())
                                },
                                live: snapshot(inner, count, 42),
                                period: NonZeroU64::new(10).unwrap(),
                                active: 0,
                                next: 7,
                            };
                            assert!(!has(&s, 40, 0));
                            let activate = round != 6 && (count == 3 || force != 0);
                            let commit = activate || (round != 6 && secs == 10);
                            assert_eq!(maybe_snapshot(&mut s, force, &time(secs), round), commit);
                            assert_eq!(s.active, if activate { 7 } else { 0 });
                            assert_eq!(s.next, if commit { round.saturating_add(1) } else { 7 });
                            assert_eq!(s.live.time.secs, if commit { secs } else { 9 });
                            assert_eq!(s.by_epoch.len(), 2 + usize::from(commit && round > 8));
                            if commit {
                                assert_eq!(s.by_epoch.get(&round).unwrap().time.secs, 9);
                            }
                            s.live = snapshot(inner, 1, 99);
                            assert!(!has(&s, 99, 0) && !has(&s, 41, 0));
                            assert_eq!(has(&s, 40, 0), activate && round != 7);
                            assert_eq!(has(&s, 42, 0), activate && round == 7 && count > 0);
                            assert!(!has(&s, 42, count));
                            if count > 0 {
                                assert_eq!(has(&s, 42, count - 1), activate && round == 7);
                            }
                            cases += 1;
                        }
                    }
                }
            }
            // Stop removing at active even when the history still exceeds 1000.
            for active in [1, 2, 3, 999] {
                let rows =
                    (1..=1002).map(|i| (i, snapshot(inner, 1, if i == active { 50 } else { 51 })));
                let mut s = Snapshots {
                    by_epoch: if outer {
                        L1Map::Large(rows.collect())
                    } else {
                        L1Map::Small(rows.collect())
                    },
                    live: snapshot(inner, 3, 52),
                    period: NonZeroU64::new(10).unwrap(),
                    active,
                    next: 1003,
                };
                assert!(!maybe_snapshot(&mut s, 255, &time(9), 1003));
                assert!(maybe_snapshot(&mut s, 0, &time(10), 1003));
                let first = active.min(4);
                assert_eq!(s.by_epoch.first_key(), Some(&first));
                assert_eq!(s.by_epoch.len() as u64, 1004 - first);
                assert!(has(&s, 50, 0) && !has(&s, 52, 0));
                cases += 1;
            }
        }
    }
    println!("PASS {cases} synthetic transitions");
}
