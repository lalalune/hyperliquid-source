// MIT. Synthetic epoch transitions only.
use std::num::NonZeroU64;
use ty::{L1Map, NaiveDateTime, Snapshot, Snapshots, Validator};

fn date(secs: u32) -> NaiveDateTime {
    NaiveDateTime {
        ymdf: (1970 << 13) | 26,
        secs,
        frac: 0,
    }
}

fn main() {
    assert_eq!(size_of::<([u8; 20], u64)>(), 32);
    assert_eq!(size_of::<([u8; 32], Validator)>(), 104);
    let mut count = 0;
    for n in [0u8, 1, 11, 12, 31, 32, 63, 64, 130] {
        for tree in [false, true] {
            for outer in [false, true] {
                let rows = (0..3u8).map(|i| {
                    let entries = (0..n).map(|j| ([j; 20], u64::MAX - u64::from(i) - u64::from(j)));
                    let keys = if tree {
                        L1Map::Large(entries.collect())
                    } else {
                        L1Map::Small(entries.collect())
                    };
                    (
                        [i; 32],
                        Validator {
                            keys,
                            signer: [i; 20],
                            tail: [0; 5],
                        },
                    )
                });
                let validators = if outer {
                    L1Map::Large(rows.collect())
                } else {
                    L1Map::Small(rows.collect())
                };
                let mut s = Snapshots {
                    by_epoch: L1Map::Small(Default::default()),
                    live: Snapshot {
                        validators,
                        time: date(5),
                    },
                    period: NonZeroU64::new(60).unwrap(),
                    active: 0,
                    next: 7,
                };
                assert!(!writer::maybe_snapshot(&mut s, 1, &date(6), 6));
                assert_eq!(s.by_epoch.len(), 0);
                assert!(writer::maybe_snapshot(&mut s, 0, &date(6), 7));
                assert_eq!((s.active, s.next), (7, 8));
                s.live.validators = L1Map::Small(Default::default());
                assert!(!writer::maybe_snapshot(&mut s, 1, &date(59), 8));
                assert!(writer::maybe_snapshot(&mut s, 0, &date(60), 8));
                assert_eq!(s.by_epoch.get(&8).unwrap().validators.len(), 0);
                let saved = s.by_epoch.get(&7).unwrap();
                assert_eq!(saved.time.secs, 5);
                for i in 0..3u8 {
                    let v = saved.validators.get(&[i; 32]).unwrap();
                    assert_eq!(v.signer, [i; 20]);
                    assert_eq!(v.keys.len(), n as usize);
                    assert!(v.keys.get(&[n; 20]).is_none());
                    for j in 0..n {
                        assert_eq!(
                            v.keys.get(&[j; 20]),
                            Some(&(u64::MAX - u64::from(i) - u64::from(j)))
                        );
                    }
                }
                count += 1;
            }
        }
    }
    println!("{count} snapshot histories passed");
}
