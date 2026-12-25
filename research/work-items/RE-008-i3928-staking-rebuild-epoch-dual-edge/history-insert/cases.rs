// MIT. Synthetic epoch histories, no chain inputs.
use std::{collections::VecDeque, num::NonZeroU64};
use ty::{L1Map, NaiveDateTime, Snapshot, Snapshots};

fn time(secs: u32) -> NaiveDateTime {
    NaiveDateTime {
        ymdf: (1970 << 13) | 26,
        secs,
        frac: 0,
    }
}
fn value(i: u32) -> Snapshot {
    Snapshot {
        validators: L1Map::Small(VecDeque::new()),
        time: time(i),
    }
}
fn main() {
    let mut tested = 0;
    for n in [0, 1, 30, 31, 32, 33, 62, 63, 64, 65, 100] {
        for tree in [false, true] {
            for key in 0..=2 * n + 2 {
                let rows = (1..=n).map(|i| (2 * i, value(i as u32)));
                let by_epoch = if tree {
                    L1Map::Large(rows.collect())
                } else {
                    let mut q = VecDeque::with_capacity(n as usize + 1);
                    for _ in 0..n / 2 {
                        q.push_back((0, value(0)));
                    }
                    q.extend(rows.clone().take((n - n / 2) as usize));
                    q.drain(..(n / 2) as usize);
                    q.extend(rows.skip((n - n / 2) as usize));
                    if n >= 30 {
                        assert!(!q.as_slices().1.is_empty());
                    }
                    L1Map::Small(q)
                };
                let mut s = Snapshots {
                    by_epoch,
                    live: value(555),
                    period: NonZeroU64::new(1).unwrap(),
                    active: 0,
                    next: 0,
                };
                let hit = key != 0 && key <= 2 * n && key % 2 == 0;
                assert!(writer::maybe_snapshot(&mut s, 1, &time(600), key));
                let large = matches!(s.by_epoch, L1Map::Large(_));
                assert_eq!(
                    large,
                    if tree { n >= 32 } else { n >= 64 && !hit },
                    "{n} {tree} {key}"
                );
                assert_eq!(s.by_epoch.len(), (n + u64::from(!hit)) as usize);
                assert_eq!(s.by_epoch.get(&key).unwrap().time.secs, 555);
                for i in 1..=n {
                    let expected = if 2 * i == key { 555 } else { i as u32 };
                    assert_eq!(s.by_epoch.get(&(2 * i)).unwrap().time.secs, expected);
                }
                let old = s.by_epoch.insert(key, value(777)).unwrap();
                assert_eq!(old.time.secs, 555);
                assert_eq!(s.by_epoch.get(&key).unwrap().time.secs, 777);
                tested += 1;
            }
        }
    }
    println!("PASS {tested} histories with replacement");
}
