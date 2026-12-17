// Reuse the pinned independent map and observation harness.
#[allow(dead_code)]
mod oracle {
    include!("../compact-i3918/differential.rs");
    use model::rehash::reserve::{Failure, Image, Plan, plan};

    pub fn exercise(n: usize, home: usize, keep: usize, extra: usize, stop: usize) {
        let cap = n * 7 / 8;
        let key = |i: usize| ((home as u64) << 32) + i as u64;
        let mut map = Map::with_capacity_and_hasher(cap, Default::default());
        for i in 0..cap {
            map.insert(key(i), entry(key(i)));
        }
        let ctrl = map.get_key_value(&key(0)).unwrap().0 as *const _ as usize + 64 * (home + 1);
        let mut rows = vec![[0; 64]; n];
        let mut tags = vec![255; n + 16];
        for k in map.keys() {
            tags[index(ctrl, k)] = 128;
        }
        for i in 1..=cap - keep {
            map.remove(&key(i)).unwrap();
        }
        assert_eq!(map.capacity(), keep);
        for (k, row) in &map {
            let i = index(ctrl, k);
            rows[i] = image(*k, row);
            tags[i] = (digest(*k) >> 57) as u8;
        }
        tags.copy_within(..16, n);
        let saved = tags.clone();
        let mut table = Image {
            control: n * 64 + 1024,
            rows: &mut rows,
            guard: Guard {
                controls: &mut tags,
                items: keep,
                growth_left: 0,
            },
        };
        let choice = plan(n - 1, keep, 0, extra);
        let new = match choice {
            Plan::Grow { buckets, .. } => buckets,
            _ => n,
        };
        let mut dest = vec![[0; 64]; new];
        let mut dtags = vec![0; new + 16];
        let mut releases = vec![];
        let mut hashes = vec![];
        WATCH.with_borrow_mut(|w| {
            *w = Some(Watch {
                remaining: stop,
                ..Default::default()
            })
        });
        let actual = catch_unwind(AssertUnwindSafe(|| map.reserve(extra)));
        let w = WATCH.take().unwrap();
        if let Err(e) = &actual {
            assert_eq!(e.downcast_ref::<&str>(), Some(&"hash stop"));
        }
        let result = table.reserve(
            extra,
            |row| {
                let k = u64::from_le_bytes(row[..8].try_into().unwrap());
                hashes.push(k);
                if hashes.len() > stop {
                    Err(())
                } else {
                    Ok(digest(k))
                }
            },
            |b, bytes| {
                assert_eq!(bytes, 65 * b + 16);
                Some(Image {
                    control: b * 64 + 8192,
                    rows: &mut dest,
                    guard: Guard {
                        controls: &mut dtags,
                        items: 0,
                        growth_left: 0,
                    },
                })
            },
            |r| releases.push(r),
        );
        assert_eq!(actual.is_err(), stop < keep);
        assert_eq!(result.is_err(), actual.is_err());
        assert_eq!(hashes, w.hashes);
        assert!(w.drops.is_empty());
        if new == n {
            assert!(releases.is_empty());
        } else {
            let (base, len) = if actual.is_err() {
                (8192, new)
            } else {
                (1024, n)
            };
            assert_eq!(
                releases,
                [SizedRelease {
                    base,
                    bytes: 65 * len + 16,
                    flags: 0
                }]
            );
        }
        assert_eq!(
            (map.len(), map.capacity()),
            (
                table.guard.items,
                table.guard.items + table.guard.growth_left
            )
        );
        // First allocation insertion goes to home. Following migration the first
        // hashed key anchors the new table. Compaction keeps the old allocation.
        let ctrl = if actual.is_ok() && new != n {
            map.get_key_value(&hashes[0]).unwrap().0 as *const _ as usize + 64 * (home + 1)
        } else {
            ctrl
        };
        let mut expected = vec![255; table.rows.len() + 16];
        if actual.is_err() {
            assert_eq!(table.guard.controls, saved);
            expected.copy_from_slice(&saved);
            assert_eq!(table.control, n * 64 + 1024);
        }
        for (k, row) in &map {
            let i = index(ctrl, k);
            expected[i] = (digest(*k) >> 57) as u8;
            assert_eq!(table.rows[i], image(*k, row));
        }
        expected.copy_within(..16, table.rows.len());
        assert_eq!(table.guard.controls, expected);
        if stop == keep {
            println!(
                "n={n} home={home} live={keep} extra={extra} plan={choice:?} capacity={}",
                map.capacity()
            );
        }
    }

    pub fn errors() {
        let mut table = Image {
            control: 0,
            rows: &mut [],
            guard: Guard {
                controls: &mut [],
                items: 0,
                growth_left: 0,
            },
        };
        let mut called = false;
        assert_eq!(
            table.reserve(
                1,
                |_| Ok::<_, ()>(0),
                |n, size| {
                    called = true;
                    assert_eq!((n, size), (4, 276));
                    None
                },
                |_| panic!()
            ),
            Err(Failure::Allocation {
                bytes: 276,
                alignment: 16
            })
        );
        assert!(called);
        assert_eq!(
            table.reserve(
                usize::MAX,
                |_| Ok::<_, ()>(0),
                |_, _| panic!(),
                |_| panic!()
            ),
            Err(Failure::Overflow)
        );
        assert_eq!(
            table.reserve(0, |_| Ok::<_, ()>(0), |_, _| panic!(), |_| panic!()),
            Ok(())
        );
    }
}
fn main() {
    use model::rehash::reserve::{Plan, plan};
    use std::io::BufRead;
    if std::env::args().len() > 1 {
        for line in std::io::stdin().lock().lines() {
            let v: Vec<usize> = line
                .unwrap()
                .split_whitespace()
                .map(|s| s.parse().unwrap())
                .collect();
            println!(
                "{}",
                match plan(v[0], v[1], 0, v[2]) {
                    Plan::Overflow => 0,
                    Plan::Compact => 1,
                    Plan::Grow { bytes, .. } => bytes,
                    Plan::Ready => 2,
                }
            );
        }
        return;
    }
    std::panic::set_hook(Box::new(|e| {
        if e.payload().downcast_ref::<&str>() != Some(&"hash stop") {
            eprintln!("{e}")
        }
    }));
    oracle::errors();
    for (n, h) in [(32, 0), (64, 57), (128, 96), (256, 189)] {
        let half = n * 7 / 16;
        oracle::exercise(n, h, half - 1, 1, half - 1);
        for (keep, extra) in [(half, 1), (2 * half, 1), (half - 1, n * 2)] {
            oracle::exercise(n, h, keep, extra, keep);
            for stop in 0..keep {
                oracle::exercise(n, h, keep, extra, stop);
            }
        }
    }
}
