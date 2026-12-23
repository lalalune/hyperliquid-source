// SPDX-License-Identifier: MIT
#[path = "../src/rest_limits.rs"]
mod rest_limits;

use asset_ntl_fold::{Cache, L1Map, Row, St};
use rest_limits::{check, Decision::*, Limits};
use std::num::NonZeroU64;
use std::sync::atomic::{AtomicUsize, Ordering};

static REPORTS: AtomicUsize = AtomicUsize::new(0);
fn report() {
    REPORTS.fetch_add(1, Ordering::Relaxed);
}

#[test]
fn caller_boundaries() {
    for tree in [false, true] {
        let run = |price, position: Option<i64>, seed: i64, current, delta, asset, size, total| {
            let entries = position.map(|v| (10000, v));
            let positions = if tree {
                L1Map::Large(entries.into_iter().collect())
            } else {
                L1Map::Small(entries.into_iter().collect())
            };
            let st = St {
                a: [0; 2],
                n: 1,
                b: [0; 7],
                base: 1,
                c: [0; 19],
                positions,
                d: [0; 7],
                rows: vec![Row {
                    w: [0; 4],
                    px: 7,
                    z: [0; 7],
                }],
            };
            let cache = Cache {
                px: NonZeroU64::new(price),
                id: 10000,
                other: seed as u64,
            };
            check(
                &st,
                &cache,
                current,
                delta,
                Limits { asset, size, total },
                report,
            )
        };
        // Additional cases derived from decoded #115 branches by packet replay.
        if let Some(path) = std::env::var_os("R44_CASES") {
            for line in std::fs::read_to_string(path).unwrap().lines() {
                let mut fields = line.split_whitespace();
                let current = fields.next().unwrap().parse().unwrap();
                let delta = fields.next().unwrap().parse().unwrap();
                let cap = fields.next().unwrap().parse().unwrap();
                let size = fields.next().unwrap().parse().unwrap();
                let total = fields.next().unwrap().parse().unwrap();
                let expected = fields.next().unwrap();
                let actual = run(3, Some(current), 2, current, delta, Some(cap), size, total);
                assert_eq!(format!("{actual:?}"), expected, "{line}");
            }
            REPORTS.store(0, Ordering::Relaxed);
        }
        let max = i64::MAX;
        let bad = u64::MAX;
        // Single-asset, size and aggregate equalities. Lower one bound at a time.
        assert_eq!(run(3, Some(4), 2, 2, 3, Some(8), 5, 14), Continue);
        assert_eq!(run(3, Some(4), 2, 2, 3, Some(7), 4, 13), AssetLimit);
        assert_eq!(run(3, Some(4), 2, 2, 3, Some(8), 4, bad), SizeLimit);
        assert_eq!(run(3, Some(4), 2, 2, 3, Some(8), 5, 13), TotalLimit);
        assert_eq!(run(0, Some(2), 1, 0, 0, None, 0, 14), TotalLimit);
        // Arithmetic failure precedes unwrap of the corresponding cap.
        assert_eq!(run(2, None, 0, max, 0, Some(bad), 0, 0), AssetLimit);
        assert_eq!(run(1, None, 1, max, 0, Some(bad), 0, 0), AssetLimit);
        assert_eq!(run(2, Some(max), 0, 0, 0, None, 0, bad), TotalLimit);
        assert_eq!(run(1, Some(max), 1, 0, 0, None, 0, bad), TotalLimit);
        assert_eq!(run(bad, None, -1, -1, 0, None, 0, 0), Continue);
        assert_eq!(run(bad, Some(0), -1, -1, 0, None, 0, 0), TotalLimit);
        assert!(std::panic::catch_unwind(|| run(1, None, 0, 0, 0, Some(bad), 0, 0)).is_err());
        assert!(std::panic::catch_unwind(|| run(1, None, 0, 0, 0, None, 0, bad)).is_err());
        assert_eq!(REPORTS.swap(0, Ordering::Relaxed), 0);
        assert_eq!(run(1, None, 0, max, 1, None, max as u64 - 1, 0), SizeLimit);
        assert_eq!(run(1, None, 0, max, 1, None, bad, 0), Continue);
        assert_eq!(run(1, None, 0, i64::MIN, -1, None, 0, 0), Continue);
        assert_eq!(REPORTS.swap(0, Ordering::Relaxed), 3);
    }
}
