// SPDX-License-Identifier: MIT
use super::*;
use books::{OracleKind, Special};
use std::collections::{BTreeMap, VecDeque};

// Deliberately distinct values for every default/override pair. Compare all
// floating-point bits, including signed zero and a noncanonical NaN payload.
fn select(mask: u8, d: Config, c: Config) -> (Change, Config) {
    let mut want = d;
    let mut change = Change {
        mode: None,
        n: None,
        tolerance: None,
        enabled: None,
        other: None,
    };
    if mask & 1 != 0 {
        want.mode = c.mode;
        change.mode = Some(c.mode);
    }
    if mask & 2 != 0 {
        want.n = c.n;
        change.n = Some(c.n);
    }
    if mask & 4 != 0 {
        want.tolerance = c.tolerance;
        change.tolerance = Some(c.tolerance);
    }
    if mask & 8 != 0 {
        want.enabled = c.enabled;
        change.enabled = Some(c.enabled);
    }
    if mask & 16 != 0 {
        want.other = c.other;
        change.other = Some(c.other);
    }
    (change, want)
}

fn check(got: Config, want: Config) {
    assert_eq!(got.n, want.n);
    assert_eq!(got.mode, want.mode);
    assert_eq!(got.tolerance.to_bits(), want.tolerance.to_bits());
    assert_eq!((got.enabled, got.other), (want.enabled, want.other));
}

pub fn run(f: fn(&Policies, Key) -> Config) {
    let keys = [
        Key::Special(Special::UsdtUsdcPx),
        Key::Special(Special::NativePx),
        Key::Perp(7, OracleKind::Spot),
        Key::Perp(7, OracleKind::Mark),
        Key::Perp(7, OracleKind::ExternalPerp),
    ];
    let modes = [Mode::Enable, Mode::Auto, Mode::Disable];
    let mut hits = 0usize;
    let mut misses = 0usize;
    for i in 0..3 {
        let d = Config {
            mode: modes[i],
            n: usize::MAX,
            tolerance: -0.,
            enabled: i == 0,
            other: i != 0,
        };
        let v = Config {
            mode: modes[(i + 1) % 3],
            n: 0,
            tolerance: f64::from_bits(0x7ff8_1234_0000_0001),
            enabled: !d.enabled,
            other: !d.other,
        };
        let (decoy, _) = select(
            31,
            d,
            Config {
                n: 222,
                tolerance: 0.25,
                ..d
            },
        );
        for tree in [false, true] {
            let blank = if tree {
                Map::Tree(BTreeMap::new())
            } else {
                Map::Small(VecDeque::new())
            };
            let policies = Policies {
                changes: blank,
                default: d,
            };
            check(f(&policies, keys[0]), d);
            misses += 1;
            for mask in 0..32 {
                let (change, want) = select(mask, d, v);
                for selected in keys {
                    let rows = keys.map(|k| (k, if k == selected { change } else { decoy }));
                    let changes = if tree {
                        let mut t: BTreeMap<_, _> = rows.into_iter().collect();
                        for j in 10..35 {
                            t.insert(Key::Perp(j, OracleKind::Spot), decoy);
                        }
                        Map::Tree(t)
                    } else {
                        let mut q = VecDeque::with_capacity(6);
                        q.push_back((Key::Perp(40, OracleKind::Mark), decoy));
                        for row in rows.into_iter().rev() {
                            q.push_front(row);
                        }
                        assert!(!q.as_slices().1.is_empty());
                        Map::Small(q)
                    };
                    let policies = Policies {
                        changes,
                        default: d,
                    };
                    check(f(&policies, selected), want);
                    check(f(&policies, Key::Perp(8, OracleKind::Spot)), d);
                    hits += 1;
                    misses += 1;
                }
            }
        }
    }
    println!("hits={hits} misses={misses} five-field masks=32");
}
