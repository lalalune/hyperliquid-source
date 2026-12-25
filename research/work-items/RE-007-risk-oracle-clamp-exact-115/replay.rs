// SPDX-License-Identifier: MIT
//! Replay the #115 synthetic inputs interpreted by RE-007-risk-oracle-115/vectors.py.
use super::*;
use std::mem::{offset_of, size_of};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::Ordering;
use support::ALERTS;

const DAY: i32 = 0xf6401a;

/// The target's packed calendar day (year << 13 | ordinal << 4 | flags) and clock.
fn time(day: i32, secs: u32, nanos: u32) -> NaiveDateTime {
    let date = chrono::NaiveDate::from_yo_opt(day >> 13, (day >> 4 & 511) as u32).unwrap();
    date.and_time(chrono::NaiveTime::from_num_seconds_from_midnight_opt(secs, nanos).unwrap())
}

fn map<K: Ord, V>(tree: bool, rows: Vec<(K, V)>) -> L1Map<K, V> {
    if tree {
        L1Map::Tree(rows.into_iter().collect())
    } else {
        let mut d = std::collections::VecDeque::with_capacity(12);
        if !rows.is_empty() {
            let mut it = rows.into_iter();
            d.push_front(it.next().unwrap());
            d.extend(it);
        }
        L1Map::Small(d)
    }
}

fn parse(s: &str) -> impl Iterator<Item = Vec<&str>> {
    s.split(';')
        .filter(|x| *x != "-")
        .map(|record| record.split(',').collect())
}

fn number(s: &str) -> f64 {
    f64::from_bits(u64::from_str_radix(s, 16).unwrap())
}
fn message(a: Vec<&str>) -> String {
    let cap = (a[4] != "-").then(|| number(a[4]));
    format!(
        "Mark price clamped asset={} mark_price={} clamped_mark_price={} external_perp_price={} max_mark_price={:?}",
        a[0],
        number(a[1]),
        number(a[2]),
        number(a[3]),
        cap
    )
}

fn count_rows<K, V>(m: &L1Map<K, V>) -> usize {
    match m {
        L1Map::Small(d) => d.len(),
        L1Map::Tree(t) => t.len(),
    }
}

#[test]
fn layouts() {
    assert_eq!(size_of::<(usize, (Option<i64>, f64))>(), 32);
    assert_eq!(offset_of!((Option<i64>, f64), 1), 16);
    assert_eq!(offset_of!(Oracle, settings), 88);
    assert_eq!(offset_of!(Oracle, on), 138);
    assert_eq!(offset_of!(Oracle, excluded), 304);
    assert_eq!(offset_of!(Oracle, caps), 336);
    assert_eq!(offset_of!(Oracle, timers), 368);
    assert_eq!(size_of::<Price>(), 32);
    assert_eq!(offset_of!(Price, time), 16);
    assert_eq!(offset_of!(Meta, dex), 80);
    assert_eq!(offset_of!(Asset, decimals), 29);
    assert_eq!(offset_of!(Settings, on), 33);
    assert_eq!(size_of::<Settings>(), 40);
    assert_eq!(size_of::<(Key, Timer)>(), 48);
}

#[test]
fn replay_target_rows() {
    let (first, old) = (time(DAY, 10, 0), time(DAY, 12, 345));
    let mut count = 0;
    for line in include_str!("../RE-007-risk-oracle-115/vectors.tsv")
        .lines()
        .skip(1)
    {
        let f: Vec<_> = line.split('\t').collect();
        assert_eq!(f.len(), 19);
        let tree = f[1] == "tree";
        let mode = f[2].parse().unwrap();
        let now = time(
            f[4].parse().unwrap(),
            f[5].parse().unwrap(),
            f[6].parse().unwrap(),
        );
        let stamp = |v: &str| match v {
            "now" => Some(now),
            "old" => Some(old),
            "first" => Some(first),
            "-" => None,
            _ => panic!("bad stamp"),
        };
        let price = || Price {
            px: 0,
            other: 42,
            time: old,
            tail: 0,
        };
        let mut rows: Vec<_> = (0..f[7].parse().unwrap())
            .map(|_| [price(), price(), price()])
            .collect();
        let mut meta = Meta {
            assets: (0..f[9].parse().unwrap())
                .map(|_| Asset {
                    head: [0; 29],
                    decimals: 0,
                    tail: [0; 2],
                })
                .collect(),
            other: [0; 7],
            dex: f[8].parse().unwrap(),
        };
        let (mut settings, mut excluded, mut caps, mut inputs, mut timers) =
            (vec![], vec![], vec![], vec![], vec![]);
        for r in parse(f[13]) {
            let k: usize = r[0].parse().unwrap();
            let which = Key::Perp(k, Kind::Mark);
            if let Some(row) = rows.get_mut(k % 10_000) {
                row[1].px = r[1].parse().unwrap();
                row[2].px = r[2].parse().unwrap();
            }
            if let Some(entry) = meta.assets.get_mut(k % 10_000) {
                entry.decimals = r[9].parse().unwrap();
            }
            let value = (r[4] != "-").then(|| r[4].parse().unwrap());
            inputs.push((k, (value, number(r[3]))));
            if r[5] != "-" {
                // The caps are nonzero in this source's type; see README for cap zero.
                caps.push((k, r[5].parse().unwrap()));
            }
            if r[6] == "1" {
                excluded.push((k, 0));
            }
            if r[7] != "-" {
                let active = match r[7] {
                    "0" => Some(false),
                    "1" => Some(true),
                    "2" => None,
                    _ => panic!("setting"),
                };
                settings.push((
                    which,
                    Settings {
                        head: [0; 4],
                        a: 0,
                        on: active,
                        tail: [0; 6],
                    },
                ));
            }
            if r[8] != "-" {
                timers.push((
                    which,
                    Timer {
                        limit: number(r[8]),
                        first: (f[11] == "0").then_some(first),
                        last: Some(old),
                    },
                ));
            }
        }
        let mut o = Oracle {
            rows,
            prefix: [0; 8],
            settings: map(tree, settings),
            gap: [0; 18],
            on: f[3] == "1",
            opaque: [0; 165],
            excluded: map(tree, excluded),
            caps: map(tree, caps),
            timers: map(false, timers),
        };
        let before = ALERTS.load(Ordering::Relaxed);
        let mut log = Vec::with_capacity(if f[10] == "1" { 0 } else { 12 });
        let result = catch_unwind(AssertUnwindSafe(|| {
            let inputs = Inputs {
                map: map(tree, inputs),
            };
            o.batch(mode, &now, &meta, inputs, &mut log);
        }));
        let status = match result {
            Ok(()) => "ok",
            Err(p) => {
                let msg = p
                    .downcast_ref::<&str>()
                    .copied()
                    .or_else(|| p.downcast_ref::<String>().map(String::as_str))
                    .unwrap();
                if msg.contains("unwrap") {
                    "163"
                } else if msg.contains("subtract with overflow") {
                    "287"
                } else {
                    panic!("{line}: {msg}");
                }
            }
        };
        assert_eq!(status, f[14], "{line}");
        for e in parse(f[15]) {
            let mark = &o.rows[e[0].parse::<usize>().unwrap()][1];
            assert_eq!(
                (mark.px, mark.time, mark.other),
                (e[1].parse().unwrap(), stamp(e[2]).unwrap(), 42),
                "{line}"
            );
        }
        assert_eq!(count_rows(&o.timers), parse(f[16]).count(), "{line}");
        for t in parse(f[16]) {
            let timer = o
                .timers
                .get(&Key::Perp(t[0].parse().unwrap(), Kind::Mark))
                .unwrap();
            assert_eq!(
                (timer.limit.to_bits(), timer.first, timer.last),
                (number(t[1]).to_bits(), stamp(t[2]), stamp(t[3])),
                "{line}"
            );
        }
        assert_eq!(log, parse(f[17]).map(message).collect::<Vec<_>>(), "{line}");
        assert_eq!(
            ALERTS.load(Ordering::Relaxed) - before,
            f[18].parse::<usize>().unwrap(),
            "{line}"
        );
        count += 1;
    }
    assert_eq!(count, 258);
}
