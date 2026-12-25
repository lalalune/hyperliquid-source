// SPDX-License-Identifier: MIT
//! Replay the #115 synthetic inputs interpreted by vectors.py.
use super::*;
use std::cell::Cell;
use std::mem::{offset_of, size_of};
use std::panic::{AssertUnwindSafe, catch_unwind};

const DAY: i32 = 0xf6401a;
const FIRST: Time = Time(NonZeroI32::new(DAY).unwrap(), 10, 0);
const OLD: Time = Time(NonZeroI32::new(DAY).unwrap(), 12, 345);

thread_local! { static ALERTS:Cell<usize> = const { Cell::new(0) }; }

pub(super) unsafe fn alert(code: u8) {
    assert_eq!(code, 8);
    ALERTS.set(ALERTS.get() + 1);
}

// These fixtures occupy 1970-01-01 and the next calendar day, without
// leap seconds. The interpreter evaluates chrono 0x162a290 independently.
pub(super) unsafe fn elapsed(now: &Time, start: &Time) -> (i64, i32) {
    let ordinal = |t: &Time| {
        assert_eq!(t.0.get() >> 13, 1970);
        assert!(t.1 < 86400 && t.2 < 1_000_000_000);
        i64::from((t.0.get() >> 4) & 511)
    };
    let secs = (ordinal(now) - ordinal(start)) * 86_400 + i64::from(now.1) - i64::from(start.1);
    let nanos = now.2 as i32 - start.2 as i32;
    (
        secs + i64::from(nanos.div_euclid(1_000_000_000)),
        nanos.rem_euclid(1_000_000_000),
    )
}

fn map<K: Ord, V>(tree: bool, rows: Vec<(K, V)>) -> L1Map<K, V> {
    if tree {
        L1Map::Large(rows.into_iter().collect())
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

#[test]
fn layouts() {
    assert_eq!(size_of::<(usize, (Option<i64>, f64))>(), 32);
    assert_eq!(offset_of!((usize, (Option<i64>, f64)), 1), 8);
    assert_eq!(offset_of!((Option<i64>, f64), 1), 16);
    assert_eq!(offset_of!(Oracle, settings), 88);
    assert_eq!(offset_of!(Oracle, default), 138);
    assert_eq!(offset_of!(Oracle, excluded), 304);
    assert_eq!(offset_of!(Oracle, caps), 336);
    assert_eq!(offset_of!(Oracle, timers), 368);
    assert_eq!(size_of::<Price>(), 32);
    assert_eq!(offset_of!(Price, time), 16);
    assert_eq!(offset_of!(Meta, 2), 80);
    assert_eq!(offset_of!(Settings, 1), 33);
    assert_eq!(size_of::<Settings>(), 40);
    assert_eq!(size_of::<(Key, Timer)>(), 48);
    assert_eq!(offset_of!(Timer, 1), 8);
    assert_eq!(offset_of!(Timer, 2), 20);
}

#[test]
fn replay_target_rows() {
    let mut count = 0;
    for line in include_str!("vectors.tsv").lines().skip(1) {
        let f: Vec<_> = line.split('\t').collect();
        assert_eq!(f.len(), 19);
        let tree = f[1] == "tree";
        let mode = f[2].parse().unwrap();
        let now = Time(
            NonZeroI32::new(f[4].parse().unwrap()).unwrap(),
            f[5].parse().unwrap(),
            f[6].parse().unwrap(),
        );
        let stamp = |v: &str| match v {
            "now" => Some(now),
            "old" => Some(OLD),
            "first" => Some(FIRST),
            "-" => None,
            _ => panic!("bad stamp"),
        };
        let price = Price {
            px: 0,
            daily: 42,
            time: OLD,
            tail: 0,
        };
        let mut rows = vec![[price; 3]; f[7].parse().unwrap()];
        let mut meta = Meta(
            vec![[0; 32]; f[9].parse().unwrap()],
            [0; 7],
            f[8].parse().unwrap(),
        );
        let (mut settings, mut excluded, mut caps, mut inputs, mut timers) =
            (vec![], vec![], vec![], vec![], vec![]);
        for r in parse(f[13]) {
            let k: usize = r[0].parse().unwrap();
            let which = Key::Perp(k, Kind::Mark);
            if let Some(row) = rows.get_mut(k % 10_000) {
                row[1].px = r[1].parse().unwrap();
                row[2].px = r[2].parse().unwrap();
            }
            if let Some(entry) = meta.0.get_mut(k % 10_000) {
                entry[29] = r[9].parse().unwrap();
            }
            let value = (r[4] != "-").then(|| r[4].parse().unwrap());
            inputs.push((k, (value, number(r[3]))));
            if r[5] != "-" {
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
                settings.push((which, Settings([0; 33], active, [0; 6])));
            }
            if r[8] != "-" {
                timers.push((
                    which,
                    Timer(number(r[8]), (f[11] == "0").then_some(FIRST), Some(OLD)),
                ));
            }
        }
        let mut o = Oracle {
            rows,
            prefix: [0; 8],
            settings: map(tree, settings),
            gap: [0; 18],
            default: f[3] == "1",
            opaque: [0; 165],
            excluded: map(tree, excluded),
            caps: map(tree, caps),
            timers: map(false, timers),
        };
        ALERTS.set(0);
        let mut log = Vec::with_capacity(if f[10] == "1" { 0 } else { 12 });
        let result = catch_unwind(AssertUnwindSafe(|| unsafe {
            clamp(&mut o, mode, &now, &meta, map(tree, inputs), &mut log);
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
                (mark.px, mark.time, mark.daily),
                (e[1].parse().unwrap(), stamp(e[2]).unwrap(), 42),
                "{line}"
            );
        }
        assert_eq!(o.timers.len(), parse(f[16]).count(), "{line}");
        for t in parse(f[16]) {
            let timer = o
                .timers
                .get(&Key::Perp(t[0].parse().unwrap(), Kind::Mark))
                .unwrap();
            assert_eq!(
                (timer.0.to_bits(), timer.1, timer.2),
                (number(t[1]).to_bits(), stamp(t[2]), stamp(t[3])),
                "{line}"
            );
        }
        assert_eq!(log, parse(f[17]).map(message).collect::<Vec<_>>(), "{line}");
        assert_eq!(ALERTS.get(), f[18].parse::<usize>().unwrap(), "{line}");
        count += 1;
    }
    assert_eq!(count, 258);
}
