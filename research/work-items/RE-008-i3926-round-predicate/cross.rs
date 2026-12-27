// SPDX-License-Identifier: MIT
use base::l1_map::L1Map;
use chrono::{NaiveDate, NaiveDateTime, TimeDelta};
use cons::ema::TimedEma;
use cons::rounds::{EVENTS, Round, Stats, retain};
use node115_latency_ema_projection::{Key, Record, project_row};
fn record(stats: &Stats) -> Record {
    let (num, denom) = base::pair(stats.ema.tracker());
    Record { num, denom }
}
use std::collections::{BTreeSet, VecDeque};

const CASES: &str = include_str!("cases.tsv");

fn at(nanos: i64) -> NaiveDateTime {
    NaiveDate::from_ymd_opt(2024, 1, 1)
        .unwrap()
        .and_hms_opt(0, 1, 40)
        .unwrap()
        + TimeDelta::nanoseconds(nanos)
}

fn key(id: u8) -> Key {
    let mut k = [0; 20];
    k[19] = id;
    k
}

fn map<K: Ord, V>(rows: Vec<(K, V)>, tree: bool, head: usize) -> L1Map<K, V> {
    if tree {
        return L1Map::Large(rows.into_iter().collect());
    }
    let len = rows.len();
    let mut ring = VecDeque::with_capacity(8);
    let (front, back): (Vec<_>, Vec<_>) =
        rows.into_iter().enumerate().partition(|(i, _)| *i < head);
    ring.extend(back.into_iter().map(|(_, x)| x));
    for (_, pair) in front.into_iter().rev() {
        ring.push_front(pair);
    }
    if head > 0 && len > head {
        assert_eq!(ring.as_slices().1.len(), len - head);
    }
    L1Map::Small(ring)
}

fn list(s: &str) -> impl Iterator<Item = &str> {
    s.split(',').filter(|item| *item != "-")
}

fn joined(fields: Vec<String>) -> String {
    if fields.is_empty() {
        "-".to_owned()
    } else {
        fields.join(",")
    }
}

fn bits(value: f64) -> String {
    format!("{:016x}", value.to_bits())
}

#[test]
fn clock_to_projection_matches_the_instruction_model() {
    let mut checks = 0;
    for line in CASES.lines() {
        let [
            name,
            now,
            start,
            prev,
            count,
            votes,
            members,
            kept,
            logs,
            projected,
        ]: [&str; 10] = line.split('\t').collect::<Vec<_>>().try_into().unwrap();
        let previous = prev.parse().unwrap();
        let members: BTreeSet<_> = list(members).map(|s| key(s.parse().unwrap())).collect();
        for mode in 0..8 {
            let rows = (0..count.parse::<u64>().unwrap())
                .map(|j| {
                    let time = at(j as i64 * 1_000_000_000);
                    let votes = list(votes)
                        .map(|item| {
                            let (k, ns) = item.split_once(':').unwrap();
                            (
                                key(k.parse().unwrap()),
                                time + TimeDelta::nanoseconds(ns.parse().unwrap()),
                            )
                        })
                        .collect();
                    (
                        7 + j,
                        Round {
                            at: time,
                            id: 0,
                            users: map(votes, mode & 2 != 0, 1),
                        },
                    )
                })
                .collect();
            let mut rounds = map(rows, mode & 4 != 0, 0);
            let stats = (1..=4)
                .map(|who| {
                    (
                        key(who),
                        Stats {
                            latest: (previous != 0).then_some(0.75),
                            ema: TimedEma::new(1., at(-60_000_000_000)),
                            round: previous,
                            last: at(-2_000_000_000),
                        },
                    )
                })
                .collect();
            let mut all = map(stats, mode & 1 != 0, 2);
            let mut lines = Vec::new();
            let mut out = L1Map::new();
            retain(
                &mut rounds,
                &at(now.parse().unwrap()),
                &members,
                &at(start.parse().unwrap()),
                &mut all,
                &mut out,
            );
            for (key_text, number, latency, stamp) in EVENTS.take() {
                assert_eq!(stamp, at((number - 7) as i64 * 1_000_000_000));
                let k = (1..=4)
                    .find(|n| format!("{:?}", key(*n)) == key_text)
                    .unwrap();
                lines.push(format!("{}:{}:{}", k, number, bits(latency)));
            }
            assert_eq!(rounds.is_large(), name == "keep-tree" && mode & 4 != 0);
            let ids = rounds.iter().map(|(n, _)| n.to_string()).collect();
            assert_eq!(joined(ids), kept, "{name} {mode}");
            assert_eq!(joined(lines), logs, "{name} {mode}");
            let values = all
                .iter()
                .map(|(k, stats)| {
                    let latest = stats.latest.map(bits).unwrap_or_else(|| "-".into());
                    let last = (stats.last - at(0)).num_nanoseconds().unwrap();
                    let record = record(stats);
                    let row = project_row(k, Some(record)).unwrap().unwrap();
                    assert_eq!(row.key, *k);
                    format!(
                        "{}:{}:{}:{}:{}:{}:{}",
                        k[19],
                        stats.round,
                        latest,
                        last,
                        bits(record.num),
                        bits(record.denom),
                        bits(row.value)
                    )
                })
                .collect();
            assert_eq!(joined(values), projected, "{name} {mode}");
            assert_eq!(
                project_row(&key(5), all.get(&key(5)).map(record)).unwrap(),
                None
            );
            checks += 1;
        }
    }
    assert_eq!(checks, 112);
}
