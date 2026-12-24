//! MIT. Executable check only: collect from both forms and print the rows.
use crate::*;
use chrono::{DateTime, TimeDelta};

fn both<K: Ord, V>(rows: impl Fn() -> Vec<(K, V)>) -> [L1Map<K, V>; 2] {
    [L1Map::Small(rows().into()), L1Map::Large(rows().into_iter().collect())]
}

pub fn check() {
    for n in [0u64, 1, 5, 40] {
        // Milliseconds from far before the epoch to after it, plus a part below one millisecond.
        let millis = |i: u64| -70_000_000_000_000 + i as i64 * 9_000_000_000_001;
        let stamps = || {
            (0..n).map(|i| {
                let time = DateTime::from_timestamp_millis(millis(i)).unwrap().naive_utc() + TimeDelta::nanoseconds(999);
                ([i as u8; 20], Stamped { value: i * 3, time })
            }).collect()
        };
        for map in both(stamps) {
            let rows = times(&map);
            println!("times {}", rows.iter().map(|r| format!("{}:{}:{}", r.0, r.1, r.2[19])).collect::<Vec<_>>().join(" "));
        }
        for map in both(|| (0..n).map(|i| (i, Row([i; 20]))).collect()) {
            let rows = filtered(&map, &0, &7);
            println!("rows {}", rows.iter().map(|r| r.words[10].to_string()).collect::<Vec<_>>().join(" "));
            assert!(rows.iter().all(|r| r.text.is_empty()));
        }
    }
}
