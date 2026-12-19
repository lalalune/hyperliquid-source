//! The window part of node #115's begin_block 0x54a9c70 new-day step with the
//! user visits run, from
//! `research/work-items/RE-008-node115-begin-block-user-windows/verify.py`.
//! Each vector gives today and the stored day, then the dex window, the dex
//! users' windows (`|`-separated), the spot window and the spot users'
//! windows, each `r head cap entries` (small form) or `t entries` (B-tree);
//! then the cutoff, the rebuilds in order and the four groups after.
use exchange::begin_block::{
    begin_block_new_day_windows, DayMap, DayOwner, DayVisit, DayWindow, NewDay,
};
use std::collections::BTreeMap;

const VECTORS: &str = include_str!("data/begin_block_user_windows_115.tsv");

fn hex(text: &str) -> u64 {
    u64::from_str_radix(text.trim_start_matches("0x"), 16).unwrap()
}

fn entries(list: &str) -> Vec<(i32, [u64; 2])> {
    if list == "-" {
        return vec![];
    }
    list.split(',')
        .map(|e| {
            let (k, v) = e.split_once('=').unwrap();
            (hex(k) as u32 as i32, [hex(v), hex(v) ^ 0xffff])
        })
        .collect()
}

/// A map in the target's form; a deque gets the target's capacity and head.
fn map(field: &str) -> DayMap {
    let parts: Vec<&str> = field.split(' ').collect();
    match parts[0] {
        "t" => DayMap::Tree(entries(parts[1]).into_iter().collect::<BTreeMap<_, _>>()),
        "r" => {
            let (head, cap): (usize, usize) =
                (parts[1].parse().unwrap(), parts[2].parse().unwrap());
            let kept = entries(parts[3]);
            let mut deque = DayWindow::with_capacity(cap);
            assert_eq!(deque.capacity(), cap);
            for _ in 0..head {
                deque.push_back((0, [0; 2]));
                deque.pop_front();
            }
            deque.extend(kept.iter().copied());
            assert_eq!(deque.capacity(), cap);
            if cap > 0 {
                assert_eq!(deque.as_slices().0.len(), kept.len().min(cap - head));
            }
            DayMap::Small(deque)
        }
        other => panic!("form {other}"),
    }
}

fn maps(field: &str) -> Vec<DayMap> {
    if field == "-" {
        vec![]
    } else {
        field.split('|').map(map).collect()
    }
}

fn list<'a>(items: impl Iterator<Item = (&'a i32, &'a [u64; 2])>) -> String {
    let shown: Vec<String> = items
        .map(|(k, v)| format!("{:x}={:x}", *k as u32, v[0]))
        .collect();
    if shown.is_empty() {
        "-".to_string()
    } else {
        shown.join(",")
    }
}

/// `head` is the input's head for an untouched small window; a rebuilt one
/// starts at 0.
fn show(map: &DayMap, head: &str) -> String {
    match map {
        DayMap::Small(d) => format!(
            "r {head} {} {}",
            d.capacity(),
            list(d.iter().map(|(k, v)| (k, v)))
        ),
        DayMap::Tree(t) => format!("t {}", list(t.iter())),
    }
}

fn show_all(maps: &[DayMap], inputs: &[&str], rebuilt: bool) -> String {
    if maps.is_empty() {
        return "-".to_string();
    }
    maps.iter()
        .zip(inputs)
        .map(|(m, input)| {
            let head = if rebuilt {
                "0"
            } else {
                input.split(' ').nth(1).unwrap_or("0")
            };
            show(m, head)
        })
        .collect::<Vec<_>>()
        .join("|")
}

fn run(vectors: &str) -> (usize, Vec<String>) {
    let mut failed = vec![];
    let mut count = 0;
    for line in vectors.lines() {
        let f: Vec<&str> = line.split('\t').collect();
        assert_eq!(f.len(), 13, "{line}");
        let (today, last) = (hex(f[1]) as u32 as i32, hex(f[2]) as u32 as i32);
        let mut dexes = [DayOwner {
            window: map(f[3]),
            users: maps(f[4]),
        }];
        let mut spot = DayOwner {
            window: map(f[5]),
            users: maps(f[6]),
        };
        let mut visits = vec![];
        let outcome = begin_block_new_day_windows(last, today, &mut dexes, &mut spot, |v, cut| {
            let cut = cut as u32;
            visits.push(match v {
                DayVisit::Dex(i) => format!("dex{i}:{cut:#x}"),
                DayVisit::DexUser(_, j) => format!("du{j}:{cut:#x}"),
                DayVisit::Spot => format!("spot:{cut:#x}"),
                DayVisit::SpotUser(j) => format!("su{j}:{cut:#x}"),
            })
        });
        assert_ne!(outcome, NewDay::CutoffOverflow, "{line}");
        let rebuilt = matches!(outcome, NewDay::Rolled { .. });
        let cutoff = match outcome {
            NewDay::Rolled { cutoff } => format!("{:#x}", cutoff as u32),
            _ => "-".to_string(),
        };
        let dex_users_in: Vec<&str> = f[4].split('|').collect();
        let spot_users_in: Vec<&str> = f[6].split('|').collect();
        let got = [
            cutoff,
            if visits.is_empty() {
                "-".to_string()
            } else {
                visits.join(",")
            },
            show_all(std::slice::from_ref(&dexes[0].window), &[f[3]], rebuilt),
            show_all(&dexes[0].users, &dex_users_in, rebuilt),
            show_all(std::slice::from_ref(&spot.window), &[f[5]], rebuilt),
            show_all(&spot.users, &spot_users_in, rebuilt),
        ]
        .join("\t");
        let want = f[7..].join("\t");
        if got != want {
            failed.push(format!("{line}\n  rust {got}"));
        }
        count += 1;
    }
    (count, failed)
}

#[test]
fn user_windows_match_the_target() {
    let (count, failed) = run(VECTORS);
    assert_eq!(count, 42);
    assert!(failed.is_empty(), "{failed:#?}");
}

#[test]
fn edited_user_window_vectors_are_detected() {
    // A kept 32-entry tree claimed small, and a user visit dropped.
    let line = VECTORS
        .lines()
        .find(|l| l.starts_with("tree-t32\t"))
        .unwrap();
    let after: Vec<&str> = line.split('\t').collect();
    let tree = after[10];
    assert!(tree.starts_with("t "), "{tree}");
    let small = format!("r 0 32 {}", &tree[2..]);
    let edits = [
        (line.to_string(), line.replacen(tree, &small, 1)),
        (",du0:0xfcf5ad,spot".to_string(), ",spot".to_string()),
    ];
    for (from, to) in edits {
        assert!(VECTORS.contains(&from), "{from}");
        let (_, failed) = run(&VECTORS.replacen(&from, &to, 1));
        assert_eq!(failed.len(), 1, "{from}");
    }
}
