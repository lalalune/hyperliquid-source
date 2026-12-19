//! The new-day step of node #115's begin_block 0x54a9c70 (0x54acb72..0x54acdf4),
//! run from its entry by
//! `research/work-items/RE-008-node115-begin-block-new-day/new_day.py`.
//! Each vector gives today and the stored day, the dex and spot windows as
//! (head, capacity, entries), the number of dex rows, and what the target
//! left: outcome, cutoff, calls, both windows and the rows.
use exchange::begin_block::{begin_block_new_day, DayWindow, NewDay};

const VECTORS: &str = include_str!("data/begin_block_new_day_115.tsv");

fn hex(text: &str) -> u64 {
    u64::from_str_radix(text.trim_start_matches("0x"), 16).unwrap()
}

/// A deque with the target's physical layout: the same capacity and head.
fn window(field: &str) -> DayWindow {
    let mut parts = field.splitn(3, ' ');
    let head: usize = parts.next().unwrap().parse().unwrap();
    let cap: usize = parts.next().unwrap().parse().unwrap();
    let entries: Vec<(i32, [u64; 2])> = match parts.next().unwrap() {
        "-" => vec![],
        list => list
            .split(',')
            .map(|e| {
                let (k, v) = e.split_once('=').unwrap();
                (hex(k) as u32 as i32, [hex(v), hex(v) ^ 0xffff])
            })
            .collect(),
    };
    let mut deque = DayWindow::with_capacity(cap);
    assert_eq!(deque.capacity(), cap);
    for _ in 0..head {
        deque.push_back((0, [0; 2]));
        deque.pop_front();
    }
    deque.extend(entries.iter().copied());
    assert_eq!(deque.capacity(), cap);
    if cap > 0 {
        assert_eq!(deque.as_slices().0.len(), entries.len().min(cap - head));
    }
    deque
}

fn show(deque: &DayWindow) -> String {
    let entries: Vec<String> = deque
        .iter()
        .map(|(k, v)| format!("{:x}={:x}", *k as u32, v[0]))
        .collect();
    format!(
        "{} {}",
        deque.capacity(),
        if entries.is_empty() {
            "-".to_string()
        } else {
            entries.join(",")
        }
    )
}

fn rows(count: usize) -> Vec<[u64; 12]> {
    (0..count as u64)
        .map(|i| std::array::from_fn(|j| 0x1000 * (i + 1) + j as u64))
        .collect()
}

fn run(vectors: &str) -> (usize, Vec<String>) {
    let mut failed = vec![];
    let mut count = 0;
    for line in vectors.lines() {
        let f: Vec<&str> = line.split('\t').collect();
        assert_eq!(f.len(), 12, "{line}");
        let (today, last) = (hex(f[1]) as u32 as i32, hex(f[2]) as u32 as i32);
        let mut dex = [window(f[3])];
        let mut spot = window(f[4]);
        let mut dex_rows = [rows(f[5].parse().unwrap())];
        let outcome = begin_block_new_day(last, today, &mut dex, &mut spot, &mut dex_rows);
        let (kind, cutoff, calls) = match outcome {
            NewDay::Same => ("done", "-".to_string(), "-".to_string()),
            NewDay::CutoffOverflow => ("panic", "-".to_string(), "-".to_string()),
            NewDay::Rolled { cutoff } => (
                "done",
                format!("{:#x}", cutoff as u32),
                format!(
                    "dex0:{0:#x},dex_users,spot:{0:#x},spot_users",
                    cutoff as u32
                ),
            ),
        };
        let (dex_out, spot_out) = (show(&dex[0]), show(&spot));
        let shown_rows: Vec<String> = dex_rows[0]
            .iter()
            .map(|r| {
                r.iter()
                    .map(|w| format!("{w:x}"))
                    .collect::<Vec<_>>()
                    .join(".")
            })
            .collect();
        let shown_rows = if shown_rows.is_empty() {
            "-".to_string()
        } else {
            shown_rows.join(",")
        };
        // After a rebuild the target's head is 0; an untouched window keeps its head.
        let head = |field: &str, rebuilt: bool| {
            if rebuilt {
                "0".to_string()
            } else {
                field.split(' ').next().unwrap().to_string()
            }
        };
        let rebuilt = matches!(outcome, NewDay::Rolled { .. });
        let got = [
            kind.to_string(),
            cutoff,
            calls,
            format!("{} {}", head(f[3], rebuilt), dex_out),
            format!("{} {}", head(f[4], rebuilt), spot_out),
            shown_rows,
        ]
        .join("\t");
        let want = f[6..].join("\t");
        if got != want {
            failed.push(format!("{line}\n  rust {got}"));
        }
        count += 1;
    }
    (count, failed)
}

#[test]
fn new_day_step_matches_the_target() {
    let (count, failed) = run(VECTORS);
    assert_eq!(count, 89);
    assert!(failed.is_empty(), "{failed:#?}");
}

#[test]
fn edited_new_day_vectors_are_detected() {
    // A kept entry dropped, and a rotation word that was not copied.
    for (from, to) in [
        ("0 2 fcf5ed=6,fcf56d=7", "0 1 fcf5ed=6"),
        ("1000.1000.1002", "1000.1001.1002"),
    ] {
        assert!(VECTORS.contains(from), "{from}");
        let (_, failed) = run(&VECTORS.replacen(from, to, 1));
        assert_eq!(failed.len(), 1, "{from}");
    }
}
