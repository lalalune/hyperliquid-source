//! The scheduled-cancel expiry scan inlined in node #115's begin_block copy
//! 0x54a9c70 (0x54ac7f8..0x54acb25, map at exchange +0x4b18), followed by the
//! new-day reset 0x4de2e00 at 0x54acb43, run from begin_block's entry by
//! `research/work-items/RE-008-node115-begin-block-schedule-cancel-expiry/verify.py`.
//! Each vector: name, today, stored day, now (seconds.nanoseconds), the map in
//! (form, rows), the keys handed to 0x54dd4f0 in call order, the build-mode
//! Once force sites, whether the reset ran, the map after. Rows are
//! key=count.date.seconds.nanos with the packed chrono date; date 0 is no
//! deadline. The handed-off keys are compared as a set (`collect_due` does not
//! keep call order; the script checks the order) and only the rows of the map
//! after are compared (the script checks the form).
use node115_daycount_date::node115_date_from_ce_days;
use node115_schedule_cancel::{Address, Entry, Moment, Tracker, collect_due, reset_counts};

const VECTORS: &str = include_str!("data/begin_block_expiry_115.tsv");

fn hex(text: &str) -> u64 {
    u64::from_str_radix(text, 16).unwrap()
}

/// Day count of a packed date: packed dates increase with the day count as
/// signed dwords, so a binary search over the representable days finds it.
fn ce_day(packed: u32) -> i32 {
    let want = packed as i32;
    let (mut lo, mut hi) = (-95_000_000i32, 95_000_000i32);
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        if (node115_date_from_ce_days(mid) as i32) < want {
            lo = mid + 1;
        } else {
            hi = mid;
        }
    }
    assert_eq!(node115_date_from_ce_days(lo), packed, "date {packed:#x}");
    lo
}

fn address(key: &str) -> Address {
    let mut out = [0u8; 20];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&key[2 * i..2 * i + 2], 16).unwrap();
    }
    out
}

/// The rows after the form prefix (`r head cap` or `t`).
fn rows(field: &str) -> Vec<(Address, Entry)> {
    let list = field.rsplit(' ').next().unwrap();
    if list == "-" {
        return vec![];
    }
    list.split(',')
        .map(|row| {
            let (key, value) = row.split_once('=').unwrap();
            let v: Vec<u64> = value.split('.').map(hex).collect();
            let deadline = (v[1] != 0)
                .then(|| Moment::new(ce_day(v[1] as u32), v[2] as u32, v[3] as u32).unwrap());
            (
                address(key),
                Entry {
                    fired_count: v[0],
                    deadline,
                },
            )
        })
        .collect()
}

fn show(entries: &[(Address, Entry)]) -> String {
    let shown: Vec<String> = entries
        .iter()
        .map(|(key, e)| {
            let (date, seconds, nanos) = match e.deadline {
                Some(m) => {
                    let (d, s, n) = m.fields();
                    (node115_date_from_ce_days(d), s, n)
                }
                None => (0, 0, 0),
            };
            let key: String = key.iter().map(|b| format!("{b:02x}")).collect();
            format!("{key}={:x}.{date:x}.{seconds:x}.{nanos:x}", e.fired_count)
        })
        .collect();
    if shown.is_empty() {
        "-".to_string()
    } else {
        shown.join(",")
    }
}

fn run(vectors: &str) -> (usize, usize, Vec<String>) {
    let mut failed = vec![];
    let (mut count, mut handed) = (0, 0);
    for line in vectors.lines() {
        let f: Vec<&str> = line.split('\t').collect();
        assert_eq!(f.len(), 9, "{line}");
        let (today, last) = (hex(f[1]) as u32, hex(f[2]) as u32 as i32);
        let (seconds, nanos) = f[3].split_once('.').unwrap();
        let now = Moment::new(ce_day(today), hex(seconds) as u32, hex(nanos) as u32).unwrap();
        let input = rows(f[4]);
        let mut tracker = Tracker {
            entries: input.iter().copied().collect(),
        };
        assert_eq!(tracker.entries.len(), input.len(), "unique keys: {line}");
        let due: Vec<Address> = collect_due(&mut tracker, now).into_iter().collect();
        let new_day = last < today as i32;
        if new_day {
            reset_counts(&mut tracker);
        }
        let after: Vec<(Address, Entry)> = tracker.entries.into_iter().collect();
        let mut handoffs: Vec<Address> = match f[5] {
            "-" => vec![],
            list => list.split(',').map(address).collect(),
        };
        let calls = handoffs.len();
        handoffs.sort();
        // The target forces the build-mode Once after the scan only when a key
        // was handed off; otherwise the new-day path forces it.
        let force = if !due.is_empty() {
            "54b54b8"
        } else if new_day {
            "54b5558"
        } else {
            "-"
        };
        let mut want = rows(f[8]);
        want.sort_by_key(|(k, _)| *k);
        let got = format!(
            "{calls}\t{:?}\t{force}\t{}\t{}",
            due,
            if new_day { "reset" } else { "-" },
            show(&after)
        );
        let want = format!(
            "{}\t{:?}\t{}\t{}\t{}",
            due.len(),
            handoffs,
            f[6],
            f[7],
            show(&want)
        );
        if got != want {
            failed.push(format!("{line}\n  rust {got}\n  want {want}"));
        }
        count += 1;
        handed += calls;
    }
    (count, handed, failed)
}

#[test]
fn begin_block_expiry_matches_the_target() {
    let (count, handed, failed) = run(VECTORS);
    assert_eq!((count, handed), (34, 400));
    assert!(failed.is_empty(), "{failed:#?}");
}

#[test]
fn edited_expiry_vectors_are_detected() {
    // A due key missing from the handoffs, a due row whose count did not move,
    // and a due row that kept its deadline.
    let line = VECTORS
        .lines()
        .find(|l| l.starts_with("jan-small-same\t"))
        .unwrap();
    let f: Vec<&str> = line.split('\t').collect();
    let first_handoff = f[5].split(',').next().unwrap();
    let dropped = f[5].replacen(&format!("{first_handoff},"), "", 1);
    let after_rows: Vec<&str> = f[8].rsplit(' ').next().unwrap().split(',').collect();
    let due_row = after_rows
        .iter()
        .find(|r| r.starts_with(first_handoff))
        .unwrap();
    let (key, value) = due_row.split_once('=').unwrap();
    let v: Vec<&str> = value.split('.').collect();
    let stale_count = format!("{key}={:x}.{}.{}.{}", hex(v[0]) - 1, v[1], v[2], v[3]);
    let kept_date = format!("{key}={}.{}.{}.{}", v[0], f[1], v[2], v[3]);
    let edits = [
        (f[5].to_string(), dropped),
        (due_row.to_string(), stale_count),
        (due_row.to_string(), kept_date),
    ];
    for (from, to) in edits {
        assert_ne!(from, to);
        let edited_line = line.replacen(&from, &to, 1);
        assert_ne!(edited_line, line, "{from}");
        let edited = VECTORS.replacen(line, &edited_line, 1);
        let (_, _, failed) = run(&edited);
        assert_eq!(failed.len(), 1, "{from} -> {to}");
    }
}
