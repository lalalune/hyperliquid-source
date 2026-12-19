//! The new-day reset of the scheduled-cancel map in node #115's begin_block
//! copy 0x54a9c70 (call 0x4de2e00 at 0x54acb43 on exchange +0x4b18), run from
//! begin_block's entry by
//! `research/work-items/RE-008-node115-begin-block-schedule-cancel-reset/verify.py`.
//! The same vectors hold for the other two compiled copies 0x2dceaf0 and
//! 0x4de0910 (called directly by that script).
//! Each vector: name, today, stored day, the map in (form, rows), whether the
//! reset ran, the map after. Rows are key=count.date.seconds.nanos with the
//! packed chrono date; date 0 is no deadline. Only the rows are compared here;
//! the form (small or B-tree) is checked by the script.
use node115_daycount_date::node115_date_from_ce_days;
use node115_schedule_cancel::{Address, Entry, Moment, Tracker, reset_counts};

const VECTORS: &str = include_str!("data/begin_block_reset_115.tsv");

fn hex(text: &str) -> u64 {
    u64::from_str_radix(text, 16).unwrap()
}

/// Day count of a packed date, by search around the vectors' years.
fn ce_day(packed: u32) -> i32 {
    (730_000..750_000)
        .find(|&d| node115_date_from_ce_days(d) as u32 == packed)
        .unwrap_or_else(|| panic!("date {packed:#x}"))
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
            let mut address = [0u8; 20];
            for (i, byte) in address.iter_mut().enumerate() {
                *byte = u8::from_str_radix(&key[2 * i..2 * i + 2], 16).unwrap();
            }
            let v: Vec<u64> = value.split('.').map(hex).collect();
            let deadline = (v[1] != 0)
                .then(|| Moment::new(ce_day(v[1] as u32), v[2] as u32, v[3] as u32).unwrap());
            (
                address,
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
                    (node115_date_from_ce_days(d) as u32, s, n)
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

fn run(vectors: &str) -> (usize, Vec<String>) {
    let mut failed = vec![];
    let mut count = 0;
    for line in vectors.lines() {
        let f: Vec<&str> = line.split('\t').collect();
        assert_eq!(f.len(), 6, "{line}");
        let (today, last) = (hex(f[1]) as u32 as i32, hex(f[2]) as u32 as i32);
        let input = rows(f[3]);
        // `Entry` has no seconds or nanoseconds without a deadline, so both sides
        // drop them for date-0 rows (the script compares them byte for byte).
        let mut tracker = Tracker {
            entries: input.iter().copied().collect(),
        };
        assert_eq!(tracker.entries.len(), input.len(), "unique keys: {line}");
        let new_day = last < today;
        if new_day {
            reset_counts(&mut tracker);
        }
        let after: Vec<(Address, Entry)> = tracker.entries.into_iter().collect();
        // The small form keeps its row order; compare as the target lists it.
        let mut want = rows(f[5]);
        want.sort_by_key(|(k, _)| *k);
        let got = format!("{}\t{}", if new_day { "reset" } else { "-" }, show(&after));
        let want = format!("{}\t{}", f[4], show(&want));
        if got != want {
            failed.push(format!("{line}\n  rust {got}"));
        }
        count += 1;
    }
    (count, failed)
}

#[test]
fn begin_block_reset_matches_the_target() {
    let (count, failed) = run(VECTORS);
    assert_eq!(count, 40);
    assert!(failed.is_empty(), "{failed:#?}");
}

#[test]
fn edited_reset_vectors_are_detected() {
    // A reset row that kept its count, and a dropped row that stayed.
    let line = VECTORS.lines().find(|l| l.starts_with("alive5\t")).unwrap();
    let out = line.rsplit('\t').next().unwrap();
    let first = out.split_once(' ').unwrap().1.split(',').next().unwrap();
    let (key, value) = first.split_once('=').unwrap();
    let edited_count = format!("{key}=9{}", &value[value.find('.').unwrap()..]);
    let edits = [
        (first.to_string(), edited_count),
        (
            "\treset\tr 0 0 -".to_string(),
            "\treset\tr 0 1 0700000000000000000000000000000000000000=0.0.0.0".to_string(),
        ),
    ];
    for (from, to) in edits {
        let at = VECTORS.find(&line[..]).unwrap();
        let edited = if from.starts_with('\t') {
            VECTORS.replacen(&from, &to, 1)
        } else {
            let mut text = VECTORS.to_string();
            let pos = at + line.rfind(&from).unwrap();
            text.replace_range(pos..pos + from.len(), &to);
            text
        };
        assert_ne!(edited, VECTORS, "{from}");
        let (_, failed) = run(&edited);
        assert_eq!(failed.len(), 1, "{from}");
    }
}
