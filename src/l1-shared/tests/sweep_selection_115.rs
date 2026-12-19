//! Replays the rows that `research/work-items/RE-001-i3914-l1-shared-sweep-selection-exec/verify.py` ran through
//! node #115's selection callback `0x24e5f90` (static interpretation of the target bytes; the node never ran):
//! the kept keys and the exact order of dispatcher and lookup calls.

use l1_shared::sweep_valuation::{select_owners, sweep_bucket};

fn key(hex: &str) -> [u8; 20] {
    assert_eq!(hex.len(), 40, "{hex}");
    let mut out = [0u8; 20];
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap();
    }
    out
}

fn keys(field: &str) -> Vec<[u8; 20]> {
    field.split(',').filter(|s| !s.is_empty() && *s != "-").map(key).collect()
}

#[test]
fn target_vectors() {
    let text = include_str!("sweep_selection_vectors.tsv");
    let (mut rows_seen, mut calls_seen) = (0, 0);
    let mut cases = 0;
    for line in text.lines().filter(|l| !l.starts_with('#')) {
        let cols: Vec<&str> = line.split('\t').collect();
        assert_eq!(cols.len(), 5, "{line}");
        let counter: u64 = cols[0].parse().unwrap();
        let mut rows = Vec::new();
        for r in cols[2].split(';').filter(|s| *s != "-") {
            let parts: Vec<&str> = r.split(':').collect();
            let values: Vec<u64> = parts[1].split(',').map(|v| v.parse().unwrap()).collect();
            rows.push((key(parts[0]), values, parts[2] == "1"));
        }
        let input: Vec<[u8; 20]> = rows.iter().map(|r| r.0).collect();
        let mut kept = keys(cols[1]);
        // rows are visited in order, so the current row is the first one at or after the cursor with this key
        let cursor = std::cell::Cell::new(0usize);
        let trace = std::cell::RefCell::new(Vec::<String>::new());
        let at = |k: &[u8; 20]| {
            let i = (cursor.get()..rows.len()).find(|&i| rows[i].0 == *k).unwrap();
            cursor.set(i);
            i
        };
        select_owners(
            &mut kept,
            &input,
            counter,
            |k, tag| {
                let i = at(k);
                trace.borrow_mut().push(format!("v{i}.{tag}"));
                rows[i].1[tag as usize]
            },
            |k| {
                let i = at(k);
                trace.borrow_mut().push(format!("l{i}"));
                rows[i].2
            },
        );
        let trace = trace.into_inner();
        let got_trace = if trace.is_empty() { "-".to_string() } else { trace.join(",") };
        let got_kept = if kept.is_empty() {
            "-".to_string()
        } else {
            kept.iter().map(|k| k.iter().map(|b| format!("{b:02x}")).collect::<String>()).collect::<Vec<_>>().join(",")
        };
        assert_eq!(got_kept, cols[3], "{line}");
        assert_eq!(got_trace, cols[4], "{line}");
        rows_seen += rows.len();
        calls_seen += trace.len();
        cases += 1;
    }
    assert_eq!((cases, rows_seen, calls_seen), (498, 2568, 5571 + 414));
}

#[test]
fn bucket_boundaries() {
    let mut k = [0u8; 20];
    for (tail, bucket) in [(0u64, 0), (39, 39), (40, 0), (u64::MAX, 15), (1 << 63, (1u64 << 63) % 40)] {
        k[12..].copy_from_slice(&tail.to_le_bytes());
        assert_eq!(sweep_bucket(&k), bucket);
    }
    // an out-of-domain counter selects nothing: every key is kept without a call
    let mut kept = Vec::new();
    select_owners(&mut kept, &[k, [0; 20]], 40, |_, _| unreachable!(), |_| unreachable!());
    assert_eq!(kept.len(), 2);
}
