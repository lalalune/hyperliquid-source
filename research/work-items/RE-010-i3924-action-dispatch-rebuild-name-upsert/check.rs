extern crate node115_display_name_state;
use node115_display_name_state::{Address, upsert::NameRows};
use std::collections::{BTreeMap, VecDeque};
fn key(n: u32) -> Address {
    let mut k = [0u8; 20];
    k[..4].copy_from_slice(&n.to_be_bytes());
    k[8] = 0x80;
    k[19] = 0xff;
    k
}
fn entries(rows: &NameRows) -> Vec<(Address, String)> {
    match rows {
        NameRows::Compact(x) => x.iter().cloned().collect(),
        NameRows::Tree(x) => x.iter().map(|(k, v)| (*k, v.clone())).collect(),
    }
}
fn vector(rows: &mut NameRows, k: Address, value: String, tree: bool) {
    let before = entries(rows);
    let mut expected: BTreeMap<_, _> = before.into_iter().collect();
    let prior_pointer = match rows {
        NameRows::Compact(x) => x.iter().find(|(key, _)| key == &k).map(|(_, v)| v.as_ptr()),
        NameRows::Tree(x) => x.get(&k).map(|v| v.as_ptr()),
    };
    let pointer = value.as_ptr();
    let old = expected.insert(k, value.clone());
    let got = rows.upsert(k, value);
    assert_eq!(got, old);
    if let (Some(old), Some(p)) = (&got, prior_pointer) {
        assert_eq!(old.as_ptr(), p);
    }
    assert_eq!(entries(rows), expected.into_iter().collect::<Vec<_>>());
    assert_eq!(matches!(rows, NameRows::Tree(_)), tree);
    let stored = match rows {
        NameRows::Compact(x) => &x.iter().find(|(key, _)| key == &k).unwrap().1,
        NameRows::Tree(x) => x.get(&k).unwrap(),
    };
    assert_eq!(stored.as_ptr(), pointer);
}
fn main() {
    let mut count = 0;
    // Every small capacity, split position, length, and present/missing rank.
    // Keys are logically sorted even when physical storage crosses its end.
    for n in 0..=65 {
        for rotation in [0, 1, n / 2, n, n + 1] {
            for q in 0..=2 * n + 1 {
                let mut ring = VecDeque::with_capacity(n + 3);
                for i in 0..n {
                    ring.push_back((key((2 * i + 2) as u32), format!("old-{i}")));
                }
                // Move the backing head without changing logical ordering.
                for _ in 0..rotation {
                    if let Some(row) = ring.pop_front() {
                        ring.push_back(row);
                    }
                }
                for (i, row) in ring.iter_mut().enumerate() {
                    *row = (key((2 * i + 2) as u32), format!("old-{i}"));
                }
                let present = q >= 2 && q % 2 == 0 && q <= 2 * n;
                let mut rows = NameRows::Compact(ring);
                vector(
                    &mut rows,
                    key(q as u32),
                    format!("new-{q}"),
                    n >= 64 && !present,
                );
                count += 1;
            }
        }
    }
    for n in [0, 1, 30, 31, 32, 33, 63, 64, 65, 128] {
        for q in [0, 2, n as u32, 2 * n as u32, 2 * n as u32 + 1] {
            let tree = (0..n)
                .map(|i| (key(2 * i as u32 + 2), format!("old-{i}")))
                .collect();
            let mut rows = NameRows::Tree(tree);
            vector(&mut rows, key(q), format!("tree-{q}"), n >= 32);
            count += 1;
        }
    }
    // Lexicographic order must inspect every one of the 20 key bytes.
    for position in 0..20 {
        let mut rows = NameRows::default();
        for b in [0xff, 0, 0x80, 1, 0x7f] {
            let mut k = [0x55; 20];
            k[position] = b;
            vector(&mut rows, k, format!("{position}-{b}"), false);
            count += 1;
        }
    }
    // The helper has no string admission gate (the caller owns that policy).
    let mut rows = NameRows::default();
    for value in ["", "x", "same", "same", "éé", "abcdefghijklmnopqrstu"] {
        vector(&mut rows, key(3), value.to_owned(), false);
        count += 1;
    }
    // Independent sequence oracle across the first promotion, then replacements.
    let mut rows = NameRows::default();
    let mut oracle = BTreeMap::new();
    for step in 0..4096u32 {
        let k = key((step.wrapping_mul(2654435761) >> 20) % 257);
        let value = format!("sequence-{step}");
        assert_eq!(rows.upsert(k, value.clone()), oracle.insert(k, value));
        assert_eq!(
            entries(&rows),
            oracle
                .iter()
                .map(|(k, v)| (*k, v.clone()))
                .collect::<Vec<_>>()
        );
        count += 1;
    }
    println!(
        "PASS: {count} owned upsert vectors, sorted contents, representation thresholds and allocation ownership"
    );
}
