//! Replays the cases `research/work-items/RE-001-i3914-l1-shared-owner-set-exec/verify.py` ran through node
//! #115 `0x2a8ccc0` (static interpretation of the target bytes, with the rayon bridge, the selection callback
//! and the IndexSet insert executed; the node never ran): the owner set in order and each stored hash.

use l1_shared::sweep_valuation::{owner_key_hash, owner_set};

fn key(hex: &str) -> [u8; 20] {
    assert_eq!(hex.len(), 40, "{hex}");
    let mut out = [0u8; 20];
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap();
    }
    out
}

struct Row {
    key: [u8; 20],
    values: Vec<u64>,
    listed: bool,
}

fn run(rows: &[Row], counter: u64) -> Vec<[u8; 20]> {
    let input: Vec<[u8; 20]> = rows.iter().map(|r| r.key).collect();
    // rows are visited in order; a repeated key resolves to the first row at or after the cursor
    let cursor = std::cell::Cell::new(0usize);
    let at = |k: &[u8; 20]| {
        let i = (cursor.get()..rows.len()).find(|&i| rows[i].key == *k).unwrap();
        cursor.set(i);
        i
    };
    owner_set(&input, counter, |k, tag| rows[at(k)].values[tag as usize], |k| rows[at(k)].listed)
}

#[test]
fn target_vectors() {
    let text = include_str!("owner_set_vectors.tsv");
    let (mut cases, mut entries, mut dups) = (0, 0, 0);
    for line in text.lines().filter(|l| !l.starts_with('#')) {
        let cols: Vec<&str> = line.split('\t').collect();
        assert_eq!(cols.len(), 5, "{line}");
        let counter: u64 = cols[0].parse().unwrap();
        let (k0, k1): (u64, u64) = (cols[1].parse().unwrap(), cols[2].parse().unwrap());
        let rows: Vec<Row> = cols[3]
            .split(';')
            .filter(|s| *s != "-")
            .map(|r| {
                let p: Vec<&str> = r.split(':').collect();
                Row {
                    key: key(p[0]),
                    values: p[1].split(',').map(|v| v.parse().unwrap()).collect(),
                    listed: p[2] == "1",
                }
            })
            .collect();
        let want: Vec<(u64, [u8; 20])> = cols[4]
            .split(',')
            .filter(|s| *s != "-")
            .map(|e| {
                let (h, k) = e.split_once(':').unwrap();
                (u64::from_str_radix(h, 16).unwrap(), key(k))
            })
            .collect();
        let got = run(&rows, counter);
        assert_eq!(got, want.iter().map(|e| e.1).collect::<Vec<_>>(), "{line}");
        for (h, k) in &want {
            assert_eq!(owner_key_hash(k0, k1, k), *h, "{line}");
        }
        let mut seen = std::collections::HashSet::new();
        dups += rows.iter().filter(|r| !seen.insert(r.key)).count();
        entries += want.len();
        cases += 1;
    }
    assert_eq!(cases, 217);
    assert!(entries > 4000 && dups > 0, "{entries} {dups}");
}

#[test]
fn repeated_key_keeps_first_position() {
    let a = [1u8; 20];
    let b = [2u8; 20];
    // counter 40 selects no bucket, so every key is kept before deduplication
    assert_eq!(owner_set(&[a, b, a, b, a], 40, |_, _| 0, |_| false), vec![a, b]);
    assert!(owner_set(&[], 0, |_, _| 0, |_| false).is_empty());
}
