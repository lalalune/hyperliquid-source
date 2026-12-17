use std::{
    collections::BTreeMap,
    io::{self, BufRead},
};
use tier_binding::{Metadata, Snapshot};
fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut it = line.split_whitespace().map(|s| s.parse::<u64>().unwrap());
        let start = it.next().unwrap() as i64;
        let mut marks = [[0; 96]; 4];
        for m in &mut marks {
            m[32..40].copy_from_slice(&it.next().unwrap().to_le_bytes());
        }
        let mut slots = vec![[0; 40]; 3];
        for i in [2, 0, 1] {
            for off in [0, 24, 32] {
                slots[i][off..off + 8].copy_from_slice(&it.next().unwrap().to_le_bytes());
            }
        }
        let tiers = Snapshot {
            globals: Some(&[[3, 9, 2, 3]; 50]),
            metadata: Metadata::Tree(&BTreeMap::new()),
            allocations: &BTreeMap::from([(9, slots)]),
            trees: &BTreeMap::new(),
        };
        let mut rows = Vec::new();
        while let Some(k) = it.next() {
            let mut p = [0; 60];
            for i in [0, 8, 16, 56] {
                let w = it.next().unwrap().to_le_bytes();
                let n = 8.min(60 - i);
                p[i..i + n].copy_from_slice(&w[..n]);
            }
            rows.push((k, p));
        }
        let mut events = Vec::new();
        let result =
            summary_fold::summaries(start, rows.into_iter().map(Ok), &marks, &tiers, |e| {
                events.push(e)
            });
        println!("{result:?} {events:?}");
    }
}
