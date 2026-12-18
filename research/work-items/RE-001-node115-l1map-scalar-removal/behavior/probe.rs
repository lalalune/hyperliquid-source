//! Read the same input rows as the instruction replay. Compute results in the real base module.
#![forbid(unsafe_code)]
#[cfg(integrated)]
use node115_base::l1_map;
#[cfg(not(integrated))]
#[allow(dead_code)]
#[path = "../../../../src/node115-base/src/l1_map.rs"]
mod l1_map;

use l1_map::L1Map;
use std::collections::VecDeque;
use std::io::{self, BufRead, Write};

fn main() {
    let mut out = io::BufWriter::new(io::stdout().lock());
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut fields = line.split_ascii_whitespace();
        let op = fields.next().unwrap();
        let mut words = fields.map(|f| f.parse::<u64>().unwrap());
        let mut next = || words.next().unwrap();
        let (n, cap, head) = (next() as usize, next() as usize, next() as usize);
        let (key, value) = (next(), next());
        let input: Vec<_> = (0..n).map(|_| (next(), next())).collect();
        assert_eq!(words.next(), None);
        let mut map = if cap == 0 {
            L1Map::Large(input.iter().copied().collect())
        } else {
            let mut rows = VecDeque::with_capacity(cap);
            for _ in 0..head {
                rows.push_back((0, 0));
                rows.pop_front();
            }
            rows.extend(input.iter().copied());
            assert_eq!(rows.capacity(), cap);
            assert_eq!(rows.as_slices().0.len(), n.min(cap - head));
            L1Map::Small(rows)
        };
        assert!(map.iter().eq(input.iter().map(|(k, v)| (k, v))));
        let old = match op {
            "I" => map.insert(key, value),
            "R" => map.remove(&key),
            _ => unreachable!(),
        };
        let kind = if map.is_large() { 'L' } else { 'S' };
        write!(
            out,
            "{} {kind} {}",
            old.map_or("-".to_owned(), |v| v.to_string()),
            map.len()
        )
        .unwrap();
        let mut it = map.iter();
        for remaining in (1..=map.len()).rev() {
            assert_eq!(it.size_hint(), (remaining, Some(remaining)));
            let (k, v) = it.next().unwrap();
            assert_eq!(map.get(k), Some(v));
            write!(out, " {k} {v}").unwrap();
        }
        assert_eq!(it.size_hint(), (0, Some(0)));
        assert!(it.next().is_none());
        assert!(it.next().is_none());
        writeln!(out).unwrap();
    }
}
