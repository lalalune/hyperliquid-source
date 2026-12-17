use group_cache::Cache;
use l1_map::L1Map;
use std::{
    collections::VecDeque,
    io::{self, BufRead},
};

fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut w = line.split_whitespace();
        let mut next = || w.next().unwrap().parse::<i128>().unwrap();
        let tree = next() != 0;
        let n = next() as usize;
        let shift = next() as usize;
        let mut rows = VecDeque::with_capacity(n + shift);
        for _ in 0..shift {
            rows.push_back((0, 0));
        }
        for _ in 0..n {
            rows.push_back((next() as u64, next() as i64));
        }
        rows.drain(..shift);
        // Move the head again while preserving logical order.
        if n > 1 && shift > 0 {
            let first = rows.pop_front().unwrap();
            rows.push_back(first);
        }
        let values = if tree {
            L1Map::Large(rows.into_iter().collect())
        } else {
            L1Map::Small(rows)
        };
        let mut cache = Cache::resume(std::array::from_fn(|i| i as u8), values);
        for _ in 0..next() {
            let key = next() as u64;
            let mut p = [0; 60];
            p[..4].copy_from_slice(&(next() as u32).to_le_bytes());
            p[16..24].copy_from_slice(&(next() as i64).to_le_bytes());
            let supplied = next();
            let value = cache.word(key, &p, |addr, g, flag| {
                assert_eq!(addr, std::array::from_fn(|i| i as u8));
                print!("M{g}/{} ", flag as u8);
                i64::try_from(supplied).map_err(|_| ())
            });
            print!("{value:?} {} ", cache.values().is_large() as u8);
        }
        println!("{:?}", cache.values().iter().collect::<Vec<_>>());
    }
}
