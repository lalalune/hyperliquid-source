mod body;
use body::history::{HistoryRows, StakeHistory};
use std::collections::VecDeque;
use std::io::{self, BufRead};

fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut it = line.split_whitespace().map(|s| s.parse::<u64>().unwrap());
        let anchor = it.next().unwrap();
        let clock = it.next().unwrap();
        let shift = it.next().unwrap() as usize;
        let pairs: Vec<_> = it.enumerate().map(|(i, k)| (k, [i as u64; 9])).collect();
        let mut ring = VecDeque::with_capacity(pairs.len() + 1);
        for _ in 0..shift {
            ring.push_back((0, [0; 9]));
            ring.pop_front();
        }
        ring.extend(pairs.iter().copied());
        let split = ring.as_slices().1.len();
        print!("{split}");
        for rows in [
            HistoryRows::Ring(ring),
            HistoryRows::Tree(pairs.into_iter().collect()),
        ] {
            match body::lookup(&StakeHistory { rows, anchor }, clock) {
                Some((key, val)) => print!(" {key} {}", val[8]),
                None => print!(" - -"),
            }
        }
        println!();
    }
}
