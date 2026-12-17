use node115_owned_db_open::cache_control::CacheCounts;
use std::io::{self, BufRead};

fn main() {
    for line in io::stdin().lock().lines() {
        let input: Vec<u32> = line
            .unwrap()
            .split_whitespace()
            .map(|s| s.parse().unwrap())
            .collect();
        let mut counts = CacheCounts {
            strong: input[0],
            weak: input[1],
        };
        let mut flags = input[2..4].iter();
        counts.release(
            || *flags.next().unwrap() != 0,
            |weak| *weak = weak.wrapping_sub(input[4]),
            |step, state| print!("{step:?}/{}/{} ", state.strong, state.weak),
        );
        println!("reads={}", 2 - flags.len());
    }
}
