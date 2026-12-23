// SPDX-License-Identifier: MIT
use node115_fee_failure_selection::{Direction, Partition, SearchRange};
use std::io::{self, BufRead};
use std::sync::atomic::AtomicU64;

fn fields(job: &SearchRange) -> String {
    format!(
        "{} {} {} {} {} {} {}",
        job.indices.start,
        job.indices.end,
        job.low,
        job.high,
        job.direction as u8,
        job.budget,
        job.minimum
    )
}

fn main() {
    for line in io::stdin().lock().lines() {
        let [
            start,
            end,
            low,
            high,
            mode,
            budget,
            minimum,
            bound,
            flag,
            capacity,
        ]: [u64; 10] = line
            .unwrap()
            .split_whitespace()
            .map(|v| v.parse().unwrap())
            .collect::<Vec<_>>()
            .try_into()
            .unwrap();
        let job = SearchRange {
            indices: start..end,
            low,
            high,
            budget,
            minimum,
            direction: if mode == 0 {
                Direction::First
            } else {
                Direction::Last
            },
        };
        let shared = AtomicU64::new(bound);
        match job.partition(&shared, (flag == 1).then_some(capacity)) {
            Partition::Pruned => println!("P"),
            Partition::Serial => println!("S"),
            Partition::Split { left, right } => println!("D {} {}", fields(&left), fields(&right)),
        }
        assert_eq!(shared.into_inner(), bound);
    }
}
