// SPDX-License-Identifier: MIT
//! #115 vault bucket slow acquisition with a competing change before each CAS.
//! Inputs are tagged bucket snapshots, ending with a successful attempt.
//! Held inputs here always include a queue, so no backoff is needed.
use std::io::{self, BufRead};

fn retry(waiter: u64, mut seen: u64, snapshots: impl Iterator<Item = u64>) -> Vec<u64> {
    let mut attempts = Vec::new();
    let mut link = 0;
    for current in snapshots {
        let queued = seen & 1 != 0;
        let desired = if queued {
            link = seen & !3;
            assert_ne!(link, 0);
            waiter | (seen & 3)
        } else {
            seen | 1
        };
        attempts.extend([seen, desired, link]);
        if seen == current {
            attempts.extend([desired, if queued { waiter + 24 } else { 0 }]);
            return attempts;
        }
        // Failed cmpxchg supplies the next observation, even on a route change.
        seen = current;
    }
    panic!("schedule ended before successful CAS")
}

fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut input = line.split_whitespace().map(|s| s.parse().unwrap());
        let result = retry(input.next().unwrap(), input.next().unwrap(), input);
        println!(
            "{}",
            result
                .iter()
                .map(u64::to_string)
                .collect::<Vec<_>>()
                .join(" ")
        );
    }
}
