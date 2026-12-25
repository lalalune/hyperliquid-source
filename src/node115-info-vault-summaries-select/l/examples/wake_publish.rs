// SPDX-License-Identifier: MIT
//! Offline #115 vault bucket model. Input addresses are opaque waiter IDs,
//! oldest first. New heads arrive during singleton removal.
use std::io::{self, BufRead};

fn release(queue: &[u64], held_again: bool) -> Vec<u64> {
    let oldest = queue[0];
    let head = *queue.last().unwrap();
    let wake = !held_again;
    let remaining = if wake && queue.len() == 1 {
        0
    } else {
        head | u64::from(held_again)
    };
    let mut result = vec![remaining, if wake { oldest + 24 } else { 0 }];
    for (i, &id) in queue.iter().enumerate() {
        // Only the head cache is updated. The detached node retains its links.
        let cache = if id == head && wake && queue.len() > 1 {
            queue[1]
        } else if id == head || id == oldest {
            oldest
        } else {
            0
        };
        let newer = queue.get(i + 1).copied().unwrap_or(0);
        let older = if i == 0 { 0 } else { queue[i - 1] };
        result.extend([cache, newer, older, u64::from(i != 0 || !wake)]);
    }
    result
}

fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut fields = line.split_whitespace();
        let owner = fields.next().unwrap().parse().unwrap();
        let queue: Vec<u64> = fields.map(|s| s.parse().unwrap()).collect();
        let row = release(&queue, owner);
        println!(
            "{}",
            row.iter().map(u64::to_string).collect::<Vec<_>>().join(" ")
        );
    }
}
