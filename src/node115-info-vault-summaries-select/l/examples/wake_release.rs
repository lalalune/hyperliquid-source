// SPDX-License-Identifier: MIT
//! Offline node #115 vault release decision for at most one bucket waiter.
//! Model one competing publication or acquisition, without touching real locks.
use std::io::{self, BufRead};

fn release(held: u64, replacement: u64, stage: &str) -> (u64, bool, bool) {
    assert_eq!(held & 1, 1);
    let released = held - 1;
    // No queue, or another thread already handles the queue.
    if held < 4 || held & 2 != 0 {
        return (released, false, false);
    }
    // Before the load and on a failed claim, the observed state wins.
    let observed = match stage {
        "load" | "claim" => replacement,
        "stable" => released,
        _ => panic!("unknown stage"),
    };
    if observed < 4 || observed & 2 != 0 {
        return (observed, true, false);
    }
    if observed & 1 != 0 {
        // Leave the single waiter for the new holder.
        return (observed, true, false);
    }
    (0, true, true)
}

fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut fields = line.split_whitespace();
        let held = fields.next().unwrap().parse().unwrap();
        let replacement = fields.next().unwrap().parse().unwrap();
        let stage = fields.next().unwrap();
        let hit: bool = fields.next().unwrap().parse().unwrap();
        let (word, slow, inner) = release(held, replacement, stage);
        println!("{word} {} {} {}", slow as u8, inner as u8, hit as u8);
    }
}
