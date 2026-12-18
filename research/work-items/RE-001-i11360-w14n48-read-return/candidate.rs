// SPDX-License-Identifier: MIT
// Independently authored model of the bounded frame-read return continuation.
use std::io::{self, BufRead};
fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let x: Vec<u64> = line.split_whitespace().map(|s| s.parse().unwrap()).collect();
        let (word, state, cap, ptr, len, flag) = (x[0], x[1], x[2], x[3], x[4], x[5]);
        let mut calls = Vec::new();
        let (exit, active, live) = if word == (1u64 << 63) + 1 {
            (0, 3, flag)
        } else {
            if state == 5 {
                calls.push(format!("body:{}", 0xed8));
                if cap != 0 { calls.push(format!("free:{}:{}:0", ptr, cap)); }
            } else if state == 3 {
                calls.push(format!("header:{}", 0xea0));
            }
            (if word == 1u64 << 63 { 1 } else { 2 }, 0x7b, if state == 5 { 0 } else { flag })
        };
        // The first word is a niche: every non-sentinel value takes the data arm.
        println!("{} {} {} {} {} {}", exit, active, live,
                 if exit == 0 { 0 } else { ptr }, if exit == 0 { 0 } else { len },
                 if calls.is_empty() { "-".to_owned() } else { calls.join(",") });
    }
}
