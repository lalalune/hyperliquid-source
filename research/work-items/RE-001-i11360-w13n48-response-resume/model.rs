// SPDX-License-Identifier: MIT
// Independent semantic adapter. No target layout or native ABI claim.
use std::io::{self, BufRead};
#[derive(Default)]
struct ResponseSend { started: bool, complete: bool }
impl ResponseSend {
    fn poll(&mut self, pending: bool, capacity: u64, error: u64) -> (u8, u8, u64, Vec<&'static str>) {
        assert!(!self.complete);
        let mut events = Vec::new();
        if !self.started { events.push("encode"); self.started = true; }
        events.push("poll");
        if pending { return (3, 3, error, events); }
        events.push("drop");
        if capacity != 0 { events.push("free"); }
        self.complete = true;
        (1, 1, error, events)
    }
}
fn main() {
    for line in io::stdin().lock().lines() {
        let words: Vec<u64> = line.unwrap().split_whitespace().map(|s| s.parse().unwrap()).collect();
        let (cap, suspensions, err) = (words[0], words[1], words[2]);
        let mut future = ResponseSend::default();
        for n in 0..=suspensions {
            let (outer, inner, payload, calls) = future.poll(n < suspensions, cap, err);
            println!("{outer} {inner} {payload} {}", calls.join(","));
        }
    }
}
