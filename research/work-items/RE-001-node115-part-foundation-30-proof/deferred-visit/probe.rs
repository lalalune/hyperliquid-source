use remainder::{visit_arena, VisitLock, VisitStep::*};
use std::io::{self, BufRead};

fn state(l: &VisitLock) -> String {
    format!("{},{},{},{}", l.switches, l.last, l.acquisitions, l.busy)
}

fn main() {
    for line in io::stdin().lock().lines() {
        let words: Vec<u64> = line
            .unwrap()
            .split_whitespace()
            .map(|s| s.parse().unwrap())
            .collect();
        let [status, last, count, a, b, millis] = words[..] else {
            panic!()
        };
        let mut lock = VisitLock {
            switches: count,
            last,
            acquisitions: count,
            busy: 7,
        };
        visit_arena(&mut lock, 42, status as i32, |step, l| {
            print!("{step:?}({}) ", state(l));
            match step {
                Pages(0x9bf0) => a,
                Pages(0xc1a8) => b,
                Pages(_) => panic!(),
                DecayMillis => millis,
                _ => 0,
            }
        });
        println!("{}", state(&lock));
    }
}
