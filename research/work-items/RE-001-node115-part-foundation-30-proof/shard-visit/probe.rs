use remainder::{visit_shard, ShardStep::*, VisitLock};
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
        let [enabled, status, last, count, busy, update] = words[..] else {
            panic!()
        };
        let mut lock = VisitLock {
            switches: count,
            last,
            acquisitions: count,
            busy: busy as u8,
        };
        visit_shard(enabled as u8, &mut lock, 42, |step, l| {
            print!("{step:?}({}) ", state(l));
            if step == SlowLock && update != 0 {
                l.switches = 11;
                l.acquisitions = 17;
                l.last = 42;
            }
            status as i32
        });
        println!("{}", state(&lock));
    }
}
