use remainder::{timed_lock, SlowStats, TimedStep::*};
use std::io::{self, BufRead};

fn main() {
    for line in io::stdin().lock().lines() {
        let v: Vec<u64> = line
            .unwrap()
            .split_whitespace()
            .map(|s| s.parse().unwrap())
            .collect();
        let [status, queued, count, peak, sec, nano, extra] = v[..] else {
            panic!()
        };
        let mut stats = SlowStats {
            total_ns: count,
            longest_ns: peak,
            waits: count,
            retries_won: count,
            peak: peak as u32,
            waiters: queued as u32,
        };
        let mut busy = 7;
        let mut samples = [(1, 9), (sec, nano)].into_iter();
        timed_lock(&mut stats, &mut busy, |event, s, b| {
            print!("{event:?}({},{b}) ", s.waiters);
            match event {
                Clock => samples.next().unwrap(),
                Retry => (status, 0),
                Block => {
                    s.waiters = s.waiters.wrapping_add(extra as u32);
                    (0, 0)
                }
            }
        });
        let s = stats;
        println!(
            "{} {} {} {} {} {} {busy}",
            s.total_ns, s.longest_ns, s.waits, s.retries_won, s.peak, s.waiters
        );
    }
}
