use remainder::{spin_lock, SlowStats, SpinStep::*};
use std::io::{self, BufRead};

fn main() {
    for line in io::stdin().lock().lines() {
        let v: Vec<i64> = line
            .unwrap()
            .split_whitespace()
            .map(|s| s.parse().unwrap())
            .collect();
        let [cpu, limit, next, busy, win, count] = v[..] else {
            panic!()
        };
        let mut stats = SlowStats {
            retries_won: count as u64,
            ..Default::default()
        };
        let mut n = 0;
        let mut log = String::new();
        let held = spin_lock(cpu as u32, &mut stats, |event| match event {
            Pause => {
                log.push('P');
                n += 1;
                assert!(n < 610);
                if n <= busy {
                    255
                } else {
                    0
                }
            }
            Try => {
                log.push('T');
                if n >= win {
                    0
                } else {
                    16
                }
            }
            Limit => {
                log.push('L');
                if n == 1 {
                    limit
                } else {
                    next
                }
            }
        });
        println!("{} {} events={}", held as u8, stats.retries_won, log);
    }
}
