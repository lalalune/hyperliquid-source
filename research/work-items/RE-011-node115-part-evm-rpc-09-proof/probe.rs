// Compare the Cargo-built tracker with externally supplied raw stamp pairs.
use limiter::{ExpensiveCallLimiterConfig, FileModTimeTracker, ModifiedTime};
use std::io::{self, BufRead};

fn config(n: usize) -> ExpensiveCallLimiterConfig {
    ExpensiveCallLimiterConfig {
        max_concurrent_expensive_calls: n,
        expensive_call_time_limit: 1.0,
        max_concurrent_get_logs_calls: 2,
        get_logs_time_limit: 3.0,
    }
}

fn main() {
    for line in io::stdin().lock().lines() {
        let words: Vec<u32> = line
            .unwrap()
            .split_whitespace()
            .map(|s| s.parse().unwrap())
            .collect();
        let [a, b, c, x, y, z] = words[..] else {
            panic!("bad pair")
        };
        let mut tracker = FileModTimeTracker {
            head: [0; 3],
            value: config(1),
            middle: [0; 3],
            last_error: None,
            tail: [a as usize | ((b as usize) << 32), c as usize],
        };
        let changed = tracker.reload_with::<()>(
            true,
            || Ok(ModifiedTime(x as i32, y, z)),
            || Ok(config(2)),
            |_| panic!(),
        );
        assert_eq!(
            tracker.value.max_concurrent_expensive_calls,
            1 + changed as usize
        );
        println!("{}", u8::from(changed));
    }
}
