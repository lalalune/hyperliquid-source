use remainder::{spin_cpu_count, spin_lock, SlowStats};
use std::io::{self, BufRead};
fn main() {
    for line in io::stdin().lock().lines() {
        let v: Vec<i64> = line
            .unwrap()
            .split_whitespace()
            .map(|s| s.parse().unwrap())
            .collect();
        let [status, result] = v[..] else { panic!() };
        let mut mask = [13u8; 128];
        let cpu = spin_cpu_count(
            &mut mask,
            |pid, m| {
                assert_eq!(pid, 0);
                assert_eq!(m[0], 13);
                m[127] = 42;
                status as i32
            },
            |m| {
                assert_eq!((m[0], m[127]), (13, 42));
                result as i32
            },
        );
        let held = spin_lock(cpu, &mut SlowStats::default(), |_| 0);
        println!("{cpu} {}", held as u8);
    }
}
