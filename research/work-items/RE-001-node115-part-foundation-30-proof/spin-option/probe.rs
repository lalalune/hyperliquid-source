use remainder::{set_spin_limit, spin_lock, SlowStats, SpinStep};
use std::io::{self, BufRead};
fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let (initial, raw) = line.split_once(' ').unwrap();
        let mut limit: i64 = initial.parse().unwrap();
        let bytes: Vec<_> = (0..raw.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&raw[i..i + 2], 16).unwrap())
            .collect();
        let ok = set_spin_limit(&mut limit, &bytes);
        let mut pauses = 0;
        let held = spin_lock(2, &mut SlowStats::default(), |step| match step {
            SpinStep::Pause => {
                pauses += 1;
                0
            }
            SpinStep::Try => i64::from(pauses < 4),
            SpinStep::Limit => limit,
        });
        println!("{} {limit} {pauses} {}", ok as u8, held as u8);
    }
}
