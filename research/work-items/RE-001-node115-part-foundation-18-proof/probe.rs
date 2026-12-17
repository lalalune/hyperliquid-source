#[path = "../../../src/node115-timespec-difference/src/elapsed.rs"]
mod elapsed;
use node115_timespec_difference::Timestamp;
use std::io::{self, BufRead};

fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut fields = line.split_whitespace();
        let mut timestamp = || {
            Timestamp::new(
                fields.next().unwrap().parse().unwrap(),
                fields.next().unwrap().parse().unwrap(),
            )
            .unwrap()
        };
        let seconds = elapsed::elapsed_seconds(timestamp(), timestamp());
        println!("{:016x}", seconds.to_bits());
    }
}
