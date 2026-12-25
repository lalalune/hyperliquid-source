use node115_restart_threshold::{ReadyInputs, RestartStamp};
use std::io::{self, BufRead};

fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut fields = line.split_whitespace();
        let mut stamp = || RestartStamp {
            date: fields.next().unwrap().parse().unwrap(),
            second: fields.next().unwrap().parse().unwrap(),
            nanos: fields.next().unwrap().parse().unwrap(),
        };
        let now = stamp();
        match ReadyInputs::from_stamps(stamp(), now, 2, false) {
            None => println!("exception"),
            Some(value) => println!("{:016x}", value.elapsed_for_comparison.to_bits()),
        }
    }
}
