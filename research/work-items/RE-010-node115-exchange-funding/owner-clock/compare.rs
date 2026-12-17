use node115_funding_read_reset::{FundingTime, SampleInterval};
use std::io::stdin;

fn main() {
    for line in stdin().lines() {
        let line = line.unwrap();
        let mut args = line.split_whitespace();
        let time = FundingTime(std::array::from_fn(|_| {
            args.next().unwrap().parse().unwrap()
        }));
        let mut interval = SampleInterval {
            milliseconds: args.next().unwrap().parse().unwrap(),
            last_bucket: args.next().unwrap().parse().unwrap(),
        };
        let advanced = time.begin_distribution(&mut interval);
        println!(
            "{line} {} {} {}",
            time.millis(),
            u8::from(advanced),
            interval.last_bucket
        );
    }
}
