#[path = "../../../src/node115-mixed-tuple-threshold/caller.rs"]
mod caller;
use caller::{write_checked_prefix, CallerCheck};
use std::io::{self, BufRead};

fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut words = line.split_whitespace().map(|s| s.parse::<u64>().unwrap());
        let mut next = || words.next().unwrap();
        let check = match next() {
            0 => CallerCheck::ReturnedLimit {
                value: next(),
                limit: next(),
            },
            1 => CallerCheck::Product(next()),
            _ => panic!("unknown caller"),
        };
        let mut triple = || [(); 3].map(|_| u32::try_from(next()).unwrap());
        let (a, b) = (triple(), triple());
        let mut out = [0x55, 0xaa, 0xcc];
        let size = write_checked_prefix(check, a, b, next(), next(), next(), &mut out);
        assert_eq!(words.next(), None);
        println!(
            "{} {:02x}{:02x}{:02x}",
            size.unwrap_or(0),
            out[0],
            out[1],
            out[2]
        );
    }
}
