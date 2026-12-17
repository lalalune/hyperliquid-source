use pricing::Pricing;
use std::collections::BTreeSet;
use std::io::{self, BufRead};

fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let v: Vec<u64> = line
            .split_whitespace()
            .map(|s| s.parse().unwrap())
            .collect();
        let set = BTreeSet::from([if v[2] == 1 { 10001 } else { 1 }]);
        let model = Pricing {
            group: 1,
            decimals: &[7, v[0] as u8],
            directional: v[1] == 1,
            attenuated: &set,
        };
        let mut called = false;
        let quote = model.adjustment(10001, v[3], || {
            called = true;
            (v[4], v[5])
        });
        assert_eq!(called, v[3] != 0);
        match quote {
            None => println!("none"),
            Some(q) => println!("{:016x} {} {}", q.fraction.to_bits(), q.first, q.second),
        }
    }
}
