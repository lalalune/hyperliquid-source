use node115_twap_quantity::{State, TimestampMs, plan};
use spot::plan_spot;
use std::io::{self, BufRead};
use std::num::NonZeroU64;

fn main() {
    let mut different = 0;
    let mut count = 0;
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let v: Vec<u64> = line
            .split_whitespace()
            .map(|s| s.parse().unwrap())
            .collect();
        let state = State {
            total: v[0],
            filled: v[1],
            slice_index: v[2],
            duration: f64::from_bits(v[3]),
            jitter: v[4] != 0,
        };
        let price = NonZeroU64::new(v[5]).unwrap();
        let ms = TimestampMs::new(v[6]).unwrap();
        let actual = plan_spot(state, price, ms).map(|s| s.quantity);
        assert_eq!(actual, Some(v[7]), "record {count}: {line}");
        different += usize::from(plan(state, price, ms).map(|s| s.quantity) != actual);
        count += 1;
    }
    println!("{count} spot matches, {different} perpetual substitutions detected");
    assert!(different > 0);
}
