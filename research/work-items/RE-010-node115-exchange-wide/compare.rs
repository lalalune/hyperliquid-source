#![forbid(unsafe_code)]
use std::io::{self, BufRead};
use ruint::aliases::U256;

fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut words = line.split_whitespace();
        let exponent: i8 = words.next().unwrap().parse().unwrap();
        let value = U256::from_limbs(std::array::from_fn(|_| {
            words.next().unwrap().parse().unwrap()
        }));
        assert!(words.next().is_none());
        match wide::convert(0, exponent, value) {
            Some(result) => println!("{result}"),
            None => println!("none"),
        }
    }
}
