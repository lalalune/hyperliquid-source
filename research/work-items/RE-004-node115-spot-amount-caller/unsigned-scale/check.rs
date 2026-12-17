use node115_spot_scalar_conversions::scale_spot_field;
use std::io::{self, BufRead};

fn main() {
    for line in io::stdin().lock().lines() {
        let raw: u64 = line.unwrap().parse().unwrap();
        println!("{}", scale_spot_field(raw).to_bits());
    }
}
