use node115_spot_scalar_conversions::{Decimals, batch_scalars, scale_spot_field};
use std::io::{self, BufRead};

fn main() {
    let token = Decimals {
        field_48: 0,
        field_49: 0,
    };
    let mut record = [0; 64];
    record[..2].copy_from_slice(&0x1a2u16.to_le_bytes());
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let (kind, data) = line.split_once(' ').unwrap();
        let bits = data.parse::<u64>().unwrap();
        let value = if kind == "raw" {
            scale_spot_field(bits).to_bits()
        } else {
            bits
        };
        record[40..48].copy_from_slice(&value.to_le_bytes());
        let result = batch_scalars(&record, &[[0, 0]], &[token])
            .unwrap()
            .unwrap();
        println!("{}", result.interval);
    }
}
