use node115_spot_scalar_conversions::{Decimals, Stop, batch_scalars};
use std::io::{self, BufRead};

fn main() {
    for line in io::stdin().lock().lines() {
        let data: Vec<u64> = line
            .unwrap()
            .split_whitespace()
            .map(|x| x.parse().unwrap())
            .collect();
        let [tag, route, index, base, quote, size, wei, qty, p, q] = data[..] else {
            panic!()
        };
        let mut record = [0xa5; 64];
        record[..2].copy_from_slice(&(tag as u16).to_le_bytes());
        record[16] = route as u8;
        for (offset, word) in [(8, p), (24, index), (32, qty), (48, q)] {
            record[offset..offset + 8].copy_from_slice(&word.to_le_bytes());
        }
        let tokens = [
            Decimals {
                field_48: 255,
                field_49: wei as u8,
            },
            Decimals {
                field_48: size as u8,
                field_49: 0,
            },
        ];
        match batch_scalars(&record, &[[9, 9], [base, quote]], &tokens) {
            Ok(Some(v)) => println!(
                "{} {} {} {} {}",
                v.amount.to_bits(),
                v.first_price.to_bits(),
                v.second_price.to_bits(),
                v.second_present as u8,
                v.side
            ),
            Ok(None) => println!("skip"),
            Err(Stop::PairIndex) => println!("pair"),
            Err(Stop::TokenIndex) => println!("token"),
            Err(Stop::DecimalScale) => println!("scale"),
        }
    }
}
