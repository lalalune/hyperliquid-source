use node115_spot_scalar_conversions::*;
use std::io::{self, BufRead};
fn main() {
    for line in io::stdin().lock().lines() {
        let v: Vec<u64> = line
            .unwrap()
            .split_whitespace()
            .map(|x| x.parse().unwrap())
            .collect();
        let mut data = [0; 64];
        for (chunk, x) in data.chunks_exact_mut(8).zip(&v[1..9]) {
            chunk.copy_from_slice(&x.to_le_bytes());
        }
        let pairs = [[v[9], v[10]]];
        let tokens = [
            Decimals {
                field_48: v[11] as u8,
                field_49: 0,
            },
            Decimals {
                field_48: 0,
                field_49: v[12] as u8,
            },
        ];
        let result = if v[0] == 0 {
            side_two_scalars(&data, &pairs, &tokens).map(Some)
        } else {
            let mut r = [0; 64];
            r[..2].copy_from_slice(&(v[13] as u16).to_le_bytes());
            r[16] = v[14] as u8;
            r[24..].copy_from_slice(&data[..40]);
            batch_side_two(&r, &pairs, &tokens)
        };
        match result {
            Err(e) => println!("{e:?}"),
            Ok(None) => println!("skip"),
            Ok(Some(x)) => println!(
                "{} {} {} {} {} {}",
                u8::from(x.price.is_some()),
                x.price.unwrap_or_default().to_bits(),
                x.amount.to_bits(),
                x.additional_amount.to_bits(),
                x.fixed_eight.to_bits(),
                x.interval
            ),
        }
    }
}
