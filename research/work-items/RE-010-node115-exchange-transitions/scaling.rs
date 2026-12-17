#![forbid(unsafe_code)]

use std::io::{self, BufRead};
use token_scaling::{
    scaled_mul_div, scaled_percent_div, signed_exponent_scale_u256, ScalingError, TokenDecimals,
    U256,
};

fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut words = line.split_whitespace();
        let kind = words.next().unwrap();
        let result = if kind == "scaler" {
            let exponent = words.next().unwrap().parse().unwrap();
            let mut input = U256(std::array::from_fn(|_| {
                words.next().unwrap().parse().unwrap()
            }));
            let amount = signed_exponent_scale_u256(exponent, &mut input);
            for limb in input.0 {
                print!("{limb} ");
            }
            Ok(amount)
        } else {
            let mut next = || words.next().unwrap().parse::<u64>().unwrap();
            let (a, index, b, round) = (next(), next() as usize, next(), next() as u8);
            let tokens: Vec<_> = (0..next())
                .map(|_| TokenDecimals {
                    sz_decimals: next() as u8,
                    wei_decimals: next() as u8,
                })
                .collect();
            match kind {
                "muldiv" => scaled_mul_div(a, index, b, &tokens),
                "percent" => scaled_percent_div(a, index, b, round != 0, &tokens),
                _ => unreachable!(),
            }
        };
        assert!(words.next().is_none());
        match result {
            Ok(Some(amount)) => println!("{amount}"),
            Ok(None) => println!("none"),
            Err(ScalingError::InvalidDecimalDifference) => println!("scale_range"),
            Err(ScalingError::TokenIndexOutOfBounds { index, len }) => {
                assert!(index >= len);
                println!("tokens_oob");
            }
        }
    }
}
