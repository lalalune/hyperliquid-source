use std::io::{self, BufRead};

fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut words = line.split_whitespace();
        let mut read = || f64::from_bits(u64::from_str_radix(words.next().unwrap(), 16).unwrap());
        let entry = read();
        let liquidation = read();
        let roe = read();
        let mask = words.next().unwrap().parse::<u8>().unwrap();
        let mut values = [0.; 9];
        values[4] = roe;
        let row = grouped::Grouped {
            candidate: (mask & 2 != 0).then_some(liquidation),
            response: direct::Response {
                asset: asset::Asset {
                    decimals: 0,
                    name: Box::new([b'A']),
                },
                range: 1,
                numbers: numeric::Numeric {
                    tag: 0,
                    divisor: 1,
                    entry_price: (mask & 1 != 0).then_some(entry),
                    values,
                },
            },
        };
        let mut out = Vec::new();
        position_json::position(&mut out, &row).unwrap();
        println!("{}", String::from_utf8(out).unwrap());
    }
}
