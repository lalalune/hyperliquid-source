use node115_raw_hex_decoder::item::*;
use std::io::{self, BufRead};
fn main() {
    for line in io::stdin().lock().lines() {
        let s = line.unwrap();
        let data: Vec<u8> = s
            .as_bytes()
            .chunks_exact(2)
            .map(|v| u8::from_str_radix(std::str::from_utf8(v).unwrap(), 16).unwrap())
            .collect();
        let mut rest = &data[..];
        let mut first = true;
        let Step::Number { positive } = start(&mut rest, &mut first) else {
            panic!()
        };
        use decimal::*;
        let (n, scale) = match integer(&mut rest, positive) {
            Integer::Exponent(n) => (n, 0),
            Integer::Decimal(n) => match fraction(&mut rest, positive, n) {
                Decimal::Exponent {
                    magnitude, scale, ..
                } => (magnitude, scale),
                _ => panic!(),
            },
            _ => panic!(),
        };
        let result = exponent(&mut rest, positive, n, scale);
        let used = data.len() - rest.len();
        match result {
            Decimal::Complete(Item::InvalidValue { tag: 3, payload }) => {
                println!("{used} f {payload}")
            }
            Decimal::PeekError(code) => println!("{used} peek {code}"),
            _ => panic!(),
        }
    }
}
