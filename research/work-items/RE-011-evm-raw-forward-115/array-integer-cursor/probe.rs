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
        use Integer::*;
        let (route, payload) = match integer(&mut rest, positive) {
            Complete(Item::Byte(b)) => ("byte", b as u64),
            Complete(Item::InvalidValue { tag, payload }) => (
                match tag {
                    1 => "u",
                    2 => "i",
                    3 => "f",
                    _ => panic!(),
                },
                payload,
            ),
            CurrentError(tag) => ("current", tag as u64),
            PeekError(tag) => ("peek", tag as u64),
            Overflow(v) => ("long", v),
            Decimal(v) => ("decimal", v),
            Exponent(v) => ("exp", v),
            _ => panic!(),
        };
        println!("{} {} {}", route, payload, data.len() - rest.len());
    }
}
