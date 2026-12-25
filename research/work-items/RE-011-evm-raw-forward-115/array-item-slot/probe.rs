use node115_raw_hex_decoder::item::*;
use std::io::{self, BufRead};
fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut fields = line.split_whitespace();
        let mut next = || fields.next().unwrap().parse::<u64>().unwrap();
        let mode = next();
        let a = next();
        if mode == 0 {
            let mut first = a == 1;
            let data: Vec<_> = fields.map(|v| v.parse::<u8>().unwrap()).collect();
            let mut rest = &data[..];
            let code = match start(&mut rest, &mut first) {
                Step::End => 0,
                Step::Syntax(t) => t,
                Step::InvalidType => 30,
                Step::Number { positive } => 31 + positive as u8,
            };
            println!("{} {} {}", code, data.len() - rest.len(), first as u8);
        } else {
            let b = next();
            let mut slot = [next() as u8; 16];
            let item = if mode == 2 { Item::End } else { number(a, b) };
            let (tag, word) = match item {
                Item::InvalidValue { tag, payload } => (tag, payload),
                _ => (0, 0),
            };
            item.write(&mut slot, 0x1122334455667788);
            println!("{} {} {:032x}", tag, word, u128::from_be_bytes(slot));
        }
    }
}
