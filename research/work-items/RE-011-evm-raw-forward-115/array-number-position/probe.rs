use node115_raw_hex_decoder::item::{decimal::read_positioned, start, Item, Step};
use std::io::{self, BufRead};

fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let (offset, hex) = line.split_once(' ').unwrap();
        let data: Vec<_> = hex
            .as_bytes()
            .chunks_exact(2)
            .map(|v| u8::from_str_radix(std::str::from_utf8(v).unwrap(), 16).unwrap())
            .collect();
        let mut rest = &data[offset.parse::<usize>().unwrap()..];
        let Step::Number { positive } = start(&mut rest, &mut true) else {
            panic!()
        };
        let mut cursor = data.len() - rest.len();
        match read_positioned(&data, &mut cursor, positive) {
            Ok(Item::Byte(value)) => println!("{cursor} byte {value}"),
            Ok(_) => panic!(),
            Err(e) => {
                let mut slot = [0xa5; 40];
                e.write(&mut slot);
                print!("{cursor} ");
                for byte in slot {
                    print!("{byte:02x}");
                }
                println!();
            }
        }
    }
}
