use node115_bridge_request_abi::words::{encode, Leaf::*, Value, Value::*};
use std::io::BufRead;

fn parse<'a>(data: &mut &'a [u8]) -> Value<'a> {
    let tag = data[0];
    let n = u16::from_le_bytes([data[1], data[2]]) as usize;
    *data = &data[3..];
    if tag >= 7 {
        let children = (0..n).map(|_| parse(data)).collect();
        return match tag {
            7 => FixedArray(children),
            8 => Array(children),
            9 => Tuple(children),
            _ => unreachable!(),
        };
    }
    let (b, rest) = data.split_at(n);
    *data = rest;
    Scalar(match tag {
        0 => Address(b.try_into().unwrap()),
        1 => Fixed(b),
        2 => Bytes(b),
        3 => Signed(b.try_into().unwrap()),
        4 => Unsigned(b.try_into().unwrap()),
        5 => Flag(b[0]),
        6 => Text(b),
        _ => unreachable!(),
    })
}

fn main() {
    for line in std::io::stdin().lock().lines() {
        let hex = line.unwrap();
        let bytes = (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect::<Vec<_>>();
        let mut data = bytes.as_slice();
        let mut values = Vec::new();
        while !data.is_empty() {
            values.push(parse(&mut data));
        }
        let words = encode(&values).unwrap();
        let bytes = flatten::collect_remaining(words.into_iter().flatten());
        print!("{} {} ", bytes.capacity(), bytes.len());
        for byte in bytes {
            print!("{byte:02x}");
        }
        println!();
    }
}
