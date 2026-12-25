use node115_bridge_request_abi::words::Leaf::*;
use std::io::BufRead;

fn main() {
    for line in std::io::stdin().lock().lines() {
        let line = line.unwrap();
        let (tag, hex) = line.split_once(' ').unwrap();
        let data = (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect::<Vec<_>>();
        let b = data.as_slice();
        let mut out = vec![[0xa5; 32]];
        match tag {
            "0" => Address(b.try_into().unwrap()),
            "1" => Fixed(b),
            "2" => Bytes(b),
            "3" => Signed(b.try_into().unwrap()),
            "4" => Unsigned(b.try_into().unwrap()),
            "5" => Flag(b[0]),
            "6" => Text(b),
            _ => unreachable!(),
        }
        .append(&mut out);
        for byte in out.iter().flatten() {
            print!("{byte:02x}");
        }
        println!();
    }
}
