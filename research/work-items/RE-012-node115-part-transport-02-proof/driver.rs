use node115_ipv6_groups::read_ipv6_prefix;
use std::io::{self, BufRead};

fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let input: Vec<_> = line
            .as_bytes()
            .chunks_exact(2)
            .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
            .collect();
        let mut cursor = &input[..];
        let result = read_ipv6_prefix(&mut cursor);
        let offset = cursor.as_ptr() as usize - input.as_ptr() as usize;
        print!("{offset} {} ", cursor.len());
        if let Some(bytes) = result {
            for byte in bytes {
                print!("{byte:02x}");
            }
        } else {
            print!("-");
        }
        println!();
    }
}
