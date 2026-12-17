use node115_nonce_ring::{ArrayPrefix::*, read_array_prefix};
use std::io::{self, BufRead};

fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let (depth, hex) = line.split_once(' ').unwrap();
        let mut depth: u16 = depth.parse().unwrap();
        let data: Vec<_> = hex
            .as_bytes()
            .chunks_exact(2)
            .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
            .collect();
        let mut input = &data[..];
        let decision = read_array_prefix(&mut input, &mut depth).unwrap();
        assert_eq!(input, &data[data.len() - input.len()..]);
        assert_eq!(input.as_ptr_range().end, data.as_ptr_range().end);
        print!("{} {} ", input.len(), depth);
        match decision {
            Error(tag) => println!("error {tag}"),
            ZeroDepth => println!("zero"),
            Enter {
                count,
                reserve_bytes,
            } => println!("enter {count} {reserve_bytes}"),
        }
    }
}
