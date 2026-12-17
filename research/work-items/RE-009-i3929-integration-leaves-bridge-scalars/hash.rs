// MIT. Evidence-only driver for the existing independently authored BLAKE3 library.
use std::io::{self, BufRead};
fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        assert!(line.len() % 2 == 0);
        let input: Vec<u8> = (0..line.len()).step_by(2)
            .map(|i| u8::from_str_radix(&line[i..i+2], 16).unwrap()).collect();
        for byte in node115_abci_blake3::blake3_hash(&input) { print!("{byte:02x}"); }
        println!();
    }
}
