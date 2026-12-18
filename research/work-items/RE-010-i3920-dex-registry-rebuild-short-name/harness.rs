// MIT. Execute authored Rust only, with hex-encoded valid UTF-8 fixtures.
#[path="candidate.rs"] mod candidate;
use std::io::{self, BufRead};
fn main() {
    for line in io::stdin().lock().lines() {
        let line=line.unwrap();
        let bytes: Vec<u8>=(0..line.len()).step_by(2).map(|i|u8::from_str_radix(&line[i..i+2],16).unwrap()).collect();
        println!("{}",candidate::short_name(std::str::from_utf8(&bytes).unwrap()));
    }
}
