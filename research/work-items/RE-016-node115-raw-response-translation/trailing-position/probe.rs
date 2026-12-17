use node115_raw_response_translation::{Decoded, finish_decoded};
use std::io::{self, BufRead};

fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let (start, hex) = line.split_once(' ').unwrap();
        let input: Vec<u8> = (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect();
        let result = finish_decoded::<()>(
            &input,
            start.parse().unwrap(),
            Ok(Decoded::Success([0; 32])),
        );
        println!("{result:?}");
    }
}
