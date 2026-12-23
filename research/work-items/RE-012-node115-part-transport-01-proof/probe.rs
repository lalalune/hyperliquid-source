use node115_lz4_decode::{decode, decode_detailed, DecodeFailure, DecodeError};
use std::io::{self, BufRead};

fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut fields = line.split_whitespace();
        let maximum = fields.next().unwrap().parse().unwrap();
        let input: Vec<u8> = fields.map(|v| v.parse().unwrap()).collect();
        let legacy = decode(&input, maximum);
        match decode_detailed(&input, maximum) {
            Err(DecodeFailure::OutputTooSmall(detail)) => {
                assert_eq!(legacy, Err(DecodeError::Output));
                println!("{} {} {detail}", detail.actual, detail.expected);
            }
            Err(DecodeFailure::Other(kind)) => {
                assert_eq!(legacy, Err(kind));
                println!("{kind:?}");
            }
            Ok(bytes) => {
                assert_eq!(legacy.as_ref(), Ok(&bytes));
                println!("ok {}", bytes.len());
            }
        }
    }
}
