// Offline adapter for the crate's prefix decoder.
use node115_u64_reader_state::{Error, decode_u64_bytes32};
use std::io::{self, BufRead};

fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let (limit, hex) = line.split_once(' ').unwrap();
        let limit = (limit != "-").then(|| limit.parse().unwrap());
        let data: Vec<_> = (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect();
        match decode_u64_bytes32(&data, limit) {
            Ok((n, bytes, used)) => {
                print!("ok {n} {used} ");
                for b in bytes {
                    print!("{b:02x}");
                }
                println!();
            }
            Err(Error::Limit) => println!("limit"),
            Err(Error::UnexpectedEnd { additional }) => println!("end {additional}"),
            Err(Error::Invalid {
                expected_raw,
                found_raw,
            }) => {
                println!("invalid {expected_raw} {found_raw}");
            }
        }
    }
}
