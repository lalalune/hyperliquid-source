use node115_nonce_key_decode::sequence::{tracker::read_header, MemberError};
use std::io::{self, BufRead};
fn main() {
    let mut scratch = vec![];
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let (mask, s) = line.split_once(' ').unwrap();
        match read_header(s.as_bytes(), mask.parse().unwrap(), &mut scratch) {
            Ok((field, n)) => println!("{} {n}", field.map_or(5, |x| x as u8)),
            Err(MemberError::DuplicateField) => println!("D"),
            Err(MemberError::ExpectedColon) => println!("C"),
            Err(MemberError::ExhaustedBeforeColon) => println!("E"),
            x => panic!("{x:?}"),
        }
    }
}
