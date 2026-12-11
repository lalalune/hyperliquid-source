#[path = "../../../src/node115-base/src/iso_calendar_date.rs"]
mod iso_calendar_date;
use std::io::{self, BufRead};
fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let bytes: Vec<u8> = line
            .as_bytes()
            .chunks_exact(2)
            .map(|p| u8::from_str_radix(std::str::from_utf8(p).unwrap(), 16).unwrap())
            .collect();
        let input = std::str::from_utf8(&bytes).unwrap();
        match iso_calendar_date::parse_date(input) {
            Ok(date) => println!("ok {} {}", (date as i32) >> 13, (date >> 4) & 511),
            Err(err) => println!("err {err:?}"),
        }
    }
}
