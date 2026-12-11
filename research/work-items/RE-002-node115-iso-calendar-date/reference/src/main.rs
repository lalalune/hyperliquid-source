use chrono::{Datelike, NaiveDate};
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
        match input.parse::<NaiveDate>() {
            Ok(date) => println!("ok {} {}", date.year(), date.ordinal()),
            Err(err) => println!("err {:?}", err.kind()),
        }
    }
}
