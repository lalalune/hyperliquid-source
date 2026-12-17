#[path = "../../../src/node115-twap-cancel-signing-input/src/cancel_writer.rs"]
mod cancel_writer;
use cancel_writer::write_uint_into;
use std::io::{self, BufRead};

fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let (value, spare) = line.split_once(' ').unwrap();
        let mut buf = [0x5a; 12];
        let end = 1 + spare.parse::<usize>().unwrap();
        let (used, words) = match write_uint_into(&mut buf[1..end], value.parse().unwrap()) {
            Ok(n) => (n, String::from("ok")),
            Err(e) => (e.committed(), format!("{:x?}", e.cancel_error_words())),
        };
        println!("{used} {words} {buf:02x?}");
    }
}
