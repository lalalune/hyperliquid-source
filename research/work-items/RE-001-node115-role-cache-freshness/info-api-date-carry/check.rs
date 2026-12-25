#![allow(dead_code)]
#[path = "../../../../src/info-api/src/role_cache.rs"]
mod role_cache;
use role_cache::CalendarTime;
use std::io::{self, Read, Write};

fn main() {
    let mut input = Vec::new();
    io::stdin().read_to_end(&mut input).unwrap();
    let mut output = io::BufWriter::new(io::stdout().lock());
    for bytes in input.chunks_exact(4) {
        let stamp = CalendarTime {
            date: i32::from_le_bytes(bytes.try_into().unwrap()),
            second_of_day: 86399,
            nanosecond: 0,
        };
        output.write_all(&stamp.next_date().unwrap_or(0).to_le_bytes()).unwrap();
    }
}
