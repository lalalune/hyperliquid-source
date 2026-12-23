#![allow(dead_code)]
#[path = "../../../../src/info-api/src/role_cache.rs"]
mod role_cache;
use role_cache::{admit_at, Admission, CachedRole, CalendarTime};
use std::io::{self, Read, Write};

fn clock(data: &[u8]) -> CalendarTime {
    CalendarTime {
        date: i32::from_le_bytes(data[..4].try_into().unwrap()),
        second_of_day: u32::from_le_bytes(data[4..8].try_into().unwrap()),
        nanosecond: u32::from_le_bytes(data[8..12].try_into().unwrap()),
    }
}

fn main() {
    let mut input = Vec::new();
    io::stdin().read_to_end(&mut input).unwrap();
    let mut out = io::BufWriter::new(io::stdout().lock());
    for pair in input.chunks_exact(24) {
        let time = clock(pair);
        let now = clock(&pair[12..]);
        let expiry = time.checked_expiry().unwrap_or(CalendarTime::MAX);
        out.write_all(&expiry.date.to_le_bytes()).unwrap();
        out.write_all(&expiry.second_of_day.to_le_bytes()).unwrap();
        out.write_all(&expiry.nanosecond.to_le_bytes()).unwrap();
        for count in [60, 61] {
            let hit = CachedRole {
                role: (),
                time,
                count,
            };
            let decision = match admit_at(Some(hit), now) {
                Admission::Reuse(()) => 255,
                Admission::Refresh { count } => count as u8,
            };
            out.write_all(&[decision]).unwrap();
        }
    }
}
