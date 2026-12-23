// SPDX-License-Identifier: MIT
use rmp_serde::decode::Error;
use serde::{de::IgnoredAny, Deserialize};
use std::io::{self, BufRead};

fn tag<T>(result: Result<T, Error>) -> u8 {
    match result {
        Ok(_) => 9,
        Err(Error::InvalidDataRead(_)) => 1,
        Err(Error::InvalidMarkerRead(_)) => 0,
        Err(Error::TypeMismatch(_)) => 2,
        Err(Error::DepthLimitExceeded) => 8,
        other => panic!("unexpected {:?}", other.err()),
    }
}
fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let input: Vec<_> = line
            .as_bytes()
            .chunks_exact(2)
            .map(|s| u8::from_str_radix(std::str::from_utf8(s).unwrap(), 16).unwrap())
            .collect();
        let mut de = rmp_serde::Deserializer::from_read_ref(&input[..]);
        let first = tag(IgnoredAny::deserialize(&mut de));
        assert_eq!(first, tag(restart_skip::skip(&input)));
        let next = u8::deserialize(&mut de);
        println!("{} {:?}", first, next.ok());
    }
}
