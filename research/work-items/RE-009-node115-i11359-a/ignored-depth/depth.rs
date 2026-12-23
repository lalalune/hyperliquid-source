// SPDX-License-Identifier: MIT
use rmp_serde::{decode::Error, Deserializer};
use serde::{de::IgnoredAny, Deserialize};
use std::io::{self, BufRead};

// Projection for the fixture alphabet. A missing count consumes all remaining bytes.
fn one(input: &mut &[u8], depth: u16) -> Result<(), u8> {
    let (&m, tail) = input.split_first().ok_or(0u8)?;
    *input = tail;
    let (width, pair) = match m {
        0..=127 | 0xc0 => return Ok(()),
        0xc1 => return Err(2),
        0x80..=0x9f => (0, m < 0x90),
        0xdc..=0xdf => (if m & 1 == 0 { 2 } else { 4 }, m >= 0xde),
        _ => panic!("outside fixture alphabet"),
    };
    let count = if width == 0 {
        u32::from(m & 15)
    } else {
        if input.len() < width {
            *input = &[];
            return Err(1);
        }
        let (n, rest) = input.split_at(width);
        *input = rest;
        n.iter().fold(0u32, |a, &v| (a << 8) | u32::from(v))
    };
    if depth == 1 {
        return Err(8);
    }
    for _ in 0..count {
        one(input, depth - 1)?;
        if pair {
            one(input, depth - 1)?;
        }
    }
    Ok(())
}
fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let (expected, hex) = line.split_once(' ').unwrap();
        let bytes: Vec<_> = (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect();
        let mut rest = &bytes[..];
        let tag = one(&mut rest, 31).err().unwrap_or(9);
        let next = rest.first().copied();
        let mut de = Deserializer::from_read_ref(&bytes[..]);
        de.set_max_depth(31);
        let observed = match IgnoredAny::deserialize(&mut de) {
            Ok(_) => 9,
            Err(Error::DepthLimitExceeded) => 8,
            Err(Error::TypeMismatch(_)) => 2,
            Err(Error::InvalidMarkerRead(_)) => 0,
            Err(Error::InvalidDataRead(_)) => 1,
            x => panic!("{x:?}"),
        };
        let following = u8::deserialize(&mut de).ok();
        assert_eq!(expected, tag.to_string(), "{hex}");
        assert_eq!((tag, next), (observed, following), "{hex}");
        println!("{hex} {tag} {} {following:?}", bytes.len() - rest.len());
    }
}
