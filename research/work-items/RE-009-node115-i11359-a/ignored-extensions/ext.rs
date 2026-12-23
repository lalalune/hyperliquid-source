// SPDX-License-Identifier: MIT
use rmp_serde::{decode::Error, Deserializer};
use serde::{de::IgnoredAny, Deserialize};
use std::io::{self, BufRead};

// One extension after zero or more single-element arrays.
fn project(b: &[u8]) -> (u8, usize) {
    let level = b.iter().take_while(|&&x| x == 0x91).count();
    let mut cursor = level + 1;
    let size = match b[level] {
        m @ 0xd4..=0xd8 => 1usize << (m - 0xd4),
        m @ 0xc7..=0xc9 => {
            let width = 1 << (m - 0xc7);
            let Some(len) = b.get(cursor..cursor + width) else {
                return (1, b.len());
            };
            cursor += width;
            len.iter().fold(0usize, |n, &x| (n << 8) | usize::from(x))
        }
        _ => unreachable!(),
    };
    if level == 30 {
        return (8, cursor);
    }
    if cursor == b.len() {
        return (1, cursor);
    }
    cursor += 1;
    if size > b.len() - cursor {
        (1, cursor)
    } else {
        (9, cursor + size)
    }
}
fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut fields = line.split_whitespace();
        let tag: u8 = fields.next().unwrap().parse().unwrap();
        let n: usize = fields.next().unwrap().parse().unwrap();
        let hex = fields.next().unwrap();
        let bytes: Vec<_> = (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect();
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
        assert_eq!(project(&bytes), (tag, n), "{hex}");
        assert_eq!(observed, tag, "{hex}");
        // Every surviving byte in this corpus is a positive fixint.
        for &x in &bytes[n..] {
            assert_eq!(u8::deserialize(&mut de).unwrap(), x, "{hex}");
        }
        assert!(
            matches!(u8::deserialize(&mut de), Err(Error::InvalidMarkerRead(_))),
            "{hex}"
        );
        println!("{hex} {tag} {n} {}", bytes.len() - n);
    }
}
