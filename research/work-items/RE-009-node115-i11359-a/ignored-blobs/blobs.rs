// SPDX-License-Identifier: MIT
use rmp_serde::{decode::Error, Deserializer};
use serde::{de::IgnoredAny, Deserialize};
use std::io::{self, BufRead};

// Strings and binary values after singleton array wrappers.
fn project(b: &[u8]) -> (u8, usize) {
    let at = b.iter().take_while(|&&m| m == 0x91).count();
    let mut pos = at + 1;
    let n = match b[at] {
        m @ 0xa0..=0xbf => usize::from(m & 31),
        m @ (0xc4..=0xc6 | 0xd9..=0xdb) => {
            let width = 1 << if m < 0xd9 { m - 0xc4 } else { m - 0xd9 };
            let Some(count) = b.get(pos..pos + width) else {
                return (1, b.len());
            };
            pos += width;
            count.iter().fold(0usize, |n, &x| n * 256 + usize::from(x))
        }
        _ => unreachable!(),
    };
    if b.len() - pos < n {
        (1, pos)
    } else {
        (9, pos + n)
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
