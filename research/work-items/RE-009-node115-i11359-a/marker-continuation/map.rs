// SPDX-License-Identifier: MIT
use rmp_serde::decode::Error as Wire;
use serde::de::{Deserialize, Deserializer, Error, IgnoredAny, MapAccess, Visitor};
use std::{
    fmt,
    io::{self, BufRead},
};

// A one-byte stand-in for the child after key selection.
struct Restart(bool);
impl<'de> Visitor<'de> for Restart {
    type Value = u8;
    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("restart map")
    }
    fn visit_map<M: MapAccess<'de>>(self, mut m: M) -> Result<u8, M::Error> {
        let mut child = None;
        while let Some(k) = if self.0 {
            m.next_key::<Option<u8>>()?.map(|k| k.unwrap())
        } else {
            m.next_key::<u8>()?
        } {
            if k == 0 {
                if child.is_some() {
                    return Err(M::Error::duplicate_field("exchange"));
                }
                child = Some(m.next_value()?);
            } else if self.0 {
                m.next_value::<Option<IgnoredAny>>()?;
            } else {
                m.next_value::<IgnoredAny>()?;
            }
        }
        child.ok_or_else(|| M::Error::missing_field("exchange"))
    }
}
fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let b: Vec<_> = line
            .as_bytes()
            .chunks_exact(2)
            .map(|h| u8::from_str_radix(std::str::from_utf8(h).unwrap(), 16).unwrap())
            .collect();
        for cache in [false, true] {
            let mut d = rmp_serde::Deserializer::from_read_ref(&b[..]);
            d.set_max_depth(32);
            let answer = match d.deserialize_map(Restart(cache)) {
                Ok(x) => format!("9/{x}"),
                Err(Wire::InvalidMarkerRead(_)) => "0".into(),
                Err(Wire::InvalidDataRead(_)) => "1".into(),
                Err(Wire::TypeMismatch(_)) => "2".into(),
                Err(Wire::Syntax(_)) => "6".into(),
                e => panic!("{line} {e:?}"),
            };
            print!("{answer}/{:?} ", u8::deserialize(&mut d).ok());
        }
        println!();
    }
}
