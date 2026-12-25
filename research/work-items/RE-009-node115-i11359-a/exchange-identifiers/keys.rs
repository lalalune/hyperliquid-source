// SPDX-License-Identifier: MIT
use rmp_serde::decode::Error as Wire;
use serde::de::{Deserialize, Deserializer, Error, IgnoredAny, MapAccess, Visitor};
use std::{
    fmt,
    io::{self, BufRead},
};

#[inline(never)]
fn recognized(s: &[u8]) -> bool {
    s == b"exchange"
}

struct Key(bool, char);
struct Identifier;
impl<'de> Visitor<'de> for Identifier {
    type Value = Key;
    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("field identifier")
    }
    fn visit_bytes<E: Error>(self, b: &[u8]) -> Result<Key, E> {
        Ok(Key(recognized(b), 'B'))
    }
    fn visit_str<E: Error>(self, s: &str) -> Result<Key, E> {
        Ok(Key(recognized(s.as_bytes()), 'T'))
    }
}
impl<'de> Deserialize<'de> for Key {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        d.deserialize_identifier(Identifier)
    }
}
struct State<'a>(&'a mut String);
impl<'de> Visitor<'de> for State<'_> {
    type Value = u8;
    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("map")
    }
    fn visit_map<M: MapAccess<'de>>(self, mut map: M) -> Result<u8, M::Error> {
        let mut child = None;
        while let Some(Key(found, path)) = map.next_key()? {
            self.0.push(path);
            if found {
                if child.is_some() {
                    return Err(M::Error::duplicate_field("exchange"));
                }
                self.0.push('C');
                child = Some(map.next_value()?);
            } else {
                self.0.push('S');
                map.next_value::<IgnoredAny>()?;
            }
        }
        child.ok_or_else(|| M::Error::missing_field("exchange"))
    }
}
fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let bytes: Vec<_> = line
            .as_bytes()
            .chunks_exact(2)
            .map(|h| u8::from_str_radix(std::str::from_utf8(h).unwrap(), 16).unwrap())
            .collect();
        let mut d = rmp_serde::Deserializer::from_read_ref(&bytes[..]);
        d.set_max_depth(32);
        let mut trace = String::new();
        let tag = match d.deserialize_map(State(&mut trace)) {
            Ok(42) => 9,
            Err(Wire::Syntax(_)) => 6,
            Err(Wire::InvalidMarkerRead(_)) => 0,
            Err(Wire::InvalidDataRead(_)) => 1,
            Err(Wire::TypeMismatch(_)) => 2,
            x => panic!("{line} {x:?}"),
        };
        print!("{trace}/{tag}/");
        if tag == 2 {
            let Key(true, path) = Key::deserialize(&mut d).unwrap() else {
                panic!("lost key")
            };
            print!("{path}");
        }
        while let Ok(v) = u8::deserialize(&mut d) {
            print!("{v:02x}")
        }
        println!();
    }
}
