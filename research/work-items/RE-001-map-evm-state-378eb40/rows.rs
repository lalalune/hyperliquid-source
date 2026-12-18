#![forbid(unsafe_code)]
#![allow(dead_code)]
pub mod l1;
use l1::L1Map;
use serde::{de, Deserialize, Deserializer};
use std::hint::black_box;

#[derive(Deserialize, Default)]
struct Time([u32; 3]);

#[derive(Deserialize, Default)]
#[serde(default)]
struct EvmUserState {
    g: u64,
    t: usize,
    b: bool,
    #[serde(rename = "T")]
    time: Time,
}

#[derive(PartialEq, Eq, PartialOrd, Ord)]
struct Key([u8; 20]);

struct Hex;
impl de::Visitor<'_> for Hex {
    type Value = Key;
    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("40 hexadecimal digits with an optional 0x prefix")
    }
    fn visit_str<E: de::Error>(self, text: &str) -> Result<Key, E> {
        let digits = text.strip_prefix("0x").unwrap_or(text);
        if !digits.bytes().all(|b| b.is_ascii_hexdigit()) || digits.len() != 40 {
            return Err(E::invalid_length(digits.len(), &self));
        }
        let mut bytes = [0; 20];
        for (i, byte) in bytes.iter_mut().enumerate() {
            *byte = u8::from_str_radix(&digits[2 * i..2 * i + 2], 16).map_err(E::custom)?;
        }
        Ok(Key(bytes))
    }
}
impl<'de> Deserialize<'de> for Key {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        d.deserialize_str(Hex)
    }
}
const _: () = {
    assert!(std::mem::size_of::<(Key, EvmUserState)>() == 56);
    assert!(std::mem::offset_of!((Key, EvmUserState), 1) == 24);
    assert!(std::mem::offset_of!(EvmUserState, b) == 28);
};
pub fn exercise_all(s: &str) {
    let _ = black_box(rmp_serde::from_slice::<L1Map<Key, EvmUserState>>(
        s.as_bytes(),
    ));
}

#[cfg(test)]
mod tests {
    use super::*;

    type Map = L1Map<Key, EvmUserState>;

    #[test]
    fn row_boundaries_and_errors() {
        for length in [0, 1, 64, 65] {
            let pairs: Vec<_> = (0..length)
                .rev()
                .map(|i| (format!("{i:040x}"), (i as u64, 0usize, true, [0u32; 3])))
                .collect();
            let encoded = rmp_serde::to_vec(&pairs).unwrap();
            assert!(rmp_serde::from_slice::<Map>(&encoded).is_ok());
            assert!(rmp_serde::from_slice::<Map>(&encoded[..encoded.len() - 1]).is_err());
        }
        let key = "ab".repeat(20);
        let encode = |keys: &[&str]| {
            let pairs: Vec<_> = keys
                .iter()
                .map(|k| (k, (0u64, 0usize, true, [0u32; 3])))
                .collect();
            rmp_serde::to_vec(&pairs).unwrap()
        };
        let dup = encode(&[&key, &"00".repeat(20), &format!("0x{key}")]);
        assert!(rmp_serde::from_slice::<Map>(&dup)
            .err()
            .unwrap()
            .to_string()
            .contains("duplicate key"));
        for bad in ["a".repeat(39), "a".repeat(41), "g".repeat(40)] {
            assert!(rmp_serde::from_slice::<Map>(&encode(&[&bad])).is_err());
        }
    }
}
