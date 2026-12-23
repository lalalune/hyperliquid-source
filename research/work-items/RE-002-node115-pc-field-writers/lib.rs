// SPDX-License-Identifier: MIT
//! #115 Pc serialization probe for the six S323 and exchange writer frames.
//! Reuses the two root writers and the element layout of the earlier Pc packet.
use serde::{Serialize, Serializer};

fn is_zero(v: &u64) -> bool {
    *v == 0
}

#[inline]
fn absent(value: &Option<u64>) -> bool {
    value.as_ref().is_none()
}

#[inline]
fn emit<S: Serializer>(value: &Option<u64>, serializer: S) -> Result<S::Ok, S::Error> {
    match value {
        Some(number) => serializer.serialize_u64(*number),
        None => serializer.serialize_none(),
    }
}

#[derive(Serialize)]
pub struct Pc {
    #[serde(skip_serializing_if = "is_zero")]
    pub p: u64,
    #[serde(rename = "P", skip_serializing_if = "is_zero")]
    pub pp: u64,
    #[serde(skip_serializing_if = "absent", serialize_with = "emit")]
    pub c: Option<u64>,
}

#[inline(never)]
pub fn named(v: &[(u64, Pc)]) -> Result<Vec<u8>, rmp_serde::encode::Error> {
    rmp_serde::to_vec_named(v)
}

#[inline(never)]
pub fn compact(v: &[(u64, Pc)]) -> Result<Vec<u8>, rmp_serde::encode::Error> {
    rmp_serde::to_vec(v)
}

#[inline(never)]
pub fn one_named(v: &Pc) -> Result<Vec<u8>, rmp_serde::encode::Error> {
    rmp_serde::to_vec_named(v)
}

#[inline(never)]
pub fn one_buffered(v: &Pc) -> Result<Vec<u8>, rmp_serde::encode::Error> {
    let mut s = rmp_serde::Serializer::new(Vec::new()).with_struct_map();
    v.serialize(&mut s)?;
    Ok(s.into_inner())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn check(v: &Pc, expected: &[u8]) {
        assert_eq!(one_named(v).unwrap(), expected);
        assert_eq!(one_buffered(v).unwrap(), expected);
    }

    #[test]
    fn presence_and_order() {
        for bits in 0u8..8 {
            let v = Pc {
                p: u64::from(bits & 1),
                pp: u64::from(bits & 2),
                c: (bits & 4 != 0).then_some(0),
            };
            let mut msg = vec![0x80 + bits.count_ones() as u8];
            for (bit, key, value) in [(1, b'p', 1), (2, b'P', 2), (4, b'c', 0)] {
                if bits & bit != 0 {
                    msg.extend([0xa1, key, value]);
                }
            }
            check(&v, &msg);
        }
    }

    #[test]
    fn integer_width_boundaries() {
        for (value, encoding) in [
            (127, &[0x7f][..]),
            (128, &[0xcc, 0x80]),
            (255, &[0xcc, 0xff]),
            (256, &[0xcd, 1, 0]),
            (65536, &[0xce, 0, 1, 0, 0]),
            (1 << 32, &[0xcf, 0, 0, 0, 1, 0, 0, 0, 0]),
            (u64::MAX, &[0xcf, 255, 255, 255, 255, 255, 255, 255, 255]),
        ] {
            let v = Pc {
                p: 0,
                pp: 0,
                c: Some(value),
            };
            let mut msg = vec![0x81, 0xa1, b'c'];
            msg.extend_from_slice(encoding);
            check(&v, &msg);
        }
    }

    #[test]
    fn sequence_skips_absent_fields() {
        let v = Pc {
            p: 1,
            pp: 0,
            c: Some(2),
        };
        assert_eq!(compact(&[(5, v)]).unwrap(), [0x91, 0x92, 5, 0x92, 1, 2]);
    }
}
