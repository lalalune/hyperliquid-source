// RE-011 #3918. MIT. Independent writer tests for the widths in census.json.
use alloy_primitives::FixedBytes;
use serde::Serialize;
use std::io::{self, Write};

struct Limit(usize);
impl Write for Limit {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        let n = self.0.min(data.len());
        self.0 -= n;
        Ok(n)
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn check<const N: usize>(bin: &[u8], text: &[u8]) {
    let field = FixedBytes::<N>::from(std::array::from_fn(|i| (i as u8).wrapping_mul(173)));
    let payload = [bin, field.as_slice()].concat();
    let hex = field
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    let expected = [text, b"0x", hex.as_bytes()].concat();
    assert_eq!(rmp_serde::to_vec(&field).unwrap(), payload);
    assert_eq!(rmp_serde::to_vec_named(&field).unwrap(), payload);
    for n in [0, 1, bin.len(), payload.len() - 1, payload.len()] {
        let mut s = rmp_serde::Serializer::new(Vec::with_capacity(n));
        field.serialize(&mut s).unwrap();
        assert_eq!(s.into_inner(), payload);
        let mut limited = rmp_serde::Serializer::new(Limit(n));
        assert_eq!(field.serialize(&mut limited).is_ok(), n == payload.len());
    }
    let mut readable = rmp_serde::Serializer::new(Vec::new()).with_human_readable();
    field.serialize(&mut readable).unwrap();
    assert_eq!(readable.into_inner(), expected);
    let mut short = rmp_serde::Serializer::new(Limit(expected.len() - 1)).with_human_readable();
    assert!(field.serialize(&mut short).is_err());
}
#[test]
fn eight() {
    check::<8>(&[0xc4, 8], &[0xb2]);
}
#[test]
fn twenty() {
    check::<20>(&[0xc4, 20], &[0xd9, 42]);
}
#[test]
fn thirty_two() {
    check::<32>(&[0xc4, 32], &[0xd9, 66]);
}
#[test]
fn bloom() {
    check::<256>(&[0xc5, 1, 0], &[0xda, 2, 2]);
}
