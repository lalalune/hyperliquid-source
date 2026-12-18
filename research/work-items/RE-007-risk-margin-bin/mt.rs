//! RE-007 #3916, node #115 0x4823c60. Specialize the derived visitor for
//! the bin fallback in rmp-serde 1.3.0 (decode.rs, any_inner).
use rmp_serde::decode::Error;
use serde::{
    de::value::{SeqAccessDeserializer, SeqDeserializer},
    Deserialize,
};

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[derive(Deserialize, Default, Debug)]
pub struct Token(pub u64);
#[derive(Deserialize, Debug)]
pub struct MarginTableSerde {
    pub description: String,
    pub margin_tiers: Vec<Tier>,
    #[serde(default)]
    pub collateral_token: Token,
}
// Only the 24-byte stride is visible here. The field choices follow
// src/node115-risk-margin-table-serde (MIT).
#[derive(Deserialize, Debug)]
pub struct Tier {
    pub lower_bound: u64,
    pub max_leverage: std::num::NonZeroU8,
    pub maintenance_deduction: u64,
}
pub type Bytes<'a> = SeqDeserializer<std::iter::Copied<std::slice::Iter<'a, u8>>, Error>;
#[inline(never)]
fn table(bytes: Bytes) -> Result<MarginTableSerde, Error> {
    MarginTableSerde::deserialize(SeqAccessDeserializer::new(bytes))
}
#[no_mangle]
pub fn caller(bytes: Bytes) -> Result<MarginTableSerde, Error> {
    table(bytes)
}
fn main() {
    std::hint::black_box(caller as fn(_) -> _);
    std::hint::black_box(
        <Error as serde::de::Error>::invalid_length as fn(usize, &dyn serde::de::Expected) -> Error,
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::{offset_of, size_of};
    fn failure(bytes: &[u8]) -> String {
        let a = table(SeqDeserializer::new(bytes.iter().copied())).unwrap_err();
        let mut wire = vec![0xc4, u8::try_from(bytes.len()).unwrap()];
        wire.extend_from_slice(bytes);
        let b = rmp_serde::from_slice::<MarginTableSerde>(&wire).unwrap_err();
        assert_eq!(a.to_string(), b.to_string());
        a.to_string()
    }
    #[test]
    fn layout() {
        assert_eq!(
            (size_of::<Bytes>(), size_of::<Tier>(), size_of::<Error>()),
            (24, 24, 32)
        );
        assert_eq!(
            (
                offset_of!(MarginTableSerde, margin_tiers),
                offset_of!(MarginTableSerde, collateral_token),
                size_of::<Result<MarginTableSerde, Error>>()
            ),
            (24, 48, 56)
        );
    }
    #[test]
    fn empty() {
        assert_eq!(
            failure(&[]),
            "invalid length 0, expected struct MarginTableSerde with 3 elements"
        );
    }
    #[test]
    fn rejection() {
        for n in 0..=255 {
            let message = format!("invalid type: integer `{n}`, expected a string");
            assert_eq!(failure(&[n]), message);
            assert_eq!(failure(&[n, 0, 255]), message);
        }
    }
    #[test]
    fn later_visitors() {
        use serde::de::value::U8Deserializer;
        for n in [0, 255] {
            let d = || U8Deserializer::<Error>::new(n);
            assert_eq!(
                Vec::<Tier>::deserialize(d()).unwrap_err().to_string(),
                format!("invalid type: integer `{n}`, expected a sequence")
            );
            assert_eq!(
                Token::deserialize(d()).unwrap_err().to_string(),
                format!("invalid type: integer `{n}`, expected tuple struct Token")
            );
        }
    }
    #[test]
    fn ordinary_array() {
        let x: MarginTableSerde = rmp_serde::from_slice(&[0x92, 0xa0, 0x90]).unwrap();
        assert_eq!(x.collateral_token.0, 0);
        let y: MarginTableSerde = rmp_serde::from_slice(&[0x93, 0xa0, 0x90, 7]).unwrap();
        assert_eq!(y.collateral_token.0, 7);
    }
}
