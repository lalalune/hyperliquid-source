//! MessagePack spot metadata, Linux x86-64 node #115, RE-004 #3908.
//! SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
//! The byte-sequence visitor at 0x2f88750 is the measured specialization.
//! Ordinary array decoding also uses the schema, with a different visitor.

#![forbid(unsafe_code)]

use node115_assets::{SpotPairMeta, Token};
use serde::Deserialize;

#[derive(Deserialize, Debug)]
pub struct TokenIndex(pub usize);

#[derive(Deserialize, Debug)]
pub struct SideMap<T>(pub [T; 2]);

#[derive(Deserialize, Default, Debug)]
pub struct Time(pub chrono::NaiveDateTime);

#[derive(Deserialize, Debug)]
pub struct SpotInfo {
    pub tokens: SideMap<TokenIndex>,
    #[serde(default)]
    pub deploy_time: Time,
}

impl SpotInfo {
    /// The pair uses the base index first and the quote index second.
    pub fn pair(&self) -> SpotPairMeta {
        let [base, quote] = &self.tokens.0;
        SpotPairMeta {
            base: Token(base.0 as u64),
            quote: Token(quote.0 as u64),
        }
    }
}

#[inline(never)]
pub fn decode(input: &[u8]) -> Result<SpotInfo, rmp_serde::decode::Error> {
    rmp_serde::from_slice(input)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bin_requires_a_pair_as_the_first_field() {
        let error = decode(&[0xc4, 0]).unwrap_err().to_string();
        assert!(error.contains("invalid length 0"));
        assert!(error.contains("struct SpotInfo with 2 elements"));
        for byte in 0..=255 {
            assert!(decode(&[0xc4, 1, byte]).is_err());
        }
        assert!(decode(&[0xc4, 2, 0, 1]).is_err());
        assert!(decode(&[0xc4, 2, 0]).is_err());
    }

    #[test]
    fn array_pair_and_epoch_default() {
        let info = decode(&[0x91, 0x92, 0, 0xcc, 255]).unwrap();
        let pair = info.pair();
        assert_eq!((pair.base, pair.quote), (Token(0), Token(255)));
        assert_eq!(info.deploy_time.0.and_utc().timestamp(), 0);
        assert!(decode(&[0x91, 0x91, 1]).is_err());
        assert!(decode(&[0x91, 0x92, 1, 0xff]).is_err());
    }

    #[test]
    fn explicit_deployment_time() {
        let mut wire = vec![0x92, 0x92, 7, 3, 0xb3];
        wire.extend(b"1970-01-01T00:00:01");
        assert_eq!(decode(&wire).unwrap().deploy_time.0.and_utc().timestamp(), 1);
        wire.pop();
        assert!(decode(&wire).is_err());
    }
}
