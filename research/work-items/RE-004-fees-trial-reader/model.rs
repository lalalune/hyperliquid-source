// SPDX-License-Identifier: MIT
#![deny(unsafe_op_in_unsafe_fn)]
use serde::Deserialize as De;
#[derive(De, Default)]
pub struct FeeRateMapSerde(pub [f64; 4]);
#[derive(De)]
#[serde(from = "FeeRateMapSerde")]
pub struct FeeRateMap(pub [f64; 4]);
impl From<FeeRateMapSerde> for FeeRateMap {
    fn from(x: FeeRateMapSerde) -> Self {
        let [a, b, c, d] = x.0;
        Self([a, b, c, d])
    }
}
#[derive(De, Default)]
pub struct Boms(pub f64);
#[derive(De)]
pub struct Date(pub chrono::NaiveDate);
#[derive(De)]
pub struct FeeTrial {
    #[serde(default)]
    pub b: FeeRateMap,
    #[serde(default)]
    pub n: FeeRateMap,
    pub e: Date,
}
#[derive(De)]
pub struct UserFeeState {
    #[serde(default)]
    pub r: FeeRateMap,
    #[serde(default)]
    pub b: Boms,
    #[serde(default)]
    pub t: Option<FeeTrial>,
    #[serde(default)]
    pub s: f64,
}
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
impl Default for FeeRateMap {
    fn default() -> Self {
        Self([0.; 4])
    }
}

#[unsafe(no_mangle)]
pub fn trial(bytes: &[u8]) -> Result<Option<FeeTrial>, rmp_serde::decode::Error> {
    rmp_serde::from_slice(bytes)
}
#[unsafe(no_mangle)]
pub fn skip(bytes: &[u8]) -> Result<serde::de::IgnoredAny, rmp_serde::decode::Error> {
    serde::Deserializer::deserialize_seq(
        &mut rmp_serde::Deserializer::from_read_ref(bytes),
        serde::de::IgnoredAny,
    )
}

// Preserve the callable ABI for invalid_length. Compiler context only.
pub type ErrorFactory = fn(usize, &dyn serde::de::Expected) -> rmp_serde::decode::Error;
#[unsafe(no_mangle)]
pub static BAD_LENGTH: ErrorFactory = serde::de::Error::invalid_length;

#[cfg(test)]
mod tests {
    use super::*;
    const DATE: &[u8] = b"\xaa2000-02-29";

    #[test]
    fn named_fields() {
        assert!(trial(&[0xc0]).unwrap().is_none());
        let wire = [b"\x82\xa1x\x91\xc0\xa1e".as_slice(), DATE].concat();
        let value = trial(&wire).unwrap().unwrap();
        assert_eq!(value.e.0.to_string(), "2000-02-29");
        assert_eq!(value.b.0, [0.; 4]);
        assert_eq!(value.n.0, [0.; 4]);
        for n in 0..wire.len() {
            assert!(trial(&wire[..n]).is_err());
        }
    }

    #[test]
    fn sequence() {
        let mut wire = vec![0x93, 0x94, 1, 2, 3, 4, 0x94, 5, 6, 7, 8];
        wire.extend_from_slice(DATE);
        let value = trial(&wire).unwrap().unwrap();
        assert_eq!(value.b.0, [1., 2., 3., 4.]);
        assert_eq!(value.n.0, [5., 6., 7., 8.]);
        for n in 0..wire.len() {
            assert!(trial(&wire[..n]).is_err());
        }
        for bad in [0x93, 0x95, 0xc0] {
            wire[1] = bad;
            assert!(trial(&wire).is_err());
        }
    }

    #[test]
    fn errors() {
        for input in [
            &[0x80][..],
            &[0x90],
            &[0x91, 0xc0],
            &[0x01],
            b"\x81\xa1e\xaa1900-02-29",
        ] {
            assert!(trial(input).is_err());
        }
        let duplicate = [b"\x82\xa1e".as_slice(), DATE, b"\xa1e", DATE].concat();
        let error = trial(&duplicate).err().unwrap();
        assert!(error.to_string().contains("duplicate field `e`"));
        assert!(trial(&[0x80])
            .err()
            .unwrap()
            .to_string()
            .contains("missing field `e`"));
    }
}
