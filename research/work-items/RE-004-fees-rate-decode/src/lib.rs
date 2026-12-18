//! Node 115, 0x36a5440. Preserve the four wire lanes in order.
#![forbid(unsafe_code)]
use serde::Deserialize;

#[derive(Deserialize)]
pub struct FeeRateMapSerde(pub [f64; 4]);

#[derive(Deserialize)]
#[serde(from = "FeeRateMapSerde")]
pub struct FeeRateMap(pub f64, pub f64, pub f64, pub f64);

impl From<FeeRateMapSerde> for FeeRateMap {
    fn from(wire: FeeRateMapSerde) -> Self {
        let [a, b, c, d] = wire.0;
        Self(a, b, c, d)
    }
}

pub fn decode(
    input: &mut rmp_serde::Deserializer<rmp_serde::decode::ReadRefReader<'_, [u8]>>,
) -> Result<FeeRateMap, rmp_serde::decode::Error> {
    FeeRateMap::deserialize(input)
}
