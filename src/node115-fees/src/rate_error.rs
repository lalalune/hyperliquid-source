//! The unsigned-byte deserializer's cold FeeRateMap path at #115 0x36a54a0.
//! This conversion handles a scalar presented to the visitor. It does not
//! interpret a raw MessagePack marker as a decoded quantity.

use crate::rate_map::FeeRateMap;

impl TryFrom<u8> for FeeRateMap {
    type Error = String;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        Err(format!(
            "invalid type: integer `{value}`, expected tuple struct FeeRateMapSerde"
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scalar_never_converts_to_four_lanes() {
        for value in u8::MIN..=u8::MAX {
            let message = FeeRateMap::try_from(value).unwrap_err();
            let decimal = message
                .strip_prefix("invalid type: integer `")
                .unwrap()
                .strip_suffix("`, expected tuple struct FeeRateMapSerde")
                .unwrap();
            assert_eq!(decimal.parse::<u8>().unwrap(), value);
        }
    }
}
