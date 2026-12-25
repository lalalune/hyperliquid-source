#![forbid(unsafe_code)]
//! Two distinct #115 continuations after a resolved 0x4716880 lookup.
use node115_fee_segments::{sum_extended, ExtendedMaps, Row, Segments};
use node115_fees::UserAddress;

fn combined(key: UserAddress, batch: Option<&Vec<Row>>, maps: &ExtendedMaps) -> u64 {
    let input = Segments {
        leading: (1, key),
        ranges: Some((Some(batch), None, None)),
    };
    sum_extended(input, 0, maps)
}

/// At 0x55cfba8 success continues to further checks at 0x55cfbb6.
pub fn ceiling(key: UserAddress, batch: Option<&Vec<Row>>, maps: &ExtendedMaps) -> Result<(), u16> {
    if combined(key, batch, maps) <= 2_000_000_000 {
        Ok(())
    } else {
        Err(0x119)
    }
}

/// Value in R9 at 0x560c3e5 along the 0x560c33b path.
pub fn allowance(key: UserAddress, batch: Option<&Vec<Row>>, maps: &ExtendedMaps) -> u64 {
    let volume = combined(key, batch, maps);
    if volume < 10_000_000 {
        0
    } else {
        10 + (volume / 10_000_000_000).min(70)
    }
}
