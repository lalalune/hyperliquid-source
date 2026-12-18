//! Node #115 0x36a5440 copies the successful lanes in order and propagates errors.
use node115_fees::fee_rate_map_codec::{DecodeError, DecodeOutcome, decode_prefix, encode_bits};
use node115_fees::rate_map::FeeRateMap;

#[test]
fn no_arithmetic_or_reordering_on_success() {
    let words = [
        0x8000_0000_0000_0000,
        0x7ff0_0000_0000_0051,
        1,
        0x7ff0_0000_0000_0000,
    ];
    let DecodeOutcome::Value(bits) = decode_prefix(&encode_bits(words), 2).outcome else {
        panic!("expected four binary64 lanes")
    };
    let map = FeeRateMap::from_wire::<DecodeError>(Ok(bits.map(f64::from_bits))).unwrap();
    assert_eq!(map.lanes().map(f64::to_bits), words);
}

#[test]
fn truncated_fourth_lane_keeps_the_reader_error() {
    let bytes = encode_bits([1, 2, 3, 4]);
    let status = decode_prefix(&bytes[..36], 2);
    assert_eq!(
        status.outcome,
        DecodeOutcome::Error(DecodeError::TruncatedRead)
    );
    assert_eq!(FeeRateMap::from_wire(Err(status)).unwrap_err(), status);
}
