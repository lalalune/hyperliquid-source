use node115_fee_rate_map_codec::{
    CacheState, ContainerKind, DecodeError, DecodeOutcome, decode_prefix, encode_bits,
};

#[test]
fn roundtrips_ieee754_special_bit_patterns_and_leaves_trailing_bytes_unread() {
    let words = [
        0x8000_0000_0000_0000, // -0.0
        0x7ff0_0000_0000_0000, // +inf
        0xfff0_0000_0000_0000, // -inf
        0x7ff8_1234_5678_9abc, // quiet NaN payload
    ];
    let wire = encode_bits(words);
    assert_eq!(wire[0], 0x94);
    for i in 0..4 {
        assert_eq!(wire[1 + i * 9], 0xcb);
    }

    let mut with_tail = wire.to_vec();
    with_tail.extend_from_slice(&[0xde, 0xad]);
    let obs = decode_prefix(&with_tail, 16);
    assert_eq!(obs.outcome, DecodeOutcome::Value(words));
    assert_eq!(obs.consumed, 37);
    assert_eq!(obs.depth_after, 16);
    assert_eq!(obs.cache, CacheState::Fresh);
}

#[test]
fn rejects_empty_truncated_depth_zero_and_bad_container_lengths() {
    let empty = decode_prefix(&[], 16);
    assert_eq!(empty.outcome, DecodeOutcome::Error(DecodeError::MarkerEof));

    let wire = encode_bits([1, 2, 3, 4]);
    for cut in 1..wire.len() {
        let obs = decode_prefix(&wire[..cut], 16);
        assert!(
            matches!(obs.outcome, DecodeOutcome::Error(_)),
            "truncation at {cut} must fail"
        );
    }

    // Depth 0 refuses container entry at the native depth-zero panic boundary.
    let d0 = decode_prefix(&wire, 0);
    assert_eq!(d0.outcome, DecodeOutcome::PanicBoundary(ContainerKind::Array));

    // Wrong fixarray length (3 instead of 4) fails.
    let mut short_arr = wire;
    short_arr[0] = 0x93;
    assert_eq!(
        decode_prefix(&short_arr, 16).outcome,
        DecodeOutcome::Error(DecodeError::InvalidLength(3))
    );

    // 5-element fixarray fails with ExcessElements after the 4th value.
    let mut long_arr = wire.to_vec();
    long_arr[0] = 0x95;
    long_arr.push(0x00);
    assert_eq!(
        decode_prefix(&long_arr, 16).outcome,
        DecodeOutcome::Error(DecodeError::ExcessElements)
    );
}
