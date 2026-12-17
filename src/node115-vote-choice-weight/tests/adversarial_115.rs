use node115_vote_choice_weight::encode;

#[test]
fn array_and_map_framing_for_all_three_choices() {
    assert_eq!(encode(0, 0, 0).as_slice(), b"\x92\xa3yes\x00");
    assert_eq!(encode(0, 1, 1).as_slice(), b"\x92\xa2no\x01");
    assert_eq!(encode(0, 2, 2).as_slice(), b"\x92\xa7abstain\x02");

    assert_eq!(
        encode(1, 0, 0).as_slice(),
        b"\x82\xa6choice\xa3yes\xa6weight\x00"
    );
    assert_eq!(
        encode(1, 1, 7).as_slice(),
        b"\x82\xa6choice\xa2no\xa6weight\x07"
    );
    assert_eq!(
        encode(1, 2, 42).as_slice(),
        b"\x82\xa6choice\xa7abstain\xa6weight\x2a"
    );
}

#[test]
fn all_choices_above_one_collapse_to_abstain() {
    for choice in [2u8, 3, 127, 128, 254, 255] {
        assert_eq!(encode(0, choice, 10), encode(0, 2, 10));
        assert_eq!(encode(1, choice, 10), encode(1, 2, 10));
    }
}

#[test]
fn unsigned_integer_width_boundaries_and_big_endian_encoding() {
    // 0..=127 -> FixPos (1 byte)
    assert_eq!(encode(0, 1, 127).as_slice(), b"\x92\xa2no\x7f");
    // 128..=255 -> 0xcc + 1 byte
    assert_eq!(encode(0, 1, 128).as_slice(), b"\x92\xa2no\xcc\x80");
    assert_eq!(encode(0, 1, 255).as_slice(), b"\x92\xa2no\xcc\xff");
    // 256..=65535 -> 0xcd + 2 BE bytes
    assert_eq!(encode(0, 1, 256).as_slice(), b"\x92\xa2no\xcd\x01\x00");
    assert_eq!(
        encode(0, 1, u64::from(u16::MAX)).as_slice(),
        b"\x92\xa2no\xcd\xff\xff"
    );
    // 65536..=u32::MAX -> 0xce + 4 BE bytes
    assert_eq!(
        encode(0, 1, 65536).as_slice(),
        b"\x92\xa2no\xce\x00\x01\x00\x00"
    );
    assert_eq!(
        encode(0, 1, u64::from(u32::MAX)).as_slice(),
        b"\x92\xa2no\xce\xff\xff\xff\xff"
    );
    // u32::MAX+1..=u64::MAX -> 0xcf + 8 BE bytes
    assert_eq!(
        encode(0, 1, 1u64 << 32).as_slice(),
        b"\x92\xa2no\xcf\x00\x00\x00\x01\x00\x00\x00\x00"
    );
    assert_eq!(
        encode(0, 1, u64::MAX).as_slice(),
        b"\x92\xa2no\xcf\xff\xff\xff\xff\xff\xff\xff\xff"
    );
}

#[test]
fn max_length_record_fills_exact_32_byte_capacity() {
    let encoded = encode(1, 2, u64::MAX);
    assert_eq!(encoded.as_slice().len(), 32);
    assert_eq!(
        encoded.as_slice(),
        b"\x82\xa6choice\xa7abstain\xa6weight\xcf\xff\xff\xff\xff\xff\xff\xff\xff"
    );
}

#[test]
fn raw_non_canonical_modes_preserve_observed_header_and_key_gates() {
    // mode == 2: header = ((2 ^ 1) << 4) | 0x82 = 0xb2; emits "choice" (mode != 0) but NOT "weight" (mode != 1).
    assert_eq!(encode(2, 0, 5).as_slice(), b"\xb2\xa6choice\xa3yes\x05");
    // mode == 0xff: ((0xff ^ 1) << 4) | 0x82 = 0xe2
    assert_eq!(encode(0xff, 1, 9).as_slice(), b"\xe2\xa6choice\xa2no\x09");
}
