use node115_hip3_disabled_record::{Mode, encode_limits_from_metadata};

#[test]
fn limits_span_and_order() {
    let mut input = [0; 0x130];
    for (i, chunk) in input[0xf8..0x128].chunks_exact_mut(8).enumerate() {
        chunk[0] = 10 + i as u8;
    }
    input[0x128..].fill(255);
    for len in 0..0x128 {
        assert!(encode_limits_from_metadata(&input[..len], Mode::Array).is_none());
    }
    for len in 0x128..=input.len() {
        assert_eq!(
            encode_limits_from_metadata(&input[..len], Mode::Array)
                .unwrap()
                .as_bytes(),
            &[0x96, 11, 12, 13, 14, 10, 15]
        );
    }
    input[..8].copy_from_slice(&(1u64 << 63).to_le_bytes());
    assert!(encode_limits_from_metadata(&input, Mode::Map).is_none());
}

#[test]
fn maximal_limits_map() {
    let input = [255; 0x128];
    let wire = encode_limits_from_metadata(&input, Mode::Map).unwrap();
    assert_eq!(wire.as_bytes().len(), 188);
    assert_eq!(wire.as_bytes()[0], 0x86);
    assert_eq!(wire.as_bytes().iter().filter(|&&b| b == 0xcf).count(), 6);
    assert!(wire.as_bytes().windows(2).any(|x| x == [0xd9, 38]));
}
