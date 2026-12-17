//! Adversarial #3911 boundary tests for node115-lz4-decode.

use node115_lz4_decode::{DecodeError, decode};

#[test]
fn short_header_and_limit_check_precede_block_parsing() {
    for len in 0..4usize {
        assert_eq!(decode(&vec![0u8; len], u64::MAX), Err(DecodeError::Header));
    }
    // Capacity > maximum fails with Limit even when block bytes are empty/corrupt
    assert_eq!(decode(&[10, 0, 0, 0], 9), Err(DecodeError::Limit));
    assert_eq!(decode(&[0xFF, 0xFF, 0xFF, 0xFF], u64::from(u32::MAX) - 1), Err(DecodeError::Limit));
}

#[test]
fn multi_255_literal_and_match_extensions_decode_exact_bytes() {
    // 270 literals (15 + 255 + 0) of 'X', followed by match of distance 1 and
    // length 4 + 15 + 255 + 2 = 276, followed by terminal zero-literal token 0x00.
    let mut block = Vec::new();
    let total = (270u32 + 276u32).to_le_bytes();
    block.extend_from_slice(&total);
    block.push(0xFF); // 15 literals + 15 match nibble
    block.extend_from_slice(&[255, 0]); // literal excess = 255 -> 270 literals
    block.extend_from_slice(&[b'X'; 270]);
    block.extend_from_slice(&1u16.to_le_bytes()); // distance 1
    block.extend_from_slice(&[255, 2]); // match excess = 257 -> length 19 + 257 = 276
    block.push(0x00); // terminal 0-literal token

    let out = decode(&block, 1024).unwrap();
    assert_eq!(out.len(), 546);
    assert!(out.iter().all(|&b| b == b'X'));
}

#[test]
fn history_underflow_truncated_offset_and_truncated_extensions_fail_closed() {
    // Distance 2 when only 1 literal byte has been written -> History
    assert_eq!(
        decode(&[10, 0, 0, 0, 0x10, b'A', 2, 0, 0x00], 10),
        Err(DecodeError::History)
    );

    // Truncated 1-byte offset after literals -> Input
    assert_eq!(
        decode(&[10, 0, 0, 0, 0x10, b'A', 1], 10),
        Err(DecodeError::Input)
    );

    // Truncated literal length extension (255 without terminator) -> Input
    assert_eq!(
        decode(&[300u32.to_le_bytes().as_slice(), &[0xF0, 255]].concat(), 500),
        Err(DecodeError::Input)
    );

    // Truncated match length extension (255 without terminator) -> Input
    assert_eq!(
        decode(&[300u32.to_le_bytes().as_slice(), &[0x1F, b'A', 1, 0, 255]].concat(), 500),
        Err(DecodeError::Input)
    );
}

#[test]
fn output_capacity_overflow_on_literals_and_on_match() {
    // 3 literals exceed announced capacity 2 -> Output
    assert_eq!(
        decode(&[2, 0, 0, 0, 0x30, b'a', b'b', b'c'], 10),
        Err(DecodeError::Output)
    );
    // 1 literal + 4-byte match = 5 exceeds announced capacity 4 -> Output (precedes History check!)
    assert_eq!(
        decode(&[4, 0, 0, 0, 0x10, b'a', 99, 0, 0x00], 10),
        Err(DecodeError::Output)
    );
}
