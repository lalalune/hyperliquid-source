//! Node #115 boundary and adversarial tests for `node115-block-handle-codec`
//! (SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).

use node115_block_handle_codec::{
    BAD_BLOCK_HANDLE, BlockHandle, InputSlice, decode_into, decode_varint64, encode,
    encode_varint64,
};

#[test]
fn varint64_round_trips_every_7bit_width_boundary_and_u64_max() {
    let values: &[u64] = &[
        0,
        1,
        0x7f,
        0x80,
        (1 << 14) - 1,
        1 << 14,
        (1 << 21) - 1,
        1 << 21,
        (1 << 56) - 1,
        1 << 56,
        (1 << 63) - 1,
        1 << 63,
        u64::MAX - 1,
        u64::MAX,
    ];
    for &v in values {
        let mut buf = Vec::new();
        encode_varint64(v, &mut buf);
        let (decoded, end) = decode_varint64(&buf, 0).expect("decode_varint64");
        assert_eq!(decoded, v);
        assert_eq!(end, buf.len());
    }
}

#[test]
fn accepts_overlong_varint64_and_rejects_11byte_overflow_and_truncation() {
    // Overlong zero (10 bytes, terminating at shift 63 with 0x00).
    let overlong_zero = [0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x00];
    assert_eq!(decode_varint64(&overlong_zero, 0), Some((0, 10)));

    // 10th byte with continuation bit advances shift past 63 -> None.
    let too_long = [0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x00];
    assert_eq!(decode_varint64(&too_long, 0), None);

    // Truncated mid-varint -> None.
    assert_eq!(decode_varint64(&[], 0), None);
    assert_eq!(decode_varint64(&[0x80], 0), None);
    assert_eq!(decode_varint64(&[0xff, 0xff], 0), None);
}

#[test]
fn decode_into_commits_first_varint_before_failing_second_and_zeros_output() {
    let mut handle = BlockHandle {
        offset: 999,
        size: 888,
    };
    // First varint = 42 (1 byte), second varint truncated (0x80).
    let mut input = InputSlice::new(&[42, 0x80]);
    let status = decode_into(&mut handle, &mut input);
    assert!(!status.is_ok());
    assert_eq!(status.code, 2);
    assert_eq!(status.message, Some(BAD_BLOCK_HANDLE));
    // Handle was zeroed before parsing and cursor advanced past first varint only.
    assert_eq!(handle, BlockHandle { offset: 0, size: 0 });
    assert_eq!(input.position(), 1);
    assert_eq!(input.remaining(), &[0x80]);

    // Valid round-trip with trailing bytes preserved.
    let mut wire = encode(BlockHandle {
        offset: u64::MAX,
        size: 1 << 32,
    });
    let expected_len = wire.len();
    wire.extend_from_slice(&[0xde, 0xad]);
    let mut ok_in = InputSlice::new(&wire);
    let ok_status = decode_into(&mut handle, &mut ok_in);
    assert!(ok_status.is_ok());
    assert_eq!(
        handle,
        BlockHandle {
            offset: u64::MAX,
            size: 1 << 32,
        }
    );
    assert_eq!(ok_in.position(), expected_len);
    assert_eq!(ok_in.remaining(), &[0xde, 0xad]);
}
