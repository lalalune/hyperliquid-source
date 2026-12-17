//! Node #115 boundary and adversarial tests for `node115-replay-forward-frame`
//! (SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).

use node115_replay_forward_frame::{Error, Frame, LengthError, decode_prefix};

#[test]
fn decodes_empty_and_nonempty_payload_with_trailing_bytes() {
    let origin = [0x42u8; 20];
    let mut wire = origin.to_vec();
    wire.push(0); // tag 0
    wire.push(4); // len = 4
    wire.extend_from_slice(b"data");
    wire.extend_from_slice(&[0xfe, 0xed]);

    let frame = decode_prefix(&wire).expect("decode_prefix");
    assert_eq!(
        frame,
        Frame {
            origin: &origin,
            payload: b"data",
            remaining: &[0xfe, 0xed],
        }
    );

    // Zero-length payload.
    let mut empty_wire = origin.to_vec();
    empty_wire.extend_from_slice(&[0, 0, 0x99]);
    let empty_frame = decode_prefix(&empty_wire).expect("empty payload");
    assert_eq!(empty_frame.payload, &[]);
    assert_eq!(empty_frame.remaining, &[0x99]);
}

#[test]
fn rejects_incomplete_header_unsupported_tags_bad_lengths_and_truncation() {
    // 0, 19, and 20 bytes (missing tag) -> IncompleteHeader.
    for len in [0usize, 19, 20] {
        let buf = vec![0u8; len];
        assert_eq!(decode_prefix(&buf), Err(Error::IncompleteHeader));
    }

    // Any non-zero tag -> UnsupportedTag(tag).
    for tag in [1u8, 2, 127, 255] {
        let mut buf = vec![0u8; 21];
        buf[20] = tag;
        assert_eq!(decode_prefix(&buf), Err(Error::UnsupportedTag(tag)));
    }

    // Missing length varint -> Length(UnexpectedEnd { additional: 1 }).
    let mut no_len = vec![0u8; 21];
    no_len[20] = 0;
    assert_eq!(
        decode_prefix(&no_len),
        Err(Error::Length(LengthError::UnexpectedEnd { additional: 1 }))
    );

    // Invalid varint marker 254 -> Length(Invalid).
    let mut bad_len = vec![0u8; 21];
    bad_len.extend_from_slice(&[254, 0, 0, 0, 0, 0, 0, 0, 0]);
    assert!(matches!(
        decode_prefix(&bad_len),
        Err(Error::Length(LengthError::Invalid { found_raw: 4, .. }))
    ));

    // Declared length exceeds available bytes (including u64::MAX DoS length) -> IncompletePayload.
    let mut short = vec![0u8; 21];
    short.extend_from_slice(&[10, 1, 2, 3]);
    assert_eq!(decode_prefix(&short), Err(Error::IncompletePayload));

    let mut huge = vec![0u8; 21];
    huge.push(253);
    huge.extend_from_slice(&u64::MAX.to_le_bytes());
    assert_eq!(decode_prefix(&huge), Err(Error::IncompletePayload));
}
