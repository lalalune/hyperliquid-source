#[path = "../src/cancel_writer.rs"]
mod cancel_writer;

#[test]
fn cancel_uint_reserves_the_entire_payload_after_the_marker() {
    use cancel_writer::{write_uint_into, UintWriteError};

    let mut tail = [0xaa; 9];
    let n = 1_u64 << 32;
    let before = write_uint_into(&mut tail[..0], n).unwrap_err();
    assert_eq!(before, UintWriteError::Marker);
    assert_eq!(before.cancel_error_words(), [1 << 63, 0, 0x26_0000_0003]);

    let after = write_uint_into(&mut tail[..8], n).unwrap_err();
    assert_eq!(after, UintWriteError::Data);
    assert_eq!(after.cancel_error_words(), [1 << 63, 1, 0x26_0000_0003]);
    assert_eq!(tail[0], 0xcf);
    assert_eq!(tail[1..], [0xaa; 8]);

    assert_eq!(write_uint_into(&mut tail, n), Ok(9));
    assert_eq!(tail, [0xcf, 0, 0, 0, 1, 0, 0, 0, 0]);
}

#[test]
fn successful_integer_writes_match_both_cancel_fields() {
    use node115_twap_cancel_signing_input::{preimage, Cancel, Suffix};
    let suffix = Suffix {
        nonce: 0,
        vault: None,
        expires_after: None,
    };
    for twap_id in [
        0,
        127,
        128,
        255,
        256,
        65535,
        65536,
        u32::MAX as u64,
        1 << 32,
        u64::MAX,
    ] {
        let asset = twap_id as u32;
        let input = preimage(Cancel { asset, twap_id }, suffix);
        let mut fields = [0u8; 16];
        let a = cancel_writer::write_uint_into(&mut fields, asset.into()).unwrap();
        fields[a..a + 2].copy_from_slice(b"\xa1t");
        let t = cancel_writer::write_uint_into(&mut fields[a + 2..], twap_id).unwrap();
        let bytes = input.as_bytes();
        assert_eq!(&fields[..a + 2 + t], &bytes[19..bytes.len() - 9]);
    }
}
