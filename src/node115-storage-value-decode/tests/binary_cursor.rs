use node115_storage_value_decode::{
    read_binary,
    visitor::{Diagnostic, ReadFailure},
};

#[test]
fn marker_and_length_failures_exhaust_the_input() {
    assert_eq!(
        read_binary(&mut &[][..]),
        Some(Err(Diagnostic::MissingMarker))
    );
    for (marker, width) in [(0xc4, 1), (0xc5, 2), (0xc6, 4)] {
        let bytes = [marker, 0xaa, 0xbb, 0xcc];
        for n in 1..=width {
            let mut input = &bytes[..n];
            assert_eq!(
                read_binary(&mut input),
                Some(Err(Diagnostic::Read(ReadFailure::Length)))
            );
            assert_eq!(input.as_ptr(), bytes[n..].as_ptr());
            assert!(input.is_empty());
        }
    }
    let mut other = &[0xd9, 0x20][..];
    assert_eq!(read_binary(&mut other), None);
    assert_eq!(other, [0xd9, 0x20]);
}

#[test]
fn underflow_does_not_consume_any_payload() {
    for header in [
        &[0xc4, 32][..],
        &[0xc5, 0, 32],
        &[0xc6, 0, 0, 0, 32],
        &[0xc5, 1, 0],
        &[0xc6, 0xff, 0xff, 0xff, 0xff],
    ] {
        let data = [header, &[0xa5; 31]].concat();
        for n in 0..=31 {
            let mut input = &data[..header.len() + n];
            assert_eq!(
                read_binary(&mut input),
                Some(Err(Diagnostic::Read(ReadFailure::Payload)))
            );
            assert_eq!(input.as_ptr(), data[header.len()..].as_ptr());
            assert_eq!(input.len(), n);
        }
    }
}

#[test]
fn visitor_rejection_preserves_the_next_frame() {
    for (marker, width) in [(0xc4, 1), (0xc5, 2), (0xc6, 4)] {
        for n in [0u32, 1, 31, 33, 255, 256, 65536] {
            if u64::from(n) >= 1u64 << (width * 8) {
                continue;
            }
            let mut bytes = vec![marker];
            bytes.extend_from_slice(&n.to_be_bytes()[4 - width as usize..]);
            bytes.resize(bytes.len() + n as usize, 0x5a);
            bytes.extend([0xc4, 32]);
            bytes.extend([0; 31]);
            bytes.extend([1, 0xfe]);
            let mut input = bytes.as_slice();
            assert_eq!(
                read_binary(&mut input),
                Some(Err(Diagnostic::InvalidLength(format!(
                    "invalid length {n}, expected 256 bits of binary data in big endian order"
                ))))
            );
            assert_eq!(read_binary(&mut input), Some(Ok([1, 0, 0, 0])));
            assert_eq!(input, [0xfe]);
        }
    }
}

#[test]
fn explicit_inner_text_depends_on_the_error_representation() {
    let mut input = &[0xc5, 0][..];
    let length = read_binary(&mut input).unwrap().unwrap_err();
    let missing = read_binary(&mut input).unwrap().unwrap_err();
    assert_eq!(length.message(), Some("failed to fill whole buffer"));
    assert_eq!(missing.message(), length.message());

    let mut short = &[0xc4, 2, 0][..];
    assert_eq!(
        read_binary(&mut short).unwrap().unwrap_err().message(),
        None
    );
    let mut complete = &[0xc4, 1, 0][..];
    assert_eq!(
        read_binary(&mut complete).unwrap().unwrap_err().message(),
        Some("invalid length 1, expected 256 bits of binary data in big endian order")
    );
}
