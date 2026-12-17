//! Adversarial #3911 boundary tests for node115-tcp-bincode-error.

use node115_tcp_bincode_error::{BeforeFormat, Boundary, Released, convert};

#[test]
fn unsupported_tags_four_through_255_preserve_owned_frame() {
    for tag in 4u8..=255 {
        let mut raw = [0xAAu8; 24];
        raw[0] = tag;
        let frame = vec![tag, tag.wrapping_add(1)];
        assert_eq!(
            convert(&raw, frame.clone()),
            Err(BeforeFormat {
                boundary: Boundary::UnsupportedTag(tag),
                frame,
            })
        );
    }
}

#[test]
fn invalid_integer_type_checks_expected_before_found_and_preserves_frame() {
    let mut raw = [0u8; 24];
    raw[0] = 3;
    raw[1] = 12; // out-of-range expected
    raw[2] = 250; // out-of-range found
    assert_eq!(
        convert(&raw, vec![0xDE, 0xAD]),
        Err(BeforeFormat {
            boundary: Boundary::UnsupportedIntegerType(12),
            frame: vec![0xDE, 0xAD],
        })
    );

    // Valid expected, out-of-range found
    raw[1] = 11; // Isize
    raw[2] = 12;
    assert_eq!(
        convert(&raw, vec![0xBE, 0xEF]),
        Err(BeforeFormat {
            boundary: Boundary::UnsupportedIntegerType(12),
            frame: vec![0xBE, 0xEF],
        })
    );
}

#[test]
fn release_reports_exact_message_length_and_80_byte_owner() {
    let mut raw = [0u8; 24];
    raw[0] = 0;
    raw[8..16].copy_from_slice(&42u64.to_le_bytes());
    let out = convert(&raw, vec![1, 2, 3, 4]).unwrap();
    let expected = "TcpRead::bincode err: UnexpectedEnd { additional: 42 }";
    assert_eq!(out.tag, 1);
    assert_eq!(out.error.message(), expected);
    assert_eq!(
        out.error.release(),
        Released {
            string_len: expected.len(),
            owner_bytes: 80,
        }
    );
}
