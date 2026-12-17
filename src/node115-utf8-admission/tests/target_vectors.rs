//! Target-grounded boundary and adversarial tests for node #115
//! `0x16815e0..0x16817d7` UTF-8 admission (`RE-012-utf8-admission-115`, `#3906`).

use node115_utf8_admission::{Invalid, validate};

#[test]
fn accepts_empty_ascii_and_valid_multibyte_boundaries() {
    assert_eq!(validate(b""), Ok(()));
    assert_eq!(validate(b"hl-node-115\x00\x7f"), Ok(()));
    // 2-byte boundaries: U+0080 (C2 80) .. U+07FF (DF BF)
    assert_eq!(validate(&[0xc2, 0x80, 0xdf, 0xbf]), Ok(()));
    // 3-byte boundaries: U+0800 (E0 A0 80), U+D7FF (ED 9F BF), U+E000 (EE 80 80), U+FFFF (EF BF BF)
    assert_eq!(
        validate(&[
            0xe0, 0xa0, 0x80, 0xed, 0x9f, 0xbf, 0xee, 0x80, 0x80, 0xef, 0xbf, 0xbf
        ]),
        Ok(())
    );
    // 4-byte boundaries: U+10000 (F0 90 80 80) .. U+10FFFF (F4 8F BF BF)
    assert_eq!(
        validate(&[0xf0, 0x90, 0x80, 0x80, 0xf4, 0x8f, 0xbf, 0xbf]),
        Ok(())
    );
}

#[test]
fn rejects_invalid_lead_bytes_and_overlong_and_surrogates() {
    // Unexpected continuation, C0/C1 overlong, F5..FF out-of-range lead bytes
    for &b in &[0x80u8, 0xbf, 0xc0, 0xc1, 0xf5, 0xfe, 0xff] {
        assert_eq!(
            validate(&[b'a', b, b'b']),
            Err(Invalid {
                valid_up_to: 1,
                error_len: Some(1)
            }),
            "lead byte {b:#x}"
        );
    }
    // Overlong 3-byte E0 9F 80
    assert_eq!(
        validate(&[0xe0, 0x9f, 0x80]),
        Err(Invalid {
            valid_up_to: 0,
            error_len: Some(1)
        })
    );
    // UTF-16 surrogate U+D800: ED A0 80
    assert_eq!(
        validate(&[0xed, 0xa0, 0x80]),
        Err(Invalid {
            valid_up_to: 0,
            error_len: Some(1)
        })
    );
    // Overlong 4-byte F0 8F BF BF and >U+10FFFF F4 90 80 80
    assert_eq!(
        validate(&[0xf0, 0x8f, 0xbf, 0xbf]),
        Err(Invalid {
            valid_up_to: 0,
            error_len: Some(1)
        })
    );
    assert_eq!(
        validate(&[0xf4, 0x90, 0x80, 0x80]),
        Err(Invalid {
            valid_up_to: 0,
            error_len: Some(1)
        })
    );
}

#[test]
fn distinguishes_truncated_eof_from_bad_continuation_error_len() {
    // Truncated 2-, 3-, 4-byte sequences report error_len: None
    assert_eq!(
        validate(&[b'x', 0xc2]),
        Err(Invalid {
            valid_up_to: 1,
            error_len: None
        })
    );
    assert_eq!(
        validate(&[0xe2, 0x82]),
        Err(Invalid {
            valid_up_to: 0,
            error_len: None
        })
    );
    assert_eq!(
        validate(&[0xf0, 0x9f, 0x98]),
        Err(Invalid {
            valid_up_to: 0,
            error_len: None
        })
    );
    // Bad 3rd byte in 3-byte sequence -> error_len: Some(2)
    assert_eq!(
        validate(&[0xe2, 0x82, 0x20]),
        Err(Invalid {
            valid_up_to: 0,
            error_len: Some(2)
        })
    );
    // Bad 4th byte in 4-byte sequence -> error_len: Some(3)
    assert_eq!(
        validate(&[0xf0, 0x9f, 0x98, 0xc0]),
        Err(Invalid {
            valid_up_to: 0,
            error_len: Some(3)
        })
    );
}
