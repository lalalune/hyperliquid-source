//! #115 sequence reader and close-error precedence. See RE-001-node115-part-foundation-03-proof.
use node115_nonce_text::{Failure, SequenceError, decode_nonce_text_detailed};

fn check(
    input: &[u8],
    code: u8,
    cursor: usize,
    peek_end: usize,
    after_close: usize,
    discarded_code: Option<u8>,
) {
    let error = decode_nonce_text_detailed(input, 0, 2).unwrap_err();
    assert_eq!(error.failure, Failure::NotAdmitted);
    assert_eq!(
        error.sequence,
        Some(SequenceError {
            code,
            cursor,
            peek_end,
            after_close,
            discarded_code
        }),
        "{input:?}"
    );
}

#[test]
fn sequence_errors_precede_close_and_ordering() {
    check(b"[", 2, 1, 1, 1, Some(2));
    check(b"[2,1,\r\n", 5, 7, 7, 7, Some(2));
    check(b"[2,1,\r\n]tail", 21, 7, 8, 8, None);
    check(b"[2,1 3]", 7, 5, 6, 5, Some(22));
    for input in [
        b"[,]" as &[u8],
        b"[1,,]",
        b"[01]",
        b"[1.]",
        b"[1e]",
        b"[0E]",
        b"[18446744073709551616]",
    ] {
        let error = decode_nonce_text_detailed(input, 1, 0).unwrap_err();
        assert_eq!(error.failure, Failure::NotAdmitted);
        assert_eq!(error.sequence, None);
    }
}

#[test]
fn all_bytes_after_space_and_after_comma() {
    for byte in 0..=255 {
        // Space terminates the integer before the tested byte.
        let before = [b'[', b'1', b' ', byte, b']'];
        let after = [b'[', b'1', b',', byte, b']'];
        match byte {
            9 | 10 | 13 | 32 => {
                assert_eq!(
                    decode_nonce_text_detailed(&before, 0, 255)
                        .unwrap()
                        .consumed,
                    5
                );
                check(&after, 21, 4, 5, 5, None);
            }
            b']' => {
                assert_eq!(
                    decode_nonce_text_detailed(&before, 0, 255)
                        .unwrap()
                        .consumed,
                    4
                );
                check(&after, 21, 3, 4, 4, None);
            }
            _ => {
                if byte == b',' {
                    check(&before, 21, 4, 5, 5, None);
                } else {
                    check(&before, 7, 3, 4, 3, Some(22));
                }
                let result = decode_nonce_text_detailed(&after, 255, 0);
                match byte {
                    b'2'..=b'9' => assert_eq!(result.unwrap().values, [1, u64::from(byte - b'0')]),
                    _ => {
                        let error = result.unwrap_err();
                        assert_eq!(error.sequence, None);
                        assert_eq!(
                            error.failure,
                            if matches!(byte, b'0' | b'1') {
                                Failure::OrderingInvariant
                            } else {
                                Failure::NotAdmitted
                            }
                        );
                    }
                }
            }
        }
    }
}
