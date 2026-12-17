//! Target-grounded and adversarial tests for node #115 nonce text decoder
//! (SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).

use node115_nonce_text::{decode_nonce_text, Failure, Parsed};

#[test]
fn mode_zero_depth_gates_trigger_only_after_opening_bracket() {
    // Missing opening bracket returns NotAdmitted even at mode=0, depth=0/1.
    assert_eq!(decode_nonce_text(b"   ", 0, 0), Err(Failure::NotAdmitted));
    assert_eq!(decode_nonce_text(b"123", 0, 1), Err(Failure::NotAdmitted));
    // After opening bracket, mode=0 enforces depth 0 -> DepthZero and depth 1 -> DepthOne.
    assert_eq!(decode_nonce_text(b" [", 0, 0), Err(Failure::DepthZero));
    assert_eq!(decode_nonce_text(b"\t\n\r[", 0, 1), Err(Failure::DepthOne));
    assert_eq!(
        decode_nonce_text(b"[]", 0, 2),
        Ok(Parsed { values: vec![], consumed: 2 })
    );
    // Nonzero mode bypasses depth 0 and 1.
    assert_eq!(
        decode_nonce_text(b"[0, 1]", 1, 0),
        Ok(Parsed { values: vec![0, 1], consumed: 6 })
    );
    assert_eq!(
        decode_nonce_text(b"[42]", 255, 1),
        Ok(Parsed { values: vec![42], consumed: 4 })
    );
}

#[test]
fn canonical_decimal_u64_boundaries_and_trailing_input_preservation() {
    let input = b" \t\n\r[ 0 , 1 , 18446744073709551615 ]trailing";
    let parsed = decode_nonce_text(input, 0, 2).unwrap();
    assert_eq!(parsed.values, vec![0, 1, u64::MAX]);
    assert_eq!(&input[parsed.consumed..], b"trailing");

    // Leading zeros (e.g. 00, 01) are non-canonical -> NotAdmitted.
    assert_eq!(decode_nonce_text(b"[00]", 0, 2), Err(Failure::NotAdmitted));
    assert_eq!(decode_nonce_text(b"[01]", 0, 2), Err(Failure::NotAdmitted));
    // u64::MAX + 1 overflows -> NotAdmitted.
    assert_eq!(
        decode_nonce_text(b"[18446744073709551616]", 0, 2),
        Err(Failure::NotAdmitted)
    );
    // Negative sign, plus sign, form-feed/vertical-tab whitespace rejected.
    assert_eq!(decode_nonce_text(b"[-1]", 0, 2), Err(Failure::NotAdmitted));
    assert_eq!(decode_nonce_text(b"[+1]", 0, 2), Err(Failure::NotAdmitted));
    assert_eq!(decode_nonce_text(b"[\x0b1]", 0, 2), Err(Failure::NotAdmitted));
}

#[test]
fn strict_ordering_and_syntax_precedence_over_ordering() {
    // Duplicate and decreasing complete lists return OrderingInvariant.
    assert_eq!(decode_nonce_text(b"[5,5]", 0, 2), Err(Failure::OrderingInvariant));
    assert_eq!(decode_nonce_text(b"[9,3]", 0, 2), Err(Failure::OrderingInvariant));
    assert_eq!(
        decode_nonce_text(b"[0, 10, 10, 20]", 0, 2),
        Err(Failure::OrderingInvariant)
    );
    // Malformed trailing comma must fail syntax (NotAdmitted) before ordering check.
    assert_eq!(decode_nonce_text(b"[2,1,]", 0, 2), Err(Failure::NotAdmitted));
    assert_eq!(decode_nonce_text(b"[2,1", 0, 2), Err(Failure::NotAdmitted));
    assert_eq!(decode_nonce_text(b"[,1]", 0, 2), Err(Failure::NotAdmitted));
}
