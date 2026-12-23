use node115_hip3_disabled_state_codec::{read_json_hex_unit, HexError};

#[test]
fn unit_precedes_surrogate_validation() {
    let mut rest = b"dBffDC00".as_slice();
    assert_eq!(read_json_hex_unit(&mut rest), Ok(0xdbff));
    assert_eq!(read_json_hex_unit(&mut rest), Ok(0xdc00));
    assert!(rest.is_empty());
}

#[test]
fn length_precedes_invalid_digit() {
    let mut rest = b"!234!23".as_slice();
    assert_eq!(read_json_hex_unit(&mut rest), Err(HexError::InvalidEscape));
    assert_eq!(rest, b"!23");
    assert_eq!(read_json_hex_unit(&mut rest), Err(HexError::Eof));
    assert!(rest.is_empty());
}
