#[path = "../code_expected.rs"]
mod code_expected;
#[path = "../error_code.rs"]
mod error_code;
use error_code::{decode_code, Rejection::*};

#[test]
fn rejects_without_truncating() {
    let mut data = [255; 16];
    assert_eq!(decode_code(&data), Err(InvalidType));
    data[0] = 4;
    assert_eq!(decode_code(&data), Err(Unsigned(u64::MAX)));
    data[0] = 8;
    assert_eq!(decode_code(&data), Ok(-1));
    data[8..].copy_from_slice(&(-2147483649i64).to_le_bytes());
    assert_eq!(decode_code(&data), Err(Signed(-2147483649)));
}

#[test]
fn expected_type() {
    let mut text = String::new();
    code_expected::CodeVisitor
        .expecting(&mut (&mut text as &mut dyn core::fmt::Write))
        .unwrap();
    assert_eq!(text, "i32");
}
