use node115_hip3_disabled_state_codec::{DisabledState, KeyError, StringError, SurrogateError};

#[test]
fn escaped_names_and_supplementary_scalars() {
    let mut i = 1;
    assert_eq!(
        DisabledState::read_json_key_utf8(r#"{"\u004e\u0061":0}"#, &mut i),
        Ok(DisabledState::Na)
    );
    assert_eq!(i, 16);
    let mut i = 1;
    let e =
        DisabledState::read_json_key_utf8(r#"{"\uD800\uDC00\udbff\udfff":"#, &mut i).unwrap_err();
    assert!(matches!(e.error, KeyError::Unknown(x) if x.0.contains("\u{10000}\u{10ffff}")));
}

#[test]
fn failures_consume_bytes_even_inside_a_character() {
    use StringError::{Eof, InvalidEscape, Unicode};
    use SurrogateError::{MissingSecondEscape, UnpairedLowOrInvalidPair};
    for (suffix, error, n) in [
        ("000é", InvalidEscape, 4),
        ("dc00", Unicode(UnpairedLowOrInvalidPair), 4),
        ("d800", Eof, 4),
        ("d800é", Unicode(MissingSecondEscape), 5),
        ("d800\\", Eof, 5),
        ("d800\\x", Unicode(MissingSecondEscape), 6),
        ("d800\\u00", Eof, 8),
        ("d800\\u000g", InvalidEscape, 10),
        ("d800\\ud800", Unicode(UnpairedLowOrInvalidPair), 10),
    ] {
        let mut i = 1;
        let input = format!("{{\"\\u{suffix}");
        let e = DisabledState::read_json_key_utf8(&input, &mut i).unwrap_err();
        assert_eq!(e.error, KeyError::String(error));
        assert_eq!((i, e.line, e.column), (4 + n, 1, 4 + n));
    }
}
