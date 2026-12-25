use node115_hip3_disabled_state_codec::{
    DiagnosticError::*, DisabledState as D, JsonError, UnitDiagnostic::*, UnitError,
};

#[test]
fn payload_diagnostic() {
    for (text, failure, left) in [
        ("true}", Payload(Boolean(true)), "}"),
        ("false!", Payload(Boolean(false)), "!"),
        ("fal", Reader(JsonError::Unit(UnitError::Eof)), ""),
        (
            "tr!e",
            Reader(JsonError::Unit(UnitError::InvalidLiteral)),
            "e",
        ),
        ("[]", Payload(Sequence), "[]"),
        ("{}", Payload(Map), "{}"),
        ("-0", Payload(NumberStart { negative: true }), "0"),
        ("35", Payload(NumberStart { negative: false }), "35"),
        ("+", Payload(ExpectedValue), "+"),
    ] {
        let input = format!("x{{\"Na\": \n{text}");
        let mut cursor = 1;
        let mut depth = Some(2);
        assert_eq!(
            D::read_json_diagnostic(&input, &mut cursor, &mut depth),
            Err(failure)
        );
        assert_eq!((&input[cursor..], depth), (left, Some(2)));
    }
    let mut cursor = 0;
    assert_eq!(
        D::read_json_diagnostic(r#"{"Na":null}"#, &mut cursor, &mut None),
        Ok(D::Na)
    );
}

#[test]
fn unexpected_string() {
    use node115_hip3_disabled_state_codec::{read_json_unit_string, KeyError, StringError};
    use std::borrow::Cow;
    for (token, decoded, borrowed) in [
        (r#""""#, "", true),
        (r#""é🦀""#, "é🦀", true),
        (r#""a\uD83D\uDE00\n""#, "a😀\n", false),
    ] {
        let input = format!("{{\"m\":{token}}}");
        let mut n = 0;
        assert_eq!(
            D::read_json_diagnostic(&input, &mut n, &mut None),
            Err(Payload(StringStart))
        );
        let text = read_json_unit_string(&input, &mut n).unwrap();
        assert_eq!(matches!(text, Cow::Borrowed(_)), borrowed);
        assert_eq!(text, decoded);
        assert_eq!(&input[n..], "}");
    }
    let mut n = 0;
    let input = "{\"m\":\n\"abc\\q\"}";
    assert_eq!(
        D::read_json_diagnostic(input, &mut n, &mut None),
        Err(Payload(StringStart))
    );
    let err = read_json_unit_string(input, &mut n).unwrap_err();
    assert_eq!(err.error, KeyError::String(StringError::InvalidEscape));
    assert_eq!((err.line, err.column, &input[n..]), (2, 6, "\"}"));
}

#[test]
fn complete_messages_only() {
    assert_eq!(
        Map.invalid_type_message(),
        Some("invalid type: map, expected unit")
    );
    assert_eq!(
        Sequence.invalid_type_message(),
        Some("invalid type: sequence, expected unit")
    );
    for value in [true, false] {
        assert_eq!(
            Boolean(value).invalid_type_message().unwrap(),
            format!("invalid type: boolean `{value}`, expected unit")
        );
    }
    for pending in [
        ExpectedValue,
        StringStart,
        NumberStart { negative: true },
        NumberStart { negative: false },
    ] {
        assert_eq!(pending.invalid_type_message(), None);
    }
}
