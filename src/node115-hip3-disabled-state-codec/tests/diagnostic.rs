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
