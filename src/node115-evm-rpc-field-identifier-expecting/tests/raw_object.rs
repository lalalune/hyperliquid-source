#[path = "../raw_object.rs"]
pub mod objects;
use objects::{
    parse,
    raw::{visitor::data::Data::*, ParseError::*},
};

#[test]
fn escaped_duplicate_replaces_in_place() {
    assert_eq!(
        parse(r#"{"a":true,"b":[{}],"\u0061":-2.5}"#),
        Ok(Object(vec![
            ("a".into(), Float(-2.5)),
            ("b".into(), Array(vec![Object(vec![])]))
        ]))
    );
}
#[test]
fn mixed_limit_and_fresh_marker_budget() {
    let prefix = r#"{"k":["#.repeat(63);
    let suffix = "]}".repeat(63);
    assert!(parse(&format!("{prefix}{{}}{suffix}")).is_ok());
    assert_eq!(
        parse(&format!("{prefix}[{{}}]{suffix}")),
        Err(Syntax(24, prefix.len() + 2))
    );
    let wrapped = r#"{"$serde_json::private::RawValue":"[[true]]"}"#;
    assert!(parse(&format!("{prefix}{wrapped}{suffix}")).is_ok());
}
#[test]
fn first_key_short_circuits_ordinary_entries() {
    assert_eq!(
        parse(r#"{"\u0024serde_json::private::RawValue":"[1]"}"#),
        Ok(Array(vec![Positive(1)]))
    );
    assert!(matches!(
        parse(r#"{"$serde_json::private::RawValue":"x"}"#),
        Err(Unsupported(_))
    ));
    assert!(matches!(
        parse(r#"{"$serde_json::private::RawValue":false}"#),
        Err(Unsupported(_))
    ));
    assert!(matches!(
        parse(r#"{"$serde_json::private::RawValue":"true","b":0}"#),
        Err(Syntax(21, _))
    ));
}

#[test]
fn buffered_error_map_preserves_raw_failure_before_leftovers() {
    use objects::raw::visitor::{
        data::{
            body::{keys::Key, message::Message::Str, Failure, Input, Value::*},
            Error, Extra,
        },
        MapError,
    };
    let key = |byte| Key {
        tag: 1,
        byte,
        word: 0,
        bytes: b"",
    };
    for text in [r#"{"a":1,}"#, r#"{"a":1}"#] {
        let raw = [
            (Text(Str("$serde_json::private::RawValue")), Text(Str(text))),
            (Text(Str("x")), Unit),
        ];
        let mut code = [0; 16];
        code[0] = 1;
        let pairs = [
            (key(2), Opaque(Extra::Map(&raw))),
            (key(0), Integer(code)),
            (key(1), Text(Str("m"))),
        ];
        let error = objects::decode(Input::Map(&pairs)).unwrap_err();
        let expected = if text.contains(',') {
            MapError::Raw(Syntax(21, 8))
        } else {
            MapError::Trailing(2)
        };
        assert_eq!(error, Failure::Data(Error::Map(expected)));
    }
}

#[test]
fn marker_errors_retain_decoded_coordinates() {
    use objects::{parse_detailed, Fault, Unexpected};
    let err =
        parse_detailed(r#"{"$serde_json::private::RawValue":"\n[\"é\",]","x":0}"#).unwrap_err();
    assert_eq!((err.line, err.column), (2, 7));
    let Fault::Inner(inner, _) = err.fault else {
        panic!()
    };
    assert_eq!(inner.fault, Fault::Parse(Syntax(21, 8)));
    let bad = parse_detailed("{\"$serde_json::private::RawValue\":\n {").unwrap_err();
    assert_eq!((bad.line, bad.column), (2, 1));
    assert!(matches!(bad.fault, Fault::ExpectedRaw(Unexpected::Map, _)));
}
