#[path = "../raw_syntax.rs"]
pub mod syntax;
use syntax::{objects::parse_detailed, Message};
#[test]
fn inner_position_only() {
    let e = parse_detailed(r#"{"$serde_json::private::RawValue":"[1,\n"}"#).unwrap_err();
    assert_eq!(
        e.syntax_message().unwrap().to_string(),
        "EOF while parsing a value at line 2 column 0"
    );
    assert_eq!(
        Message {
            text: "msg",
            line: 0,
            column: 7
        }
        .to_string(),
        "msg"
    );
    assert!(
        parse_detailed(r#"{"$serde_json::private::RawValue":false}"#)
            .unwrap_err()
            .syntax_message()
            .is_none()
    );
}
