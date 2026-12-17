#[path = "../raw_json.rs"]
pub mod raw;
use raw::{
    parse,
    visitor::{
        data::{
            body::{message::Message, Value},
            Data,
        },
        object, MapError,
    },
    ParseError::*,
};
#[test]
fn byte_positions() {
    assert_eq!(parse(" \ntrue\r\t"), Ok(Data::Bool(true)));
    assert_eq!(parse("null é"), Err(Syntax(22, 6)));
    assert_eq!(parse(" nux "), Err(Syntax(9, 4)));
    assert_eq!(parse(" fal"), Err(Syntax(5, 4)));
    assert_eq!(parse(" 0"), Err(Unsupported(1)));
}
#[test]
fn raw_failure_precedes_extra_pair() {
    for (s, err) in [
        ("true ", MapError::Trailing(2)),
        ("true false", MapError::Raw(Syntax(22, 6))),
    ] {
        let pairs = [
            (
                Value::Text(Message::Str("$serde_json::private::RawValue")),
                Value::Text(Message::Str(s)),
            ),
            (Value::Unit, Value::Unit),
        ];
        assert_eq!(object(&pairs, &mut parse), Err(err));
    }
}
