#[path = "../data_map.rs"]
pub mod visitor;
use visitor::{
    data::{
        body::{keys::Key, message::Message, Input, Value},
        *,
    },
    *,
};
fn key(byte: u8) -> Key<'static> {
    Key {
        tag: 1,
        byte,
        word: 0,
        bytes: b"",
    }
}
#[test]
fn nested_objects_under_error_map() {
    let marker = Value::Text(Message::Str("$serde_json::private::RawValue"));
    let raw = [(marker, Value::Text(Message::Str(" [1] ")))];
    let members = [Value::Opaque(Extra::Map(&raw))];
    let fields = [(
        Value::Text(Message::Str("x")),
        Value::Opaque(Extra::Array(&members)),
    )];
    let mut p = [0; 16];
    p[0] = 5;
    p[1] = 255;
    let pairs = [
        (key(2), Value::Opaque(Extra::Map(&fields))),
        (key(1), Value::Text(Message::Bytes(b"ok"))),
        (key(0), Value::Integer(p)),
    ];
    let result = decode(Input::Map(&pairs), |s| {
        assert_eq!(s, " [1] ");
        Ok::<_, ()>(Data::Array(vec![Data::Positive(1)]))
    })
    .unwrap();
    assert_eq!(result.code, -1);
    assert_eq!(result.message, "ok");
    assert_eq!(
        result.data,
        Some(Data::Object(vec![(
            "x".into(),
            Data::Array(vec![Data::Array(vec![Data::Positive(1)])])
        )]))
    );
}
#[test]
fn invalid_duplicate_value_still_fails() {
    let fields = [
        (Value::Text(Message::Str("x")), Value::Unit),
        (
            Value::Text(Message::Bytes(b"x")),
            Value::Opaque(Extra::Newtype),
        ),
    ];
    assert_eq!(
        object::<()>(&fields, &mut |_| unreachable!()),
        Err(MapError::Newtype)
    );
}
