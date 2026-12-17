#[path = "../error_body.rs"]
pub mod error_body;
use error_body::{
    keys::{Field, Key},
    message::Message,
    *,
};

fn key(bytes: &[u8]) -> Key<'_> {
    Key {
        tag: 13,
        byte: 0,
        word: 0,
        bytes,
    }
}

fn code() -> Value<'static, ()> {
    let mut prefix = [0; 16];
    prefix[0] = 7;
    prefix[4..8].copy_from_slice(&(-32602i32).to_le_bytes());
    Value::Integer(prefix)
}

#[test]
fn null_consumes_data() {
    let pairs = [
        (key(b"data"), Value::Unit),
        (
            Key {
                tag: 4,
                word: 2,
                ..key(b"")
            },
            code(),
        ),
    ];
    assert_eq!(
        decode::<_, (), ()>(Input::Map(&pairs), |_| unreachable!()),
        Err(Failure::Duplicate(Field::Data))
    );
}

#[test]
fn reordered_fields_and_one_wrapper() {
    let nested = Value::None;
    let pairs = [
        (key(b"message"), Value::Text(Message::Bytes(b"bad params"))),
        (key(b"data"), Value::Some(&nested)),
        (key(b"code"), code()),
    ];
    let body = decode(Input::Map(&pairs), |v| {
        Ok::<_, ()>(std::ptr::eq(v, &nested))
    })
    .unwrap();
    assert_eq!(
        body,
        Body {
            code: -32602,
            message: "bad params".into(),
            data: Some(true)
        }
    );
}

#[test]
fn data_error_before_trailing_length() {
    let seq = [
        code(),
        Value::Text(Message::Str("")),
        Value::Opaque(()),
        code(),
    ];
    assert_eq!(
        decode::<_, (), _>(Input::Sequence(&seq), |_| Err(7)),
        Err(Failure::Data(7))
    );
    let released = std::cell::Cell::new(false);
    struct Mark<'a>(&'a std::cell::Cell<bool>);
    impl Drop for Mark<'_> {
        fn drop(&mut self) {
            self.0.set(true);
        }
    }
    assert!(matches!(
        decode(Input::Sequence(&seq), |_| Ok::<_, ()>(Mark(&released))),
        Err(Failure::Length(4))
    ));
    assert!(released.get());
}
