#[path = "../message.rs"]
mod message;
#[path = "../message_expected.rs"]
mod message_expected;
use message::{Message, MessageError};

#[test]
fn owns_a_copy() {
    let s = String::from("λ\0");
    let b = s.as_bytes().to_vec();
    for m in [
        Message::String(&s),
        Message::Str(&s),
        Message::ByteBuf(&b),
        Message::Bytes(&b),
    ] {
        let copy = m.decode().unwrap();
        assert_eq!(copy, s);
        assert_ne!(copy.as_ptr(), s.as_ptr());
        assert_ne!(copy.as_ptr(), b.as_ptr());
    }
}

#[test]
fn preserves_diagnostic_inputs() {
    let b = b"prefix\xf0\x9f";
    assert_eq!(
        Message::Bytes(b).decode(),
        Err(MessageError::InvalidBytes(b))
    );
    assert_eq!(Message::Other.decode(), Err(MessageError::InvalidType));
    let mut s = String::new();
    message_expected::MessageVisitor
        .expecting(&mut (&mut s as &mut dyn core::fmt::Write))
        .unwrap();
    assert_eq!(s, "a string");
}
