#[path = "../data.rs"]
pub mod data;
use data::{
    body::{message::Message, Failure, Input, Value::*},
    *,
};
#[test]
fn data_is_stricter_than_message() {
    let bytes = Text(Message::Bytes(b"ok"));
    let mut p = [0; 16];
    p[0] = 1;
    let items = [Integer(p), bytes, Text(Message::Bytes(b"ok")), Unit];
    assert_eq!(
        decode_body::<()>(Input::Sequence(&items), |_| unreachable!()),
        Err(Failure::Data(Error::Bytes))
    );
}
#[test]
fn nested_option_and_short_circuit() {
    let children = [
        Some(&Some(&Unit)),
        Opaque(Extra::Map(&[])),
        Opaque(Extra::Newtype),
        Opaque(Extra::Map(&[])),
    ];
    let mut visits = 0;
    let mut visit = |_: Entries<'_>| {
        visits += 1;
        Ok::<_, ()>(Data::Object(vec![]))
    };
    assert_eq!(
        convert(&Opaque(Extra::Array(&children[..2])), &mut visit),
        Ok(Data::Array(vec![Data::Null, Data::Object(vec![])]))
    );
    assert_eq!(
        convert(&Opaque(Extra::Array(&children)), &mut visit),
        Err(Error::Newtype)
    );
    assert_eq!(visits, 2);
}
