// MIT. The Action reader consumes one byte with the normal tagged-content visitor.
// u8 is the tag projection, never read on this scalar rejection path.
use rmp_serde::decode::Error;
use serde::__private229::de::{Content, TaggedContentVisitor};
use serde::de::{self, value::U8Deserializer, Deserializer, Unexpected};
use std::hint::black_box;

type ActionVisitor = TaggedContentVisitor<u8>;
type Rejected = Result<(u8, Content<'static>), Error>;

#[no_mangle]
#[inline(never)]
pub fn reject_unsigned(byte: u8, visitor: ActionVisitor) -> Rejected {
    Err(de::Error::invalid_type(
        Unexpected::Unsigned(byte.into()),
        &visitor,
    ))
}

#[no_mangle]
#[inline(never)]
pub fn reject_signed(byte: i8, visitor: ActionVisitor) -> Rejected {
    Err(de::Error::invalid_type(
        Unexpected::Signed(byte.into()),
        &visitor,
    ))
}

fn main() {
    // Keep Error::custom shared by distinct formatting descriptors.
    let other = black_box(3usize);
    let _: Error = black_box(de::Error::custom(format_args!("unexpected length {other}")));
    let _: Error = black_box(de::Error::custom(format_args!(
        "expected {other} bytes, got {other}"
    )));
    let make = || TaggedContentVisitor::new("type", "internally tagged enum Action");
    let unsigned = black_box(reject_unsigned);
    let signed = black_box(reject_signed);
    for byte in 0..=u8::MAX {
        let oracle = U8Deserializer::<Error>::new(byte)
            .deserialize_any(make())
            .err()
            .unwrap();
        let actual = unsigned(byte, make()).err().unwrap();
        assert_eq!(actual.to_string(), oracle.to_string());
        assert_eq!(
            actual.to_string(),
            format!("invalid type: integer `{byte}`, expected internally tagged enum Action")
        );
        let control = signed(byte as i8, make()).err().unwrap();
        assert_eq!(control.to_string() == actual.to_string(), byte < 128);
    }
    println!("PASS 256 unsigned visitor errors, signed control diverges for 128 high bytes");
}
