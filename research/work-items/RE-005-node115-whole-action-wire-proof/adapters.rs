extern crate fields;
use fields::Address;
use std::fmt::{self, Display, Formatter, Write};

pub struct Text(pub String);
impl Display for Text {
    #[inline]
    fn fmt(&self, f: &mut Formatter) -> fmt::Result {
        f.pad(&self.0)
    }
}

#[no_mangle]
pub fn address(value: &&Address, f: &mut Formatter) -> fmt::Result {
    write!(f, "{}", **value)
}

#[no_mangle]
pub fn text(value: &&Text, f: &mut Formatter) -> fmt::Result {
    write!(f, "{}", **value)
}

#[no_mangle]
pub fn debug_address(value: &&fields::Hash20, f: &mut Formatter) -> fmt::Result {
    write!(f, "{:?}", **value)
}

#[no_mangle]
pub fn reason(value: &&bool, sink: &mut &mut dyn Write) -> fmt::Result {
    match **value {
        false => sink.write_str("immediately after network upgrade"),
        true => sink.write_str("during extreme L1 congestion"),
    }
}

pub enum Borrow {
    Known(fields::Failure),
    Internal,
}

#[no_mangle]
pub fn borrow(value: &&Borrow, sink: &mut &mut dyn Write) -> fmt::Result {
    match **value {
        Borrow::Internal => sink.write_str("Internal error"),
        Borrow::Known(ref code) => fields::other(code, sink),
    }
}
