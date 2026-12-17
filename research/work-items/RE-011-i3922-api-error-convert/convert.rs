// MIT. RE-011 #3922. Layout model for the outer JSON-RPC conversion only.
#![allow(dead_code)]

// The delegated payload has 37 tags and includes owned data.
// Payloads unrelated to this conversion are opaque.
pub enum Api {
    V0([u128; 5]),
    V1(u8),
    V2,
    V3,
    V4(std::cell::Cell<u8>), // models a shared reference with interior mutability
    V5,
    V6,
    V7,
    V8,
    V9,
    V10,
    V11,
    V12,
    V13,
    V14,
    V15,
    V16,
    V17,
    V18,
    V19,
    V20,
    V21(String),
    V22,
    V23,
    V24,
    V25,
    V26,
    V27(String),
    V28,
    V29(String),
    V30(String),
    V31(u64, String),
    V32,
    V33,
    V34,
    V35,
    V36(Box<dyn Send>),
}
pub enum Nested {
    First(u64),
    Second(u64, u64, u64),
}
pub enum Detail {
    Nested(Nested),
    Opaque(Box<String>),
    Text(String),
    Other(String),
}
pub enum Error {
    Api(Api),
    MissingRequestIp,
    RateLimited,
    Detail(Detail),
}

pub enum Kind {
    Parse,
    Invalid,
    Method,
    Params,
    Reserved4,
    Reserved5,
    Internal,
    Server(i32),
}
#[repr(u64)]
pub enum Tag {
    Borrowed,
    Owned,
    Absent,
}
#[repr(C)]
pub struct Data(Tag, Option<Box<str>>);
pub struct Rpc {
    kind: Kind,
    message: String,
    data: Data,
}
const _: () = {
    assert!(size_of::<Error>() == 96 && align_of::<Error>() == 16);
    assert!(size_of::<Rpc>() == 56);
    assert!(std::mem::offset_of!(Rpc, data) == 0);
    assert!(std::mem::offset_of!(Rpc, message) == 24);
    assert!(std::mem::offset_of!(Rpc, kind) == 48);
};

// Object-only boundaries. The shared formatter also serves flagged requests.
extern "Rust" {
    fn convert_api(i: Api) -> Rpc;
    fn format_error(err: &Error, flag: bool) -> String;
}
#[inline(never)]
fn message(err: &Error, flag: bool) -> String {
    unsafe { format_error(err, flag) }
}
pub fn flagged_message(err: &Error) -> String {
    message(err, true)
}

#[no_mangle]
pub fn convert(e: Error) -> Rpc {
    let code = match e {
        Error::Api(i) => return unsafe { convert_api(i) },
        Error::MissingRequestIp => -32001,
        Error::RateLimited => -32005,
        Error::Detail(Detail::Nested(Nested::Second(..))) => -32005,
        Error::Detail(_) => -32603,
    };
    let message = message(&e, false);
    let kind = match code {
        -32700 => Kind::Parse,
        -32600 => Kind::Invalid,
        -32601 => Kind::Method,
        -32602 => Kind::Params,
        -32603 => Kind::Internal,
        _ => Kind::Server(code),
    };
    Rpc {
        kind,
        message,
        data: Data(Tag::Absent, None),
    }
}
