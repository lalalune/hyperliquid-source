#![forbid(unsafe_code)]
use std::sync::LazyLock;

pub struct Cfg { pub words: [u64; 9], pub kind: u8 }
fn init_cfg() -> Cfg { Cfg { words: [std::hint::black_box(7); 9], kind: std::hint::black_box(3) } }
pub static CFG: LazyLock<Cfg> = LazyLock::new(init_cfg);

#[repr(align(16))]
pub enum Inner {
    V0([u64; 11]), V1(u8), V2, V3, V4, V5, V6, V7, V8, V9, V10, V11, V12, V13, V14, V15, V16, V17, V18,
    V19, V20, V21, V22, V23, V24, V25, V26, V27, V28, V29, V30, V31, V32, V33, V34, V35, V36,
}
impl std::fmt::Display for Inner {
    #[inline(never)]
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        match self { Inner::V0(w) => write!(f, "v0 {}", w[0]), _ => f.write_str("inner") }
    }
}
pub struct ErrorPayload { pub text: String, pub bytes: Vec<u8>, pub extra: Box<String> }
pub enum Inner3 { P(ErrorPayload), Q(ErrorPayload) }
pub enum Inner2 { X(Inner3), C, D, E }
impl std::fmt::Display for Inner2 {
    #[inline(never)]
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str(match self { Inner2::X(_) => "x", _ => "other" })
    }
}

pub enum E2 { Api(Inner), MissingRequestIp, RateLimited, Y(Inner2) }
impl E2 {
    pub fn code_for_message(&self) -> Option<u32> {
        match self {
            E2::Api(_) => None,
            E2::MissingRequestIp => Some(50001),
            E2::RateLimited => None,
            E2::Y(i) => match i {
                Inner2::X(_) => None,
                other => Some(y_num(other)),
            },
        }
    }
}
fn y_num(i: &Inner2) -> u32 {
    match i {
        Inner2::C => 40001,
        Inner2::D => 40003,
        Inner2::E => 40004,
        _ => 0,
    }
}
impl std::fmt::Display for E2 {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        match self {
            E2::Api(e) => write!(f, "API error: {}", e),
            E2::MissingRequestIp => f.write_str("Missing request IP"),
            E2::RateLimited => f.write_str("rate limited"),
            E2::Y(i) => write!(f, "{}", i),
        }
    }
}

#[repr(C)]
pub enum ErrorCode {
    ParseError, InvalidRequest, MethodNotFound, InvalidParams, Other0, Other1,
    ServerError(i32), InternalError,
}
impl From<i32> for ErrorCode {
    #[inline(always)]
    fn from(code: i32) -> Self {
        match code {
            -32700 => ErrorCode::ParseError,
            -32600 => ErrorCode::InvalidRequest,
            -32601 => ErrorCode::MethodNotFound,
            -32602 => ErrorCode::InvalidParams,
            -32603 => ErrorCode::InternalError,
            other => ErrorCode::ServerError(other),
        }
    }
}
pub enum OptionalData { Some(Box<str>), Vacant, None(u64) }
#[repr(C)]
pub struct RpcErr {
    pub data: OptionalData,
    pub msg: String,
    pub code: ErrorCode,
}
impl RpcErr {
    #[inline(always)]
    pub fn owned(code: i32, msg: String) -> Self {
        RpcErr { code: code.into(), msg, data: OptionalData::None(0) }
    }
}
#[inline(never)]
pub fn convert_inner(e: Inner) -> RpcErr {
    let msg = match e {
        Inner::V0(w) => format!("v0 {}", w[0]),
        _ => "inner".to_string(),
    };
    RpcErr { code: ErrorCode::ServerError(-32000), msg, data: OptionalData::None(0) }
}
