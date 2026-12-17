use mylib::{E2, ErrorCode, Inner2, Inner3, OptionalData, RpcErr, CFG};
use std::hint::black_box;
use std::sync::LazyLock;

pub enum ForwardErr { Unexpected, UnableToSend, InvalidResponse }
impl ForwardErr {
    fn text(&self) -> &str {
        match self {
            ForwardErr::InvalidResponse => "Invalid transaction response.",
            _ => "Unable to send transaction.",
        }
    }
}
impl std::fmt::Display for ForwardErr {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str(self.text())
    }
}
#[no_mangle]
#[inline(never)]
pub fn rpc_174c930(e: &E2, flag: bool) -> String {
    let code = e.code_for_message();
    let msg = match code {
        Some(code) => format!("Unexpected error (code={})", code),
        None => e.to_string(),
    };
    let out = msg;
    if code.is_some() || flag {
        LazyLock::force(&CFG);
    }
    out
}
#[no_mangle]
#[inline(never)]
pub fn rpc_1705060(e: E2) -> RpcErr {
    let code: i32 = match &e {
        E2::Api(_) => {
            let E2::Api(inner) = e else { unreachable!() };
            return mylib::convert_inner(black_box(inner));
        }
        E2::MissingRequestIp => -32001,
        E2::RateLimited => -32005,
        E2::Y(Inner2::X(Inner3::Q(_))) => -32603,
        E2::Y(_) => -32005,
    };
    let msg = rpc_174c930(&e, false);
    RpcErr::owned(code, msg)
}
const CODE: u32 = 30000;
#[no_mangle]
#[inline(never)]
pub fn rpc_174c7b0(e: &ForwardErr, flag: bool) -> String {
    let msg = match e {
        ForwardErr::Unexpected => {
            let code: u32 = CODE;
            format!("Unexpected error (code={})", code)
        }
        other => other.to_string(),
    };
    let out = msg;
    if matches!(e, ForwardErr::Unexpected) || flag {
        LazyLock::force(&CFG);
    }
    out
}
#[inline(never)]
fn grow(v: &mut Vec<u64>, extra: &[u64]) { v.extend_from_slice(extra); }
fn main() {
    let mut v: Vec<u64> = black_box(Vec::new());
    grow(&mut v, black_box(&[1, 2, 3]));
    black_box(&v);
    let a = rpc_174c7b0(black_box(&ForwardErr::Unexpected), black_box(true));
    let b = rpc_174c7b0(black_box(&ForwardErr::InvalidResponse), black_box(false));
    let c = rpc_174c7b0(black_box(&ForwardErr::UnableToSend), black_box(false));
    black_box((a, b, c));
    let d = rpc_174c930(black_box(&E2::RateLimited), black_box(false));
    let e2 = rpc_174c930(black_box(&E2::Y(Inner2::C)), black_box(true));
    black_box((d, e2));
    let f = rpc_1705060(black_box(E2::MissingRequestIp));
    let g = rpc_1705060(black_box(E2::Y(Inner2::X(Inner3::Q(mylib::ErrorPayload { text: "x".to_string(), bytes: vec![1], extra: Box::new("y".to_string()) })))));
    black_box((f, g));
}
