use mylib::CFG;
use std::hint::black_box;
use std::sync::LazyLock;
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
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
pub enum E2 { Api(mylib::Inner), MissingRequestIp, RateLimited, Y(mylib::Inner2) }
impl E2 {
    fn code(&self) -> Option<u32> {
        match self {
            E2::Api(_) => None,
            E2::MissingRequestIp => Some(50001),
            E2::RateLimited => None,
            E2::Y(i) => match i {
                mylib::Inner2::X(_) => None,
                other => Some(y_num(other)),
            },
        }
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
#[no_mangle]
#[inline(never)]
pub fn rpc_174c930(e: &E2, flag: bool) -> String {
    let code = e.code();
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
fn y_num(i: &mylib::Inner2) -> u32 {
    match i {
        mylib::Inner2::C => 40001,
        mylib::Inner2::D => 40003,
        mylib::Inner2::E => 40004,
        _ => 0,
    }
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
    let e2 = rpc_174c930(black_box(&E2::Y(mylib::Inner2::C)), black_box(true));
    black_box((d, e2));
}
