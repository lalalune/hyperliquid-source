//! Compile-only Rust model of two reth RPC adapters. Numbered arms, unused
//! Source slots and data/code variants constrain layout, not source identity.
//! The external functions stand for separately emitted call boundaries.
//! The pool's external tx_convert is compared here under the name convert.
use bytes::Bytes;
use std::{borrow::Cow, fmt};
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
pub enum Data {
    Borrowed(&'static str),
    Owned(Box<str>),
    Absent(Option<&'static str>),
}
pub enum Code {
    A,
    B,
    C,
    D,
    E,
    F,
    Internal(i32),
    Server(i32),
}
pub struct Error {
    pub code: Code,
    pub message: Cow<'static, str>,
    pub data: Data,
}
pub trait Source {
    fn a(&self);
    fn b(&self);
    fn c(&self);
    fn d(&self);
    fn e(&self);
    fn f(&self);
    fn g(&self);
    fn h(&self);
    fn as_rpc(&self) -> Error;
}
pub struct Revert(pub Option<Bytes>);
pub enum Tx {
    Low(u64, u64),
    High,
    T2,
    T3,
    T4,
    Funds([u64; 4], [u64; 4]),
    T6,
    T7,
    T8,
    T9,
    T10,
    T11,
    T12,
    T13,
    T14,
    T15,
    T16,
    T17(u128),
    T18,
    T19,
    T20,
    T21,
    Reverted(Revert),
    T23(Reason),
    Chain,
    T25,
    T26,
    T27,
    T28,
    T29,
    T30,
    T31,
    T32,
    T33,
    T34,
    T35,
    T36,
    Other(Box<dyn Source>),
}
extern "Rust" {
    fn revert_display(v: &Revert, f: &mut fmt::Formatter<'_>) -> fmt::Result;
    fn tx_display(v: &Tx, f: &mut fmt::Formatter<'_>) -> fmt::Result;
    fn build(c: i32, s: String, d: Option<&[u8]>) -> Error;
}
impl fmt::Display for Tx {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        unsafe { tx_display(self, f) }
    }
}
impl fmt::Display for Revert {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        unsafe { revert_display(self, f) }
    }
}
#[inline(never)]
#[no_mangle]
pub fn rpc_err(c: i32, s: String, d: Option<&[u8]>) -> Error {
    unsafe { build(c, s, d) }
}
impl Tx {
    fn code(&self) -> i32 {
        use Tx::*;
        match self {
            Low(..) | High | T6 | T8 | T9 | T14 | T15 | Chain => -32000,
            Reverted(_) => 3,
            _ => -32003,
        }
    }
}
#[no_mangle]
pub fn convert(tx: Tx) -> Error {
    match tx {
        Tx::Reverted(e) => rpc_err(3, e.to_string(), e.0.as_deref()),
        Tx::Other(e) => e.as_rpc(),
        err => Error {
            code: Code::Server(err.code()),
            message: err.to_string().into(),
            data: Data::Absent(None),
        },
    }
}
pub enum Reason {
    R0,
    R1,
    R2,
    R3,
    R4,
    R5,
    R6,
    R7,
    R8,
    R9,
    Text(String),
    R11,
    R12,
    R13,
    R14,
    R15,
    R16,
    R17,
    R18,
    R19,
}
pub enum Pool {
    P0,
    P1,
    P2,
    Rejected,
    P4,
    P5,
    P6,
    P7(u128, u128),
    P8,
    P9,
    P10,
    Invalid(Tx),
    P12,
    Other(Box<dyn std::error::Error + Send + Sync>),
}
extern "Rust" {
    fn pool_display(e: &Pool, f: &mut fmt::Formatter<'_>) -> fmt::Result;
    fn tx_convert(tx: Tx) -> Error;
}
impl fmt::Display for Pool {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        unsafe { pool_display(self, f) }
    }
}
fn plain(code: Code, msg: String) -> Error {
    Error {
        code,
        message: msg.into(),
        data: Data::Absent(None),
    }
}
#[no_mangle]
pub fn pool(e: Pool) -> Error {
    match e {
        Pool::Invalid(tx) => unsafe { tx_convert(tx) },
        Pool::Other(err) => plain(Code::Internal(-32603), err.to_string()),
        Pool::Rejected => plain(Code::Server(-32003), e.to_string()),
        Pool::P0
        | Pool::P1
        | Pool::P2
        | Pool::P4
        | Pool::P5
        | Pool::P6
        | Pool::P7(..)
        | Pool::P8
        | Pool::P9
        | Pool::P10
        | Pool::P12 => plain(Code::Server(-32000), e.to_string()),
    }
}
fn main() {
    std::hint::black_box(convert as fn(_) -> _);
    std::hint::black_box(pool as fn(_) -> _);
}
