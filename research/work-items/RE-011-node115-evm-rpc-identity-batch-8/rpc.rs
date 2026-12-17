#![forbid(unsafe_code)]
//! Stand-in for the JSON and error types used by the parameter reader. Bodies
//! that only need to stay out of line are opaque and are not compared.
#![allow(dead_code)]
// Same module as the types it drops, so that one codegen unit holds both.
include!("param_sequence.rs");
use std::{borrow::Cow, fmt, hint::black_box};

/// Enough opaque work that the optimiser keeps a function out of line.
macro_rules! opaque {
    () => {{ let mut a = [0u64; 8]; opaque!(@ a 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31 32 33 34 35 36 37 38 39 40); }};
    (@ $a:ident $($n:literal)*) => { $(
        $a[$n % 8] = black_box($a[($n * 3) % 8] ^ $n);
        if black_box($a[$n % 8] == $n) { black_box(&mut $a); }
    )* };
}

pub struct ErrorObject {
    pub code: ErrorCode,
    pub message: Cow<'static, str>,
    pub data: Option<Cow<'static, RawValue>>,
}
#[repr(transparent)]
pub struct RawValue(pub str);
impl ToOwned for RawValue {
    type Owned = Box<RawValue>;
    fn to_owned(&self) -> Box<RawValue> { panic!() }
}
pub enum ErrorCode { A, B, C, D, E, F, G, Server(i32) }
impl Rejection for ErrorObject {
    fn owned<D: AsRef<str>, M: Into<String>>(code: i32, message: M, data: Option<D>) -> Self {
        opaque!();
        if black_box(false) { panic!() }
        black_box(<Self as Rejection>::owned::<D, M> as fn(i32, M, Option<D>) -> Self);
        black_box(data.map(|d| d.as_ref().len()));
        black_box(ErrorObject { code: ErrorCode::Server(code), message: Cow::Owned(message.into()), data: None })
    }
}

pub enum JsonCode { Message(Box<str>), Io(std::io::Error), Eof }
impl fmt::Display for JsonCode {
    #[inline(never)]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self { JsonCode::Message(m) => f.write_str(m), JsonCode::Io(e) => fmt::Display::fmt(e, f), JsonCode::Eof => f.write_str("eof") }
    }
}
pub struct JsonErrorImpl { code: JsonCode, line: usize, column: usize }
pub struct JsonError(Box<JsonErrorImpl>);
impl fmt::Display for JsonErrorImpl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.line == 0 {
            fmt::Display::fmt(&self.code, f)
        } else {
            write!(f, "{} at line {} column {}", self.code, self.line, self.column)
        }
    }
}
impl fmt::Display for JsonError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { fmt::Display::fmt(&*self.0, f) }
}

/// An opaque decoded value.
pub trait Decode: Sized { fn value() -> Self; }
impl<T: Decode> Element for T {
    type Error = JsonError;
    fn next_value(stream: &mut ValueStream<'_>) -> Option<Result<Self, JsonError>> {
        black_box(&mut *stream);
        black_box(<Self as Element>::next_value as fn(&mut ValueStream<'_>) -> Option<Result<Self, JsonError>>);
        opaque!();
        if black_box(false) {
            return Some(Err(JsonError(Box::new(black_box(JsonErrorImpl { code: JsonCode::Eof, line: 0, column: 0 })))));
        }
        if black_box(false) { return None }
        Some(Ok(T::value()))
    }
}
impl<const N: usize> Decode for [u8; N] { fn value() -> Self { black_box([1; N]) } }
impl Decode for bool { fn value() -> Self { black_box(true) } }

impl ParamSequence<'_> {
    /// Two callers in this unit keep the reader local and out of line.
    pub fn hold<T: Decode>(&mut self) {
        drop(black_box(self.next::<T, ErrorObject>()));
        drop(black_box(self.next::<T, ErrorObject>()));
    }
}
/// Other owners keep the io::Error destructor out of line with its address taken.
pub fn discard<T>(a: std::io::Error, b: std::io::Error, t: T) {
    black_box(&a);
    drop(a);
    black_box(&b);
    drop(b);
    black_box(t);
}
pub fn erase<T>(e: std::io::Error, t: T) -> Box<dyn std::error::Error> {
    black_box(t);
    Box::new(e)
}
