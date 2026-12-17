#![forbid(unsafe_code)]
//! Stand-in for the external RPC crate. Non-generic functions are optimised
//! here on their own and reach the polls through ThinLTO import. Generic ones
//! are instantiated next to the polls. Bodies that only need to stay out of
//! line are opaque and are not compared.
#![allow(dead_code)]
use std::{any::TypeId, borrow::Cow, collections::HashMap, hash::BuildHasherDefault, hint::black_box, sync::Arc};

/// Enough opaque work that the optimiser keeps a function out of line. An
/// `inline(never)` generic would be exported and called through the GOT.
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

#[cold]
#[inline(never)]
pub fn log_fail_parse(arg: &str, ty: &str, e: &ErrorObject, optional: bool) {
    black_box((arg, ty, e, optional));
    if black_box(false) { panic!() }
}
#[cold]
#[inline(never)]
pub fn log_fail_parse_as_object(e: &ErrorObject) {
    black_box(e);
    if black_box(false) { panic!() }
}

#[derive(Default, Clone, Copy)]
pub struct IdHasher(u64);
impl std::hash::Hasher for IdHasher {
    fn write(&mut self, _: &[u8]) { unreachable!() }
    fn write_u64(&mut self, id: u64) { self.0 = id }
    fn finish(&self) -> u64 { self.0 }
}
pub trait Value: Send + Sync { fn copy(&self) -> Box<dyn Value>; }
impl Clone for Box<dyn Value> { fn clone(&self) -> Self { (**self).copy() } }
type Map = HashMap<TypeId, Box<dyn Value>, BuildHasherDefault<IdHasher>>;
#[derive(Clone)]
pub struct Extensions { pub map: Option<Box<Map>> }
pub enum Id { Null, Number(u64), Str(Cow<'static, str>) }

pub struct Params(pub Option<Cow<'static, str>>);
impl Params {
    pub fn is_object(&self) -> bool {
        let Some(ref json) = self.0 else { return false };
        json.starts_with('{')
    }
    pub fn sequence(&self) -> Sequence<'_> {
        Sequence(match self.0.as_ref() {
            Some(json) if json == "[]" => "",
            Some(json) => json,
            None => "",
        })
    }
    pub fn parse<T: Decode>(&self) -> Result<T, ErrorObject> {
        let text = self.0.as_ref().map(AsRef::as_ref).unwrap_or("null");
        from_str(text).map_err(invalid_params)
    }
}
pub struct Sequence<'a>(pub &'a str);
impl<'a> Sequence<'a> {
    pub fn next<T: Decode>(&mut self) -> Result<T, ErrorObject> {
        black_box(&mut *self);
        black_box(Sequence::next::<T> as fn(&mut Sequence<'a>) -> Result<T, ErrorObject>);
        opaque!();
        if black_box(false) { return Err(invalid_params(Box::new(JsonError([0; 5])))) }
        Ok(T::value())
    }
}
pub struct JsonError(pub [u64; 5]);
pub type JsonResult<T> = Result<T, Box<JsonError>>;
pub struct SliceRead<'a> { pub slice: &'a [u8], pub index: usize, pub raw_start: usize }
pub struct StrRead<'a> { pub delegate: SliceRead<'a>, pub data: &'a str }
/// An opaque decoded value.
pub trait Decode { fn value() -> Self; }
impl Decode for [u8; 32] { fn value() -> Self { black_box([1; 32]) } }

pub fn from_str<T: Decode>(s: &str) -> JsonResult<T> {
    from_trait(StrRead { delegate: SliceRead { slice: s.as_bytes(), index: 0, raw_start: 0 }, data: s })
}
fn from_trait<T: Decode>(r: StrRead<'_>) -> JsonResult<T> {
    black_box(&r);
    black_box(from_trait::<T> as fn(StrRead<'_>) -> JsonResult<T>);
    opaque!();
    if black_box(false) { return Err(Box::new(JsonError([0; 5]))) }
    Ok(T::value())
}
pub fn invalid_params<E>(e: E) -> ErrorObject {
    black_box(invalid_params::<E> as fn(E) -> ErrorObject);
    opaque!();
    if black_box(false) { panic!() }
    black_box(e);
    black_box(ErrorObject { code: ErrorCode::F, message: Cow::Borrowed(""), data: None })
}

pub struct Notify(pub Option<Arc<u64>>);
pub enum Inner<T: Clone + 'static> { Success(Cow<'static, T>), Error(ErrorObject) }
pub struct Payload<T: Clone + 'static> { pub inner: Inner<T>, pub on_exit: Option<Notify> }
impl<T: Clone> Payload<T> {
    pub fn success(t: T) -> Self { Payload { inner: Inner::Success(Cow::Owned(t)), on_exit: None } }
    pub fn error(e: impl Into<ErrorObject>) -> Self { Payload { inner: Inner::Error(e.into()), on_exit: None } }
}
pub enum Outcome { Success, Failed(i32) }
pub enum Kind { Call, Subscription, Batch }
pub struct MethodResponse {
    pub json: Box<str>,
    pub outcome: Outcome,
    pub kind: Kind,
    pub on_close: Option<Notify>,
    pub extensions: Extensions,
}
impl MethodResponse {
    pub fn with_extensions(self, extensions: Extensions) -> Self { Self { extensions, ..self } }
    pub fn response<T: Clone + 'static>(id: Id, payload: Payload<T>, limit: usize) -> Self {
        black_box((&id, &payload, limit));
        black_box(Self::response::<T> as fn(Id, Payload<T>, usize) -> Self);
        opaque!();
        if black_box(false) { panic!() }
        black_box(MethodResponse { json: "".into(), outcome: Outcome::Success, kind: Kind::Call, on_close: None, extensions: Extensions { map: None } })
    }
}
