#![forbid(unsafe_code)]
#![allow(dead_code)]
use std::{
    any::TypeId,
    borrow::Cow,
    collections::HashMap,
    fmt,
    hash::BuildHasherDefault,
    hint::black_box,
    marker::PhantomData,
    sync::Arc,
};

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

impl ErrorObject {
    pub fn owned<M: Into<String>, S>(code: i32, message: M, data: Option<S>) -> Self {
        black_box(ErrorObject::owned::<M, S> as fn(i32, M, Option<S>) -> Self);
        opaque!();
        let _ = (code, message.into(), data);
        if black_box(false) { panic!() }
        black_box(ErrorObject { code: ErrorCode::F, message: Cow::Borrowed(""), data: None })
    }
}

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
pub struct Extensions { pub map: Option<Box<Map>> }
// Not `#[inline]`: this clone (and its allocation check) is compiled in this
// crate, at the default branch weight. See README, "Block frequencies".
impl Clone for Extensions {
    fn clone(&self) -> Self {
        Extensions { map: self.map.clone() }
    }
}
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
    #[inline]
    pub fn parse<T: Decode>(&self) -> Result<T, ErrorObject> {
        let text = self.0.as_ref().map(AsRef::as_ref).unwrap_or("null");
        from_str(text).map_err(invalid_params)
    }
}

pub struct JsonError(pub [u64; 5]);
pub type JsonResult<T> = Result<T, Box<JsonError>>;
pub struct SliceRead<'a> { pub slice: &'a [u8], pub index: usize, pub raw_start: usize }
pub struct StrRead<'a> { pub delegate: SliceRead<'a>, pub data: &'a str }
pub struct Deserializer<R> {
    pub read: R,
    pub scratch: Vec<u8>,
    pub remaining_depth: u8,
    pub disable_recursion_limit: bool,
}
pub struct StreamDeserializer<'de, R, T> {
    pub de: Deserializer<R>,
    pub offset: usize,
    pub failed: bool,
    pub output: PhantomData<T>,
    pub lifetime: PhantomData<&'de ()>,
}
impl<'de, T: Decode> StreamDeserializer<'de, StrRead<'de>, T> {
    pub fn new(read: StrRead<'de>) -> Self {
        let offset = read.delegate.index;
        StreamDeserializer {
            de: Deserializer {
                read,
                scratch: Vec::new(),
                remaining_depth: 128,
                disable_recursion_limit: false,
            },
            offset,
            failed: false,
            output: PhantomData,
            lifetime: PhantomData,
        }
    }
    pub fn byte_offset(&self) -> usize {
        self.offset
    }
    pub fn next(&mut self) -> Option<JsonResult<T>> {
        black_box(&mut *self);
        black_box(Self::next as fn(&mut Self) -> Option<JsonResult<T>>);
        opaque!();
        if black_box(false) { return Some(Err(Box::new(JsonError([0; 5])))) }
        if black_box(false) { return None }
        Some(Ok(T::value()))
    }
}

pub struct Sequence<'a>(pub &'a str);
impl<'a> Sequence<'a> {
    #[inline]
    pub fn next<T: Decode>(&mut self) -> Result<T, ErrorObject> {
        match self.optional_next_inner() {
            Some(res) => res,
            None => Err(ErrorObject::owned(-32602, "Invalid params", Some("No more params".to_string()))),
        }
    }
    /// Optional argument: a missing one is `None`. The element reader stays a call.
    #[inline]
    pub fn optional_next<T: Decode>(&mut self) -> Result<Option<T>, ErrorObject> {
        match self.optional_far::<Option<T>>() {
            Some(res) => res,
            None => Ok(None),
        }
    }
    pub fn optional_next_far<T: Decode>(&mut self) -> Result<Option<T>, ErrorObject> {
        black_box(Self::optional_next_far as fn(&mut Self) -> Result<Option<T>, ErrorObject>);
        opaque!();
        self.optional_next()
    }
    pub fn next_far<T: Decode>(&mut self) -> Result<T, ErrorObject> {
        black_box(Self::next_far as fn(&mut Self) -> Result<T, ErrorObject>);
        opaque!();
        self.next()
    }
    fn optional_far<T: Decode>(&mut self) -> Option<Result<T, ErrorObject>> {
        black_box(Self::optional_far as fn(&mut Self) -> Option<Result<T, ErrorObject>>);
        opaque!();
        self.optional_next_inner()
    }
    #[inline]
    fn optional_next_inner<T: Decode>(&mut self) -> Option<Result<T, ErrorObject>> {
        let s = self.0;
        if s.is_empty() { return None; }
        match s.as_bytes()[0] {
            b',' | b'[' => {
                let s = &s[1..];
                let mut iter = StreamDeserializer::<StrRead<'a>, T>::new(StrRead {
                    delegate: SliceRead { slice: s.as_bytes(), index: 0, raw_start: 0 },
                    data: s,
                });
                let res = match iter.next()? {
                    Ok(v) => {
                        self.0 = s[iter.byte_offset()..].trim_start();
                        Some(Ok(v))
                    }
                    Err(e) => Some(Err(invalid_params(e))),
                };
                res
            }
            b']' => None,
            _ => Some(Err(invalid_params(format!(
                "Invalid params. Expected one of '[', ']', ',' got {}",
                s
            )))),
        }
    }
}

pub trait Decode { fn value() -> Self; }
impl<T: Decode> Decode for Option<T> { fn value() -> Self { if black_box(false) { None } else { Some(T::value()) } } }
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
pub fn invalid_params<E: fmt::Display>(e: E) -> ErrorObject {
    black_box(invalid_params::<E> as fn(E) -> ErrorObject);
    opaque!();
    if black_box(false) { panic!() }
    black_box(e);
    black_box(ErrorObject { code: ErrorCode::F, message: Cow::Borrowed(""), data: None })
}
impl fmt::Display for JsonError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { write!(f, "e") }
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
