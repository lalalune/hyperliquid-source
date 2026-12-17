#![forbid(unsafe_code)]
//! Stand-in for the external RPC crate. Non-generic functions are optimised
//! here on their own and reach the polls through ThinLTO import. Generic ones
//! are instantiated next to the polls. Bodies that only need to stay out of
//! line are opaque and are not compared.
#![allow(dead_code)]
use std::{
    any::TypeId, borrow::Cow, collections::HashMap, hash::BuildHasherDefault, hint::black_box,
    sync::Arc,
};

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
    fn to_owned(&self) -> Box<RawValue> {
        panic!()
    }
}
pub enum ErrorCode {
    A,
    B,
    C,
    D,
    E,
    F,
    G,
    Server(i32),
}

#[derive(Default, Clone, Copy)]
pub struct IdHasher(u64);
impl std::hash::Hasher for IdHasher {
    fn write(&mut self, _: &[u8]) {
        unreachable!()
    }
    fn write_u64(&mut self, id: u64) {
        self.0 = id
    }
    fn finish(&self) -> u64 {
        self.0
    }
}
pub trait Value: Send + Sync {
    fn copy(&self) -> Box<dyn Value>;
}
impl Clone for Box<dyn Value> {
    fn clone(&self) -> Self {
        (**self).copy()
    }
}
type Map = HashMap<TypeId, Box<dyn Value>, BuildHasherDefault<IdHasher>>;
#[derive(Clone)]
pub struct Extensions {
    pub map: Option<Box<Map>>,
}
pub enum Id {
    Null,
    Number(u64),
    Str(Cow<'static, str>),
}

pub struct Params(pub Option<Cow<'static, str>>);

pub struct Notify(pub Option<Arc<u64>>);
pub enum Inner<T: Clone + 'static> {
    Success(Cow<'static, T>),
    Error(ErrorObject),
}
#[repr(C)]
pub struct Payload<T: Clone + 'static> {
    pub on_exit: Option<Notify>,
    pub inner: Inner<T>,
}
impl<T: Clone> Payload<T> {
    pub fn success(t: T) -> Self {
        Payload {
            on_exit: None,
            inner: Inner::Success(Cow::Owned(t)),
        }
    }
    pub fn error(e: impl Into<ErrorObject>) -> Self {
        Payload {
            inner: Inner::Error(e.into()),
            on_exit: None,
        }
    }
}
pub enum Outcome {
    Success,
    Failed(i32),
}
pub enum Kind {
    Call,
    Subscription,
    Batch,
}
pub struct MethodResponse {
    pub json: Box<str>,
    pub outcome: Outcome,
    pub kind: Kind,
    pub on_close: Option<Notify>,
    pub extensions: Extensions,
}
impl MethodResponse {
    pub fn with_extensions(self, extensions: Extensions) -> Self {
        Self { extensions, ..self }
    }
    pub fn response<T: Clone + 'static>(id: Id, payload: Payload<T>, limit: usize) -> Self {
        black_box((&id, &payload, limit));
        black_box(Self::response::<T> as fn(Id, Payload<T>, usize) -> Self);
        opaque!();
        if black_box(false) {
            panic!()
        }
        black_box(MethodResponse {
            json: "".into(),
            outcome: Outcome::Success,
            kind: Kind::Call,
            on_close: None,
            extensions: Extensions { map: None },
        })
    }
}
// Four independent zeroed limbs are observed. No limb order is implied.
#[derive(Clone)]
#[allow(dead_code)]
pub struct Quantity(u64, u64, u64, u64);

pub fn zero_priority() -> Payload<Quantity> {
    Payload::success(Quantity(u64::from(cfg!(changed_reply)), 0, 0, 0))
}
