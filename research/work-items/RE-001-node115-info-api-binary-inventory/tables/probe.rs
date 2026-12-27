//! Source of the second copy of the static vtable of `bytes` that the reply code of info-api uses. New code, MIT.
use bytes::Bytes;

/// A reply body made from a static text: this puts a copy of the vtable into the crate that calls it.
#[inline(never)]
pub fn fixed() -> Bytes {
    Bytes::from_static(b"null")
}
