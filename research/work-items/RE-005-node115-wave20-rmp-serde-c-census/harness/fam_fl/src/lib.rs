#![forbid(unsafe_code)]
#![allow(dead_code)]

//! Family B driver: opaque leaves in `#[serde(flatten)]` parents -> `SerializeMap::serialize_entry::<str, T>`.

use hl_node115_w20c_lib::*;

macro_rules! fl {
    ($T:ty) => {{
        let f: Nest2<$T> = core::hint::black_box(Nest2 {
            p: Flat2 { a: <$T>::default(), b: <$T>::default(), inner: FlatInner::default() },
            q: Flat2 { a: <$T>::default(), b: <$T>::default(), inner: FlatInner::default() },
            inner: FlatInner::default(),
        });
        ser_all(&f);
    }};
}

#[inline(never)]
pub fn exercise() {
    fl!(W1);
    fl!(W4);
    fl!(B20);
}
