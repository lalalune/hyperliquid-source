#![forbid(unsafe_code)]
#![allow(dead_code)]

//! Family C driver: two newtype names over `Vec<T>` -> shared `serialize_newtype_struct::<Vec<T>>`.

use hl_node115_w20c_lib::*;

macro_rules! nv {
    ($T:ty) => {{
        let a: (NewA<$T>, NewB<$T>) = core::hint::black_box((NewA(Vec::new()), NewB(Vec::new())));
        ser_all(&a);
        let f: Flat2<(NewA<$T>, NewB<$T>)> = core::hint::black_box(Flat2 {
            a: (NewA(Vec::new()), NewB(Vec::new())),
            b: (NewA(Vec::new()), NewB(Vec::new())),
            inner: FlatInner::default(),
        });
        ser_all(&f);
    }};
}

#[inline(never)]
pub fn exercise() {
    nv!(R2);
    nv!(R6);
    nv!(R9);
    nv!(R10);
    nv!(R19);
    nv!(R36);
    nv!(R43);
    nv!(R64);
    nv!(R162);
    nv!(Q5);
    nv!(P11);
    nv!(R7);
}
