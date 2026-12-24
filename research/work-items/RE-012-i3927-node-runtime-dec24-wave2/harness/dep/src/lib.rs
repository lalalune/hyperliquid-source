//! Payloads of the reference-counted fields. They live in an upstream crate so that the slow drop path is
//! instantiated there and called through the GOT, as in #115.
use std::hint::black_box;
use std::sync::Arc;

macro_rules! payloads {
    ($($name:ident $words:literal),*) => {
        $(
            pub struct $name(pub [u64; $words]);
            impl Drop for $name {
                #[inline(never)]
                fn drop(&mut self) {
                    black_box(&mut self.0);
                    if black_box(false) { panic!() }
                }
            }
        )*
        pub fn exercise(b: bool) {
            $({
                let a = black_box(Arc::new($name([$words; $words])));
                if b { drop(a.clone()); }
                drop(a);
            })*
        }
    };
}
payloads!(P0 1, P1 2, P2 3, P3 4, P4 5, P5 6, P6 7);
