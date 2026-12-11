#![forbid(unsafe_code)]
//! Pair-map shapes with single-use record values, instantiated in their own crate so that the
//! `lib_rmpb` composition is unchanged.
use hl_node115_w20_rmpb_lib::*;
use serde::Serialize;

macro_rules! words {
    ($($n:ident { $($f:ident),* })*) => { $(
        #[derive(Clone, Default, PartialEq, Eq, PartialOrd, Ord, Serialize)]
        pub struct $n { $(pub $f: u64),* }
        impl Mk for $n { fn mk(x: u64) -> Self { let mut v = $n::default(); $(v.$f = x;)* v } }
    )* };
}
words! { U0w4 { w0, w1, w2, w3 } }
words! { U1w3 { w0, w1, w2 } }
words! { U2w9 { w0, w1, w2, w3, w4, w5, w6, w7, w8 } }
words! { U3w9 { w0, w1, w2, w3, w4, w5, w6, w7, w8 } }
words! { U4w2 { w0, w1 } }
words! { U5w2 { w0, w1 } }
words! { U6w11 { w0, w1, w2, w3, w4, w5, w6, w7, w8, w9, w10 } }
words! { U7w11 { w0, w1, w2, w3, w4, w5, w6, w7, w8, w9, w10 } }
words! { U8w20 { w0, w1, w2, w3, w4, w5, w6, w7, w8, w9, w10, w11, w12, w13, w14, w15, w16, w17, w18, w19 } }
words! { U9w22 { w0, w1, w2, w3, w4, w5, w6, w7, w8, w9, w10, w11, w12, w13, w14, w15, w16, w17, w18, w19, w20, w21 } }
words! { U10w23 { w0, w1, w2, w3, w4, w5, w6, w7, w8, w9, w10, w11, w12, w13, w14, w15, w16, w17, w18, w19, w20, w21, w22 } }
words! { U11w9 { w0, w1, w2, w3, w4, w5, w6, w7, w8 } }
words! { U12w5 { w0, w1, w2, w3, w4 } }
words! { U13w4 { w0, w1, w2, w3 } }
words! { U14w3 { w0, w1, w2 } }
words! { U15w9 { w0, w1, w2, w3, w4, w5, w6, w7, w8 } }
words! { U16w2 { w0, w1 } }
words! { U17w4 { w0, w1, w2, w3 } }

macro_rules! dm { ($acc:ident, $s:ident; $(($k:ty, $v:ty)),* $(,)?) => { $( $acc += vd_case::<$k, $v>($s); )* }; }

#[inline(never)]
pub fn run(s: &str) -> usize {
    let mut acc = 0usize;
    dm!(acc, s;
        ([u8; 20], U0w4), ([u8; 20], U1w3), (Q<1>, U2w9), (Q<4>, U3w9), (Q<1>, U4w2), ([u8; 20], U5w2), (Q<1>, U6w11), ([u8; 20], U7w11), (Q<1>, U8w20), (Q<1>, U9w22), ([u8; 20], U10w23), (Q<8>, U11w9), (Q<8>, U12w5), (String, U13w4), (String, U14w3), (u64, U15w9), (u64, U16w2), (u64, U17w4),
    );
    std::hint::black_box(acc)
}
