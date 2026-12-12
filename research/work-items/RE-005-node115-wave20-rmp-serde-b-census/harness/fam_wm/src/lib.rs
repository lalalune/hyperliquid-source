#![forbid(unsafe_code)]
//! Pair-map shapes with primitive/record keys, instantiated in their own crate so that the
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
words! { W11x { w0, w1, w2, w3, w4, w5, w6, w7, w8, w9, w10 } }
words! { W25x { w0, w1, w2, w3, w4, w5, w6, w7, w8, w9, w10, w11, w12, w13, w14, w15, w16, w17, w18, w19, w20, w21, w22, w23, w24 } }

macro_rules! dm { ($acc:ident, $s:ident; $(($k:ty, $v:ty)),* $(,)?) => { $( $acc += vd_case::<$k, $v>($s); )* }; }

#[inline(never)]
pub fn run(s: &str) -> usize {
    let mut acc = 0usize;
    dm!(acc, s;
        (u64, W6), (u64, W11x), (u64, W25x), (u64, W4), (u64, W1), (u64, W2), (u64, W12),
        (Q<1>, W2), (Q<1>, W4), (Q<1>, W6), (Q<1>, W8), (Q<1>, W14x),
        (String, W2), (String, W3), (String, W5), (String, W6), (String, W9),
        (Q<2>, W4), (Q<2>, W5), (Q<2>, W7), (Q<4>, W9), (Q<4>, W5),
    );
    std::hint::black_box(acc)
}
