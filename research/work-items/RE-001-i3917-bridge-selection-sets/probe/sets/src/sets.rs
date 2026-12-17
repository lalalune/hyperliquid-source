use keys::*;
use std::collections::BTreeSet;
use std::marker::PhantomData;

macro_rules! sets { ($($f:ident $s:ident $t:ty, $n:literal;)*) => {
    #[allow(improper_ctypes)]
    mod ext { use super::*; unsafe extern "Rust" { $( pub fn $f(w: *mut u64) -> Option<$t>; )* } }
    $(
    pub struct $s;
    impl Source<$t> for $s {
        #[inline(never)]
        fn pull(words: *mut u64) -> Option<$t> { unsafe { ext::$f(words) } }
    }
    #[inline(never)]
    pub fn $f(state: It<$t, $s, $n>, twice: bool) -> (BTreeSet<$t>, u64) {
        if twice { let o: It<$t, $s, $n> = It([state.0[1]; $n], PhantomData); let a: BTreeSet<$t> = o.collect(); (a, 3) } else { (state.collect(), 1) }
    }
)* } }
sets! {
    key_a KeyA Key, 4; key_b KeyB Key, 4; key_c KeyC Key, 4; key_d KeyD Key, 4;
    key_e KeyE Key, 4; key_f KeyF Key, 4; key_g KeyG Key, 4; key_h KeyH Key, 4;
}


macro_rules! vecs { ($($f:ident $s:ident $t:ty, $n:literal;)*) => {
    mod ext2 { unsafe extern "Rust" { $( pub fn $f(w: *mut u64) -> Option<$t>; )* } }
    $(
    pub struct $s;
    impl Source<$t> for $s {
        fn pull(words: *mut u64) -> Option<$t> { unsafe { ext2::$f(words) } }
    }
    pub fn $f(n: u64) -> Vec<$t> { let s: It<$t, $s, $n> = It([n; $n], PhantomData); s.collect() }
)* } }
vecs! {
    v1 V1 u8, 4; v2 V2 u16, 4; v3 V3 [u64; 2], 5; v4 V4 [u64; 3], 5; v5 V5 [u64; 4], 4; v6 V6 [u64; 5], 4;
    v7 V7 [u64; 6], 4; v8 V8 [u64; 7], 4; v9 V9 [u64; 8], 4; v10 V10 [u8; 32], 4; v11 V11 String, 4; v12 V12 (u64, String), 4;
    v13 V13 [u64; 9], 4; v14 V14 [u64; 10], 4; v15 V15 [u64; 11], 4; v16 V16 [u64; 12], 4;
}
