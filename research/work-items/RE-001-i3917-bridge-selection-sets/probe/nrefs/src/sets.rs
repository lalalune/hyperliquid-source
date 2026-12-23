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
    nref_a NRefA &'static u32, 20; nref_b NRefB &'static u32, 20;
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
    v1 V1 u8, 4; v2 V2 u16, 4;
}
