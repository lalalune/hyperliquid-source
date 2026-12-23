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
    oid_a OidA u64, 10; big_a BigA u64, 19; big_b BigB u64, 19;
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

pub struct Row { pub id: u64, pub a: u64, pub b: u64, pub c: u64 }
pub fn ids(rows: &[Row]) -> impl Iterator<Item = u64> + use<'_> { rows.iter().map(|r: &Row| r.id) }
#[inline(never)]
pub fn row_ids_a(rows: &[Row]) -> BTreeSet<u64> { ids(rows).collect() }
#[inline(never)]
pub fn row_ids_b(rows: &[Row], twice: bool) -> BTreeSet<u64> { if twice { ids(&rows[1..]).collect() } else { ids(rows).collect() } }
