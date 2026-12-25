//! Code whose only effect is to move the partition of the crate into codegen units (build device).
#![allow(unused_macros, unused_imports, dead_code)]
use std::hint::black_box;
macro_rules! ten { ($x:ident $($t:tt)*) => { $(ten!(@ $x $t);)* }; (@ $x:ident $t:tt) => { black_box($x); black_box($x); black_box($x); black_box($x); black_box($x); black_box($x); black_box($x); black_box($x); black_box($x); black_box($x); }; }
macro_rules! hundred { ($x:ident $($t:tt)*) => { $(hundred!(@ $x $t);)* }; (@ $x:ident $t:tt) => { ten!($x 0 0 0 0 0 0 0 0 0 0); }; }
pub struct Mark(pub u64);
pub trait Weight {
    fn weigh(x: u64);
}
macro_rules! weights { ($($t:ty)*) => {
    $(impl Weight for $t {
        #[inline(never)]
        fn weigh(x: u64) {
            hundred!(x 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0);
        }
    })*
    pub fn keep() {
        $(black_box(<$t as Weight>::weigh as fn(u64));)*
    }
}; }
weights!(crate::vault::l1_map::L1Map<Mark, Mark> std::collections::BTreeMap<Mark, Mark> crate::vault::Vault);
