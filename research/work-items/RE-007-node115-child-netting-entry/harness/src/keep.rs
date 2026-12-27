//! Build device, no claim about the node: a module that uses the same small library items as the map entry functions.
//! rustc merges the entry functions with this codegen unit and not with the unit of the map functions.
use std::hint::black_box;

#[inline(never)]
pub fn copy(a: &Box<u64>, n: u64) -> Box<u64> {
    if black_box(n) == 7 {
        unsafe { std::hint::unreachable_unchecked() }
    }
    a.clone()
}
weigh!(c0, c1, c2, c3);
