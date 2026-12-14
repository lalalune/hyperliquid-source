#![forbid(unsafe_code)]
//! `<Split<char> as Iterator>::next` as an out-of-line function: the only caller is a
//! `collect::<Vec<&str>>()` over a runtime char, alone in its codegen unit, so the
//! SpecFromIterNested loop calls Split::next instead of inlining it.
use std::hint::black_box as bb;

#[inline(never)]
pub fn split_vec(s: &str, c: char) -> Vec<&str> {
    s.split(c).collect()
}

pub fn run_all(n: usize) -> usize {
    let s = format!("{n},a,b");
    let c = if n > 3 { ';' } else { ',' };
    split_vec(bb(&s), bb(c)).len()
}
