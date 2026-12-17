use crate::*;
pub enum E42 { A, B, C, V(Vec<u64>) }
#[inline(never)]
fn e42a(x: E42, y: Unw<42, 2>) { drop(y); drop(x); }
#[inline(never)]
fn e42b(x: E42, y: Unw<43, 2>) { drop(y); drop(x); }
pub fn go() -> usize { e42a(black_box(E42::A), unw()); e42b(black_box(E42::B), unw()); 0 }
