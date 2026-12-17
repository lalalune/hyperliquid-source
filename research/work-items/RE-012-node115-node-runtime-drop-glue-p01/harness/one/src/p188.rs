use crate::*;
pub struct Big(Unw<189, 3>, Unw<190, 3>, Unw<191, 3>, Unw<192, 3>, Unw<187, 3>, Unw<186, 3>, Unw<185, 3>);
pub struct Bx(Box<Big>);
#[inline(never)]
fn a(x: Option<Bx>, y: Unw<94, 2>) { drop(y); drop(x); }
#[inline(never)]
fn b(x: Option<Bx>, y: Unw<95, 2>) { drop(y); drop(x); }
pub fn go() -> usize { a(black_box(None), unw()); b(black_box(None), unw()); pin::<Stage<Option<T32<188>>, Option<Bx>>>() ^ pin::<T32<188>>() ^ pin::<(Unw<189, 3>, Unw<190, 3>)>() ^ pin::<(Unw<191, 3>, Unw<192, 3>)>()  ^ pin::<(Unw<185, 3>, Unw<186, 3>, Unw<187, 3>)>() }
