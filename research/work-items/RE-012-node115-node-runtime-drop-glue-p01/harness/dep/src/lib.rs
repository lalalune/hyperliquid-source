use std::hint::black_box;
use std::sync::Arc;
macro_rules! up { ($($n:ident)*) => { $(
pub struct $n(pub [u64; 4]);
impl Drop for $n {
    #[inline(never)]
    fn drop(&mut self) { if black_box(false) { panic!(); } black_box(&mut self.0); }
}
)*
#[inline(never)]
pub fn exercise(f: bool) { if !f { $( drop(black_box(Arc::new($n([0; 4])))); )* } }
} }
up! { P0 P1 P2 P3 P4 P5 P6 P7 }
pub struct Fnode { pub x: [u64; 213] }
#[inline(never)]
pub fn fastrun(n: &mut Fnode, e: u32, a: [u64; 4], b: [u64; 5], d: u64) { if e == 7 { panic!() } std::hint::black_box((n, a, b, d)); }
