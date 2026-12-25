use crate::*;
#[inline(never)]
fn boundary0() {}
pub fn below(height: u64, limits: &crate::gate::Limits) -> bool {
    boundary0();
    height < limits.height
}
pub fn before(a: &Time, b: &Time) -> bool {
    boundary0();
    a < b
}
macro_rules! bulk { ($($n:ident)*) => { $(
    #[inline(never)]
    pub fn $n(x: &mut [u64; 64]) { let mut i = 0; while i < 64 { x[i] = black_box(x[i]) ^ (x[(i * 7) % 64] + i as u64); i += 1; } black_box(x); }
)* } }
bulk!(b0 b1 b2 b3 b4 b5 b6 b7 b8 b9 c0 c1 c2 c3 c4 c5);
