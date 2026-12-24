use crate::*;
/// Earliest height and time; 0x6c apart in both state layouts.
#[repr(C)]
pub struct Limits {
    pub height: u64,
    pub pad8: [u64; 12],
    pub pad68: u32,
    pub time: Time,
}
macro_rules! bulk { ($($n:ident)*) => { $(
    #[inline(never)]
    pub fn $n(x: &mut [u64; 64]) { let mut i = 0; while i < 64 { x[i] = black_box(x[i]) ^ (x[(i * 7) % 64] + i as u64); i += 1; } black_box(x); }
)* } }
bulk!(b0 b1 b2 b3 b4 b5 b6 b7 b8 b9 c0 c1);
