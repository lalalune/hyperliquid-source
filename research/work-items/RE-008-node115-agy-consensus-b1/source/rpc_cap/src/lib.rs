use std::hint::black_box;
#[inline(never)]
pub fn sample(k: usize) -> bool { black_box(k) == 0 }
