#[repr(align(32))]
struct Wide([u8; 1025]);
#[inline(never)]
fn reserve_large(v: &mut Vec<Wide>, n: usize) { v.reserve(n) }
