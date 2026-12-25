#[no_mangle] pub fn opaque_lt(a: *const u8, b: *const u8) -> bool { std::hint::black_box(a) < std::hint::black_box(b) }
fn main() { l::entry(std::hint::black_box(3)); }
