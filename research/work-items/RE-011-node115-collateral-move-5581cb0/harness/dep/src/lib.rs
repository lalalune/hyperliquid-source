#![forbid(unsafe_code)]
pub type Address = [u8; 20];
#[repr(C)]
pub struct Books(pub [u64; 11]);
#[inline(never)]
pub fn eligible(b: &Books, a: &mut Address, k: u64, mode: u8) -> bool {
    std::hint::black_box((b, a, k, mode));
    b.0[0] != 0
}
