use std::hint::black_box;

#[inline(never)]
pub fn sample(k: usize) -> bool {
    black_box(k) == 0
}
pub struct Value(pub Vec<u8>, pub [u64; 44]);
pub fn release_box(v: Box<Value>) {
    drop(v)
}
