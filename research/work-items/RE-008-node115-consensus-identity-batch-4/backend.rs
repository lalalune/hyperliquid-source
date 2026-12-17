use std::hint::black_box;

#[inline(never)]
pub fn sample(k: usize) -> bool {
    black_box(k) == 0
}
pub struct Value(pub Vec<u8>);
pub fn release_arc(v: std::sync::Arc<Value>) {
    drop(v)
}
