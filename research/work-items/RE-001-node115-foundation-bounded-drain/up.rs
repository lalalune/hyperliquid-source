use std::sync::Arc;
pub type Message = (Arc<Vec<u8>>, std::time::Instant);
#[inline(never)]
pub fn release(m: Arc<Vec<u8>>) {
    drop(m)
}
