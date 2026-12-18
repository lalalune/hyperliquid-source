use std::sync::Arc;

#[inline(never)]
pub fn free(value: Arc<Vec<u8>>) {
    drop(value);
}
