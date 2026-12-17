#[inline(never)]
pub fn release_array(value: [std::sync::Arc<u64>; 2]) {
    drop(value);
}
