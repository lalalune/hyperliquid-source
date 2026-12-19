pub struct Shared(pub u64);
#[inline(never)]
pub fn release_shared(value: std::sync::Arc<Shared>) {
    drop(value);
}
