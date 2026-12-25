#[inline(never)]
pub fn create(capacity: std::num::NonZeroUsize) -> Cache {
    Cache::new(capacity)
}
