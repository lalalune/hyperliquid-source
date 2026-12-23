use std::sync::{Arc, atomic::AtomicU64};

// Opaque payload. Only the handle layout is under comparison.
pub struct Queue([usize; 10]);

#[unsafe(no_mangle)]
pub fn release_held(q: Arc<Queue>, n: Arc<AtomicU64>) {
    drop((q, n))
}
