//! Height that the engine publishes to other threads.
use std::sync::atomic::{AtomicU64, Ordering};

#[repr(C)]
pub struct SharedHeight { pub height: AtomicU64, rest: [u64; 3] }

impl SharedHeight {
    pub fn get(&self) -> u64 {
        self.height.load(Ordering::SeqCst)
    }

    pub fn advance(&self) {
        self.height.fetch_add(1, Ordering::SeqCst);
    }
}
