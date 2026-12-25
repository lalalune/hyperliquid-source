//! Stand-ins for the lock wrapper 0x14c2a40: only their boundary matters.
use std::sync::OnceLock;

pub struct LazyMutex {
    pub present: u64,
    pub name: &'static str,
    pub id: OnceLock<[u64; 5]>,
}

impl LazyMutex {
    pub const fn new(name: &'static str) -> Self {
        LazyMutex { present: 0, name, id: OnceLock::new() }
    }
    #[inline(never)]
    pub(crate) fn run<F: FnOnce(&mut u64)>(&self, change: F) -> bool {
        change(&mut std::hint::black_box(self.present));
        std::hint::black_box(true)
    }
}
