//! Upstream crate (project-authored, MIT): global allocator and the store payload type.
//! It instantiates Arc::<PersistentShardKvStore>::drop_slow, which the probe crate then
//! calls through the GOT, as node 115 does with 0x1697b60.
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

/// Placeholder payload; its size and contents do not reach the probed function.
pub struct PersistentShardKvStore {
    pub handle: [u64; 9],
}

extern "C" {
    fn store_close(p: *mut PersistentShardKvStore);
}

impl Drop for PersistentShardKvStore {
    fn drop(&mut self) {
        unsafe { store_close(self) }
    }
}

pub fn release(a: std::sync::Arc<PersistentShardKvStore>) -> usize {
    let n = a.handle[0] as usize;
    drop(a);
    n
}
