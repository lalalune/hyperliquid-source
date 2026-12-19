//! Upstream crate: allocator and Arc payloads whose drop_slow is called through the GOT.
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

pub struct PersistentShardKvStore {
    pub handle: [u64; 9],
}
extern "C" {
    fn store_close(p: *mut PersistentShardKvStore);
    fn shared_close(p: *mut Shared2);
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
pub struct Shared2 {
    pub handle: [u64; 5],
}
impl Drop for Shared2 {
    fn drop(&mut self) {
        unsafe { shared_close(self) }
    }
}
pub fn release2(a: std::sync::Arc<Shared2>) -> usize {
    let n = a.handle[0] as usize;
    drop(a);
    n
}
