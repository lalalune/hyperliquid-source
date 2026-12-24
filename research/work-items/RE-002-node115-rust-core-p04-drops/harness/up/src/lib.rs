//! Upstream crate for harness/src/bin/tables.rs (project-authored, MIT). It instantiates
//! Arc::<PersistentShardKvStore>::drop_slow and Arc::<()>::drop_slow, which the probe then calls through the GOT, as
//! node #115 does with 0x1697b60 and 0x5a8d2d0 (pattern of RE-008-node115-three-table-drop).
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

pub fn release_unit(a: std::sync::Arc<()>) -> usize {
    let n = std::sync::Arc::strong_count(&a);
    drop(a);
    n
}

/// Arc payloads of the consensus struct stand-in (src/bin/cons.rs); Arc::drop_slow is instantiated here.
pub struct A(pub Vec<u8>);
pub struct B(pub Vec<u16>);
pub struct C(pub Vec<u32>);
pub fn release_abc(a: std::sync::Arc<A>, b: std::sync::Arc<B>, c: std::sync::Arc<C>) -> usize {
    let n = a.0.len() + b.0.len() + c.0.len();
    drop((a, b, c));
    n
}

/// Stand-ins for the engine struct probe (src/bin/eng.rs): a lock-order record whose Drop impl stays in this crate,
/// and the Arc payload of the first tail variant.
pub struct Lk(pub std::num::NonZeroU64, pub [u64; 4]);
extern "C" {
    fn lock_forget(p: *mut Lk);
}
impl Drop for Lk {
    #[inline(never)]
    fn drop(&mut self) {
        unsafe { lock_forget(self) }
    }
}
pub struct Gr(pub Vec<u8>, pub [u64; 3]);
pub fn release_gr(a: std::sync::Arc<Gr>, l: Lk) -> usize {
    let n = a.0.len() + l.1[0] as usize;
    drop((a, l));
    n
}
