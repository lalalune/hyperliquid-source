//! Upstream stand-in for s5.rs: a lock-order record whose Drop impl stays in this crate, so the
//! model calls it through the GOT (pattern of RE-002-node115-rust-core-p04-drops harness/up).
#[repr(C)]
pub struct Lk(pub std::num::NonZeroU64, pub [u64; 4]);
unsafe extern "C" {
    fn lock_forget(p: *mut Lk);
}
impl Drop for Lk {
    #[inline(never)]
    fn drop(&mut self) {
        unsafe { lock_forget(self) }
    }
}
