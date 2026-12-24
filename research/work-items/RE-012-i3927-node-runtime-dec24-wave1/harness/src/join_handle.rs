//! Stand-in for the tokio JoinHandle: drop tries the 0xcc -> 0x84 state change, then the vtable slow path.
use std::sync::atomic::{AtomicUsize, Ordering};
use std::hint::black_box;
#[repr(C)]
pub struct Vt { f: [usize; 4], slow: unsafe fn(*const Hdr) }
#[repr(C)]
pub struct Hdr { state: AtomicUsize, q: usize, vt: &'static Vt }
pub struct Jh(*const Hdr);
impl Drop for Jh {
    fn drop(&mut self) {
        let h = unsafe { &*self.0 };
        if h.state.compare_exchange(0xcc, 0x84, Ordering::Release, Ordering::Relaxed).is_ok() { return; }
        unsafe { (h.vt.slow)(self.0) }
    }
}
impl std::future::Future for Jh {
    type Output = ();
    fn poll(self: std::pin::Pin<&mut Self>, _: &mut std::task::Context<'_>) -> std::task::Poll<()> {
        if black_box(false) { std::task::Poll::Ready(()) } else { std::task::Poll::Pending }
    }
}
#[inline(never)]
pub fn spawn<T>(k: T) -> Jh { black_box(k); Jh(black_box(std::ptr::null())) }
