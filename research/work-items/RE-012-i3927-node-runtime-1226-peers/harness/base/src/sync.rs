use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering::*};
unsafe extern "Rust" {
    fn close_list(p: &[u64; 16]);
    fn drop_state(p: *mut u8);
    fn observer_new(delta: Option<std::num::NonZeroU32>, name: &'static str, precision: f64) -> Observer;
}
pub struct Observer {
    pub name: String,
    pub rest: [u64; 73],
}
impl Observer {
    #[inline(never)]
    pub fn new(delta: Option<std::num::NonZeroU32>, name: &'static str, precision: f64) -> Self {
        unsafe { observer_new(delta, name, precision) }
    }
}
/// Shared state of N words behind a lock, dropped by its own crate. KIND keeps two states of one size apart.
pub struct Shared<const N: usize, const KIND: u8>(pub [u64; N]);
impl<const N: usize, const KIND: u8> Drop for Shared<N, KIND> {
    #[inline(never)]
    fn drop(&mut self) {
        unsafe { drop_state(self.0.as_mut_ptr() as *mut u8) }
    }
}
pub type Execution = Shared<92, 0>;
pub type View = Shared<228, 1>;
pub type Firewall = Shared<228, 2>;
#[inline(never)]
pub fn release(a: Arc<Execution>, b: Arc<View>, c: Arc<Firewall>) {
    drop(a);
    drop(b);
    drop(c);
}

#[repr(C)]
pub struct Chan<T> {
    list: [u64; 16],
    waker: [AtomicUsize; 3],
    pad: [u64; 20],
    senders: AtomicUsize,
    item: std::marker::PhantomData<T>,
}
pub struct Sender<T>(pub Arc<Chan<T>>);
impl<T> Drop for Sender<T> {
    fn drop(&mut self) {
        if self.0.senders.fetch_sub(1, AcqRel) == 1 {
            unsafe { close_list(&self.0.list) };
            if self.0.waker[2].fetch_or(2, AcqRel) == 0 {
                let w = self.0.waker[0].swap(0, Relaxed);
                self.0.waker[2].swap(0, Release);
                if w != 0 {
                    unsafe { (*(w as *const [unsafe fn(usize); 2]))[1](self.0.waker[1].load(Relaxed)) }
                }
            }
        }
    }
}
pub struct Counted<T> {
    pub tx: Sender<T>,
    pub queued: Arc<AtomicU64>,
    pub name: [u64; 3],
}
