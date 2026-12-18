#[repr(C)]
pub struct Network {
    pub head: [u64; 38],
    pub lock: [u64; 8],
    pub owned: Vec<Box<dyn Send + Sync>>,
}
#[inline(never)]
pub fn release(a: Arc<Network>, c: Bytes) {
    std::hint::black_box((&a, &c));
}

use std::hint::black_box;
use std::panic::Location;
pub enum Key {
    Name(&'static str),
    Field(u64, u64),
}
#[inline(never)]
#[track_caller]
// Opaque ABI boundary for the scoped broadcast.
fn scope(lock: &[u64; 8], args: (&Network, Published, &Key), exempt: bool) {
    black_box((lock, &args, exempt, Location::caller()));
    assert!(black_box(true));
}

pub fn extra(lock: &[u64; 8], args: (&Network, Published, &Key), b: bool) {
    scope(lock, args, b)
}
#[track_caller]
pub fn publish(net: &Network, out: Published) {
    let key = Key::Name("forward_external_txs");
    scope(&net.lock, (net, out, &key), false);
}

use std::sync::atomic::{fence, AtomicUsize, Ordering};
#[repr(C)]
pub struct Shared<T> {
    pub strong: AtomicUsize,
    pub weak: AtomicUsize,
    pub data: T,
}
#[repr(transparent)]
pub struct Published(std::mem::ManuallyDrop<Box<Shared<Vec<u8>>>>);
impl Published {
    #[inline]
    pub fn new(inner: Box<Shared<Vec<u8>>>) -> Self {
        Self(std::mem::ManuallyDrop::new(inner))
    }
    #[inline(never)]
    /// # Safety
    /// Only from Drop on the final strong release. Consumes the allocation.
    pub unsafe fn release_last(&mut self) {
        // SAFETY: take the unique box once, drop its Vec, then release the
        // implicit weak reference. ManuallyDrop preserves layout and prevents
        // the final Box from dropping the Vec twice. No weak handles escape.
        let p = Box::into_raw(std::mem::ManuallyDrop::take(&mut self.0));
        std::ptr::drop_in_place(&mut (*p).data);
        if p as usize != usize::MAX && (*p).weak.fetch_sub(1, Ordering::Release) == 1 {
            fence(Ordering::Acquire);
            drop(Box::from_raw(
                p.cast::<std::mem::ManuallyDrop<Shared<Vec<u8>>>>(),
            ));
        }
    }
}
impl Drop for Published {
    #[inline]
    fn drop(&mut self) {
        if self.0.strong.fetch_sub(1, Ordering::Release) == 1 {
            fence(Ordering::Acquire);
            unsafe {
                self.release_last();
            }
        }
    }
}
