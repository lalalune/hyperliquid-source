//! Record that owns a channel sender.
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::cell::UnsafeCell;
use crate::opaque::*;
use dep::*;
#[inline(never)]
fn close(t: &UnsafeCell<[u64; 16]>) { std::hint::black_box(t); may_panic(); }
pub struct Sender { c: Arc<Chan> }
impl Drop for Sender {
    #[inline]
    fn drop(&mut self) {
        if self.c.senders.fetch_sub(1, Ordering::AcqRel) != 1 { return; }
        close(&self.c.tx);
        if self.c.state.fetch_or(2, Ordering::AcqRel) == 0 {
            let w = unsafe { (*self.c.waker.get()).take() };
            self.c.state.swap(0, Ordering::Release);
            if let Some(w) = w { w.wake(); }
        }
    }
}
pub struct Pair { tx: Sender, other: Arc<Payload> }
pub struct Tail { p: Pair, z: [u64; 3], q: Opq<141, 6> }
pub struct S { t: Tail, head: Nq<140, 7> }
pub fn keep() -> usize { pin::<S>() }
