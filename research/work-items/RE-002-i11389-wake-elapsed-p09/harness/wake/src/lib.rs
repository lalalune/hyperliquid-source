//! A waker that records, once, how long after its creation it was first woken, then wakes the task
//! registered in its AtomicWaker. Field types and order follow #115 0x14fbc70 (ArcInner offsets
//! +0x10 elapsed, +0x18..+0x30 AtomicWaker, +0x30 an 8-byte field the function does not read,
//! +0x38 tokio Instant). The type and field names are not known; these are descriptive stand-ins.
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::task::Wake;

use futures_core::task::__internal::AtomicWaker;
use tokio::time::Instant;

pub struct ElapsedWaker {
    pub elapsed_nanos: AtomicU64,
    pub waker: AtomicWaker,
    pub unread: u64,
    pub start: Instant,
}

impl ElapsedWaker {
    pub fn new(unread: u64) -> Arc<Self> {
        Arc::new(Self { elapsed_nanos: AtomicU64::new(0), waker: AtomicWaker::new(), unread, start: Instant::now() })
    }
}

impl Wake for ElapsedWaker {
    fn wake(self: Arc<Self>) {
        if let Ok(nanos) = u64::try_from(self.start.elapsed().as_nanos()) {
            let _ = self.elapsed_nanos.compare_exchange(0, nanos, Ordering::SeqCst, Ordering::SeqCst);
        }
        self.waker.wake();
    }
}
