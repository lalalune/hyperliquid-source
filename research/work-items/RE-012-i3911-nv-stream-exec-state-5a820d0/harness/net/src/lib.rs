#![forbid(unsafe_code)]
//! Clean-room metered unbounded receiver matching node #115 `net_utils/src/channel.rs:97`.
use std::sync::{
    atomic::{AtomicUsize, Ordering::Relaxed},
    Arc,
};
use tokio::sync::mpsc::{self, UnboundedReceiver, UnboundedSender};

pub struct Receiver<T> {
    pub inner: UnboundedReceiver<T>,
    pub pending: Arc<AtomicUsize>,
    pub name: &'static str,
}

#[inline(never)]
pub fn unbounded<T>(name: &'static str) -> (UnboundedSender<T>, Receiver<T>) {
    let pending = Arc::new(AtomicUsize::new(0));
    let (tx, rx) = mpsc::unbounded_channel();
    (
        tx,
        Receiver {
            inner: rx,
            pending,
            name,
        },
    )
}

impl<T> Receiver<T> {
    /// Receive the next item, decrementing `pending` only when `Some` is returned.
    /// Preserves the whole `Option<T>` across the decrement branch (matching #115 `0x5a8234a`).
    pub async fn recv(&mut self) -> Option<T> {
        let item = self.inner.recv().await;
        if item.is_some() {
            self.pending.fetch_sub(1, Relaxed);
        }
        item
    }
}
