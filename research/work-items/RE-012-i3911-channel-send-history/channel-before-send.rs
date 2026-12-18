//! Metered unbounded MPSC path at node #115 channel.rs 97:47 and 117:30.
//! The auxiliary count at Arc+0x10 is separate from Tokio's permit word.

use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering::Relaxed},
};
use tokio::sync::mpsc::{self, UnboundedReceiver, UnboundedSender};

pub struct Sender<T> {
    inner: UnboundedSender<T>,
    pending: Arc<AtomicUsize>,
}

pub struct Receiver<T> {
    inner: UnboundedReceiver<T>,
    pending: Arc<AtomicUsize>,
}

pub fn unbounded<T>() -> (Sender<T>, Receiver<T>) {
    let (tx, rx) = mpsc::unbounded_channel();
    let pending = Arc::new(AtomicUsize::new(0));
    (
        Sender {
            inner: tx,
            pending: pending.clone(),
        },
        Receiver { inner: rx, pending },
    )
}

impl<T> Clone for Sender<T> {
    fn clone(&self) -> Self {
        Self {
            inner: self.inner.clone(),
            pending: self.pending.clone(),
        }
    }
}

impl<T> Sender<T> {
    /// The caller loses ownership even when the receiver has gone away.
    /// The boolean projects the two return paths, without assuming the
    /// application-specific result type at 0x2ced9f1.
    pub fn send(&self, item: T) -> bool {
        self.pending.fetch_add(1, Relaxed);
        match self.inner.send(item) {
            Ok(()) => true,
            Err(rejected) => {
                // 0x2ced9ff releases the payload before 0x2ceda04 rolls back.
                drop(rejected);
                self.pending.fetch_sub(1, Relaxed);
                false
            }
        }
    }
}

impl<T> Receiver<T> {
    /// Includes sends in progress. This count is independent of queue capacity.
    pub fn pending(&self) -> usize {
        self.pending.load(Relaxed)
    }

    pub async fn recv(&mut self) -> Option<T> {
        let item = self.inner.recv().await?;
        self.pending.fetch_sub(1, Relaxed);
        Some(item)
    }

    /// For synchronous callers outside a Tokio runtime.
    pub fn blocking_recv(&mut self) -> Option<T> {
        // 0x5ab719c publishes the returned tag before the conditional
        // decrement. Preserve the whole Option, including terminal None.
        let item = self.inner.blocking_recv();
        if item.is_some() {
            self.pending.fetch_sub(1, Relaxed);
        }
        item
    }

    /// Drain a synchronous input into the main queue. A selected item also
    /// produces a separate delivery before the original changes hands.
    /// Both outputs are best effort. Only input closure terminates the loop.
    ///
    /// The caller supplies the message-specific projection. At #115 0x5a35b05
    /// two tags select an Arc to clone for the replay queue.
    pub fn blocking_forward<U>(
        mut self,
        replay: Sender<U>,
        output: Sender<T>,
        select: impl Fn(&T) -> Option<U>,
    ) {
        while let Some(item) = self.blocking_recv() {
            if let Some(copy) = select(&item) {
                replay.send(copy);
            }
            output.send(item);
        }
    }
}

#[cfg(test)]
mod tests;
