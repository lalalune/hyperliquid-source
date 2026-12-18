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

/// Result layout shared by the delayed workers and the frame send at
/// 0x2cede00. The formatter at 0x4775560 identifies tags 0 through 4.
/// The unbounded sender below can produce only tag 0.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum SendError {
    /// The receiver of the unbounded channel was dropped or closed.
    Closed,
    OneshotSend,
    OneshotRecv,
    BoundedFull,
    BoundedClosed,
}

impl std::fmt::Display for SendError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Closed => f.write_str("Unbounded send error"),
            Self::OneshotSend => f.write_str("Oneshot send error"),
            Self::OneshotRecv => f.write_str("Oneshot recv error"),
            Self::BoundedFull => f.write_str("Bounded TrySend error: full"),
            Self::BoundedClosed => f.write_str("Bounded TrySend error: closed"),
        }
    }
}

#[test]
fn channel_error_tags_and_messages() {
    use SendError::*;
    let (tx, rx) = unbounded();
    drop(rx);
    let rejected = tx.send_status(()).unwrap_err();
    for (tag, (error, message)) in [
        (rejected, "Unbounded send error"),
        (OneshotSend, "Oneshot send error"),
        (OneshotRecv, "Oneshot recv error"),
        (BoundedFull, "Bounded TrySend error: full"),
        (BoundedClosed, "Bounded TrySend error: closed"),
    ]
    .into_iter()
    .enumerate()
    {
        assert_eq!(error as usize, tag);
        assert_eq!(error.to_string(), message);
    }
    assert_eq!(std::mem::size_of::<Result<(), SendError>>(), 1);
}

impl<T> Sender<T> {
    /// The caller loses ownership even when the receiver has gone away.
    #[track_caller]
    pub fn send(&self, item: T) -> bool {
        self.send_status(item).is_ok()
    }

    /// The listener hands off an owned frame and ignores the result.
    /// On rejection, dispose of the item before undoing the count.
    #[inline(never)]
    #[track_caller]
    pub fn send_status(&self, item: T) -> Result<(), SendError> {
        use std::mem::ManuallyDrop;
        self.pending.fetch_add(1, Relaxed);
        // Keep the ownership transfer before the permit check. A direct
        // move sinks the three frame words past the reservation in rustc
        // 1.95.0. No work may intervene while drop is suppressed.
        let item = ManuallyDrop::into_inner(ManuallyDrop::new(item));
        match self.inner.send(item) {
            Ok(()) => Ok(()),
            Err(rejected) => {
                drop(rejected);
                self.pending.fetch_sub(1, Relaxed);
                Err(SendError::Closed)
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
