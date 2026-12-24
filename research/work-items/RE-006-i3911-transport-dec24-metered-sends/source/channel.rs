//! Metered unbounded sender: the two fields used by `send_status`.
//! Compile-only model for node #115; the names are descriptive.
use std::mem::ManuallyDrop;
use std::sync::{
    atomic::{AtomicUsize, Ordering::Relaxed},
    Arc,
};
use tokio::sync::mpsc::{error, UnboundedSender};

pub struct Sender<T> {
    inner: UnboundedSender<T>,
    pending: Arc<AtomicUsize>,
}

#[repr(u8)]
pub enum SendError {
    Closed,
    OneshotSend,
    OneshotRecv,
    BoundedFull,
    BoundedClosed,
}

impl<T> Sender<T> {
    #[inline(never)]
    #[track_caller]
    pub fn send_status(&self, item: T) -> Result<(), SendError> {
        self.pending.fetch_add(1, Relaxed);
        // Both temporaries matter to the generated moves. The unnamed argument
        // reads the whole item before the permit check, and the named result
        // gives the second copy on rejection.
        let sent = self
            .inner
            .send(ManuallyDrop::into_inner(ManuallyDrop::new(item)))
            .map_err(|error::SendError(item)| item);
        match sent {
            Ok(()) => Ok(()),
            Err(rejected) => {
                drop(rejected);
                self.pending.fetch_sub(1, Relaxed);
                Err(SendError::Closed)
            }
        }
    }
}
