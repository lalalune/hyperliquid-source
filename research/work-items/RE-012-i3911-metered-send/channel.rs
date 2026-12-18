//! Compile-only projection of the two fields used by the send operation.
use std::mem::ManuallyDrop;
use std::sync::{
    atomic::{AtomicUsize, Ordering::Relaxed},
    Arc,
};
use tokio::sync::mpsc::UnboundedSender;

pub struct Sender<T> {
    inner: UnboundedSender<T>,
    pending: Arc<AtomicUsize>,
}

#[repr(u8)]
pub enum SendError {
    Closed,
    Unknown1,
    Unknown2,
    Unknown3,
    Unknown4,
}

impl<T> Sender<T> {
    #[inline(never)]
    #[track_caller]
    pub fn send_status(&self, item: T) -> Result<(), SendError> {
        self.pending.fetch_add(1, Relaxed);
        // Same ownership handoff as net-utils. No intervening operation.
        let item = ManuallyDrop::into_inner(ManuallyDrop::new(item));
        match self.inner.send(item) {
            Ok(()) => return Ok(()),
            // Binding the error releases it here, before counter rollback.
            Err(_rejected) => (),
        }
        self.pending.fetch_sub(1, Relaxed);
        Err(SendError::Closed)
    }
}
