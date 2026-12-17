//! Non-waiting subset for the registry-free node build. The Tokio build
//! supplies its own queue, wakeups and permit destructor.
use node115_packed_word_step::{WordStep, prepare_capacity, try_decrement};
use std::sync::{
    Arc,
    atomic::{AtomicU64, Ordering},
};

#[derive(Debug)]
pub(super) struct Semaphore(AtomicU64);

#[derive(Debug)]
pub(crate) struct OwnedSemaphorePermit(Arc<Semaphore>);

#[derive(Debug)]
pub(crate) enum TryAcquireError {
    Closed,
    NoPermits,
}

impl Semaphore {
    pub(super) fn new(limit: usize) -> Self {
        let word = prepare_capacity(limit as u64).expect("permit capacity exceeds MAX_PERMITS");
        Self(AtomicU64::new(word))
    }

    pub(super) fn try_acquire_owned(
        self: Arc<Self>,
    ) -> Result<OwnedSemaphorePermit, TryAcquireError> {
        match try_decrement(&self.0) {
            WordStep::FlagGate => Err(TryAcquireError::Closed),
            WordStep::EmptyGate => Err(TryAcquireError::NoPermits),
            WordStep::Decremented => Ok(OwnedSemaphorePermit(self)),
        }
    }

    pub(super) fn available_permits(&self) -> usize {
        (self.0.load(Ordering::SeqCst) >> 1) as usize
    }

    pub(super) fn close(&self) {
        self.0.fetch_or(1, Ordering::SeqCst);
    }
}

impl Drop for OwnedSemaphorePermit {
    fn drop(&mut self) {
        self.0.0.fetch_add(2, Ordering::SeqCst);
    }
}
