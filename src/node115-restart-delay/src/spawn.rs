//! Successful restart allocation before dispatch at 0x2b3cb6a.
//! A projection in destruction order, not an ABI for native tasks.
use crate::{child::Request, output::Stage};
use std::{
    num::NonZeroU64,
    sync::{
        Arc,
        atomic::{AtomicU64, AtomicUsize, Ordering::Relaxed},
    },
    task::Waker,
};

pub struct Worker<T: ?Sized, R, E> {
    pub header: AtomicUsize,
    pub core_owner: Option<Arc<T>>,
    pub id: NonZeroU64,
    pub stage: Stage<R, E>,
    pub waker: Option<Waker>,
    pub trailer_owner: Option<Arc<T>>,
}

/// The caller supplies the optional owner selected by the runtime tag.
/// The counter is shared across tasks. Zero is consumed but never issued.
pub fn prepare<T: ?Sized, R, E>(
    counter: &AtomicU64,
    owner: Option<&Arc<T>>,
    request: Request,
) -> Worker<T, R, E> {
    let id = loop {
        if let Some(id) = NonZeroU64::new(counter.fetch_add(1, Relaxed)) {
            break id;
        }
    };
    Worker {
        header: AtomicUsize::new(204),
        core_owner: owner.cloned(),
        id,
        stage: Stage::Running(request),
        waker: None,
        trailer_owner: owner.cloned(),
    }
}
