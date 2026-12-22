// SPDX-License-Identifier: MIT
use node115_base::lock_id::LockId;
use std::marker::PhantomData;

/// Application-specific cleanup behind the 0x5b1b250 call boundary.
pub trait Release {
    fn release(tag: u16, body: &mut [u8; 110]);
}

#[repr(C, align(8))]
pub struct Slot<D: Release> {
    tag: u16,
    body: [u8; 110],
    owner: PhantomData<D>,
}

impl<D: Release> Slot<D> {
    pub fn new(tag: u16, body: [u8; 110]) -> Self {
        Self {
            tag,
            body,
            owner: PhantomData,
        }
    }

    pub fn parts(&self) -> (u16, &[u8; 110]) {
        (self.tag, &self.body)
    }
}

impl<D: Release> Drop for Slot<D> {
    fn drop(&mut self) {
        if self.tag != 0x1a2 {
            D::release(self.tag, &mut self.body);
        }
    }
}

pub type Batch<D> = Vec<Vec<Slot<D>>>;

/// Both observed callers pass a zero worker exemption. Keep ownership in
/// the closure until the operation actually begins, including on unwind.
#[track_caller]
pub fn apply_owned<D: Release, R>(
    lock: &LockId,
    batch: Batch<D>,
    worker: impl FnOnce() -> bool,
    apply: impl FnOnce(Batch<D>) -> R,
) -> R {
    lock.worker_scope(move || apply(batch), false, worker)
}
