//! #3911. Adapted from RE-012-node115-m-transport-a/channel.rs (MIT).
//! Compile-only sender projection for the three observed message layouts.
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
        // Same ownership handoff as net-utils. No intervening operation.
        let item = ManuallyDrop::into_inner(ManuallyDrop::new(item));
        // End the staging lifetime before counter rollback. The success
        // paths at 0x2cedbd6, 0x2cedd96 and 0x2cee0a6 share one return.
        {
            let mut result = ManuallyDrop::new(self.inner.send(item));
            match *result {
                Ok(()) => return Ok(()),
                // SAFETY: result never drops or reads this field again.
                Err(ref mut e) => unsafe { release(&mut e.0) },
            }
        }
        self.pending.fetch_sub(1, Relaxed);
        Err(SendError::Closed)
    }
}

#[inline(always)]
// Move a rejected payload to its final drop slot. The caller suppresses
// drop of the source on normal return and on unwind, and never reads it again.
unsafe fn release<T>(value: &mut T) {
    const {
        assert!(matches!(size_of::<T>(), 48 | 64 | 176));
    }
    use std::mem::{size_of, MaybeUninit};
    let src = value;
    let mut out = MaybeUninit::<T>::uninit();
    let head = if size_of::<T>() == 48 { 1 } else { 8 };
    // Copy the complete object representation into disjoint storage.
    // No typed read until both slices (including any padding) are moved.
    unsafe {
        let p = (src as *mut T).cast::<MaybeUninit<u8>>();
        let q = out.as_mut_ptr().cast::<MaybeUninit<u8>>();
        p.add(head)
            .copy_to_nonoverlapping(q.add(head), size_of::<T>() - head);
        p.copy_to_nonoverlapping(q, head);
        out.assume_init_drop();
    }
}
