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
        let mut result = ManuallyDrop::new(self.inner.send(item));
        match *result {
            Ok(()) => return Ok(()),
            // SAFETY: result never drops or reads this field again.
            Err(ref mut e) => unsafe { release(&mut e.0) },
        }
        self.pending.fetch_sub(1, Relaxed);
        Err(SendError::Closed)
    }
}

#[inline(always)]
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
