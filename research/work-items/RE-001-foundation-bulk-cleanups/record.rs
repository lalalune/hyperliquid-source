use share::Queue;
use std::hint::black_box;
use std::mem::{ManuallyDrop, offset_of, size_of};
use std::sync::{Arc, atomic::AtomicU64};
include!("jem.rs");

// Potentially unwinding operations. Their implementations are outside
// this comparison. The head callback owns the buffer cleanup.
unsafe extern "Rust" {
    fn notify(q: *mut Tx);
    fn release_head(h: *mut Head);
    fn release_tail(t: *mut Tail);
}

pub struct Tx(Arc<Queue>);
pub struct Counted(Tx, Arc<AtomicU64>, [u64; 3]);
pub struct Head(ManuallyDrop<Vec<u64>>, [u64; 7]);
pub struct Tail([u64; 6]);

impl Drop for Tx {
    #[inline(never)]
    fn drop(&mut self) {
        unsafe { notify(self) }
    }
}

impl Drop for Head {
    #[inline(never)]
    fn drop(&mut self) {
        unsafe { release_head(self) }
    }
}

impl Drop for Tail {
    #[inline(never)]
    fn drop(&mut self) {
        unsafe { release_tail(self) }
    }
}

#[cfg(not(flat))]
pub struct Holder(Counted, Tail);
#[cfg(not(flat))]
pub struct Record(Holder, Head);
#[cfg(flat)]
pub struct Record(Counted, Tail, Head);

const _: () = {
    assert!(size_of::<(u64, Record)>() == 176);
    assert!(offset_of!((u64, Record), 1) == 8);
    assert!(offset_of!(Record, 0) == 80);
    assert!(offset_of!(Counted, 1) == 8);
    #[cfg(not(flat))]
    {
        assert!(offset_of!(Holder, 0) == 0 && offset_of!(Holder, 1) == 40);
        assert!(offset_of!(Record, 1) == 0);
    }
    #[cfg(flat)]
    {
        assert!(offset_of!(Record, 1) == 120 && offset_of!(Record, 2) == 0);
    }
};

#[unsafe(no_mangle)]
pub fn record_drop() {
    black_box(std::ptr::drop_in_place::<Record> as unsafe fn(*mut _));
}

#[unsafe(no_mangle)]
pub fn promote(
    d: std::collections::VecDeque<(u64, Record)>,
) -> std::collections::BTreeMap<u64, Record> {
    d.into_iter().collect()
}
