//! Worker completion at 0x2b34500. Slot and stage access is exclusive
//! in this projection. The callback can change the shared task header.
use crate::output::Stage;
use std::{
    panic::{AssertUnwindSafe, catch_unwind},
    sync::atomic::{AtomicUsize, Ordering::SeqCst},
    task::Waker,
};

#[derive(Debug, PartialEq, Eq)]
pub enum Release {
    Retained,
    Last,
}

/// Called once after publishing the result. Last hands destruction of
/// the task allocation back to the owner. No scheduler or TLS emulation.
pub fn complete<R, E>(
    header: &AtomicUsize,
    slot: &mut Option<Waker>,
    stage: &mut Stage<R, E>,
) -> Release {
    const RUNNING: usize = 1;
    const COMPLETE: usize = 2;
    const INTEREST: usize = 8;
    const REGISTERED: usize = 16;
    const REF: usize = 64;
    let old = header.fetch_xor(RUNNING | COMPLETE, SeqCst);
    assert_ne!(old & RUNNING, 0);
    assert_eq!(old & COMPLETE, 0);

    // The target catches a panic from disposal or notification, then
    // drops its payload before releasing the worker reference.
    drop(catch_unwind(AssertUnwindSafe(|| {
        if old & INTEREST == 0 {
            *stage = Stage::Consumed;
        } else if old & REGISTERED != 0 {
            slot.as_ref()
                .expect("registered waker missing")
                .wake_by_ref();
            let after = header.fetch_and(!REGISTERED, SeqCst);
            assert_ne!(after & COMPLETE, 0);
            assert_ne!(after & REGISTERED, 0);
            if after & INTEREST == 0 {
                *slot = None;
            }
        }
    })));

    match header.fetch_sub(REF, SeqCst) / REF {
        0 => panic!("task reference underflow"),
        1 => Release::Last,
        _ => Release::Retained,
    }
}
