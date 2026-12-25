//! Release the restart child's join handle, including slot 4 at 0x6449b20.
//! As in completion, the caller serializes access to stage and waker.
use crate::{completion::Release, output::Stage};
use std::{
    panic::{AssertUnwindSafe, catch_unwind},
    sync::atomic::{AtomicUsize, Ordering::SeqCst},
    task::Waker,
};

/// Last transfers destruction of the allocation to the caller.
/// The fast path assumes the native initial state has an empty slot.
pub fn detach<R, E>(
    header: &AtomicUsize,
    slot: &mut Option<Waker>,
    stage: &mut Stage<R, E>,
) -> Release {
    const INTEREST: usize = 8;
    const COMPLETE: usize = 2;
    const REGISTERED: usize = 16;
    const REF: usize = 64;
    if header.compare_exchange(204, 132, SeqCst, SeqCst).is_ok() {
        return Release::Retained;
    }

    let mut state = header.load(SeqCst);
    let withdrawn = loop {
        assert_ne!(state & INTEREST, 0);
        // A completing worker may still be using its registered waker.
        let next = if state & COMPLETE != 0 {
            state & !INTEREST
        } else {
            state & !(INTEREST | REGISTERED)
        };
        match header.compare_exchange(state, next, SeqCst, SeqCst) {
            Ok(_) => break next,
            Err(actual) => state = actual,
        }
    };

    if withdrawn & COMPLETE != 0 {
        drop(catch_unwind(AssertUnwindSafe(|| *stage = Stage::Consumed)));
    }
    // Use the successful transition's snapshot even if output cleanup
    // changed the header. Waker disposal is outside the catch region.
    if withdrawn & REGISTERED == 0 {
        *slot = None;
    }
    match header.fetch_sub(REF, SeqCst) / REF {
        0 => panic!("task reference underflow"),
        1 => Release::Last,
        _ => Release::Retained,
    }
}
