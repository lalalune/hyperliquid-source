//! Restart join reader at 0x2b15645, calling 0x5cdb250.
//! The caller owns the slot exclusively. Other task transitions are
//! represented by changes to the header, not by concurrent slot access.
use std::{
    sync::atomic::{AtomicUsize, Ordering::SeqCst},
    task::Waker,
};

const COMPLETE: usize = 2;
const INTEREST: usize = 8;
const REGISTERED: usize = 16;

/// Return true when the reader can take the output. The slot is at
/// task+112. Its contents alone do not say whether it is registered.
pub fn readable(header: &AtomicUsize, slot: &mut Option<Waker>, current: &Waker) -> bool {
    let initial = header.load(SeqCst);
    if initial & COMPLETE != 0 {
        return true;
    }
    if initial & REGISTERED != 0 {
        if slot.as_ref().unwrap().will_wake(current) {
            return false;
        }
        // Withdraw the old registration before touching either waker.
        let mut state = header.load(SeqCst);
        loop {
            assert_ne!(state & INTEREST, 0);
            if state & COMPLETE != 0 {
                return true;
            }
            assert_ne!(state & REGISTERED, 0);
            match header.compare_exchange(state, state & !REGISTERED, SeqCst, SeqCst) {
                Ok(_) => break,
                Err(actual) => state = actual,
            }
        }
    }
    let replacement = current.clone();
    assert_ne!(initial & INTEREST, 0);
    *slot = Some(replacement);
    let mut state = header.load(SeqCst);
    loop {
        assert_ne!(state & INTEREST, 0);
        assert_eq!(state & REGISTERED, 0);
        if state & COMPLETE != 0 {
            // Completion won while there was no published registration.
            *slot = None;
            return true;
        }
        match header.compare_exchange(state, state | REGISTERED, SeqCst, SeqCst) {
            Ok(_) => return false,
            Err(actual) => state = actual,
        }
    }
}
