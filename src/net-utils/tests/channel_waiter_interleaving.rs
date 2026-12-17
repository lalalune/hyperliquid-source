//! RE-012 #3911, node #115: the waiter-replacement interleaving in which a
//! send runs while the receiving task's new waker is cloned. Row
//! receive/send_in_new_clone of research/work-items/
//! RE-012-node115-peer-waiter-validation interprets the #115 bytes: the send
//! (0x2cee110) finds the registration state REGISTERING, only sets WAKING at
//! 0x2cee1a7 and wakes nobody, so the release CAS at 0x5ce91fb fails. The
//! register path then wakes the displaced waker (0x5ce924e) before the new
//! clone (0x5ce925b), and the repoll at 0x2ced7d3 takes the frame. The
//! displaced waker is woken, not dropped by the register path. The library
//! forbids unsafe code; this test needs a hand-built waker vtable to act
//! inside the clone, so it lives here. No network.
#![cfg(feature = "channels")]

use std::future::Future;
use std::pin::pin;
use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, RawWaker, RawWakerVTable, Wake, Waker};

use net_utils::channel::{Sender, unbounded};

static LOG: Mutex<Vec<&'static str>> = Mutex::new(Vec::new());
static TX: Mutex<Option<Sender<Arc<Vec<u8>>>>> = Mutex::new(None);
static ARMED: AtomicBool = AtomicBool::new(false);

fn log(event: &'static str) {
    LOG.lock().unwrap().push(event);
}

unsafe fn new_clone(_: *const ()) -> RawWaker {
    log("new.clone");
    if ARMED.swap(false, SeqCst) {
        assert!(TX.lock().unwrap().as_ref().unwrap().send(Arc::new(vec![7])));
    }
    RawWaker::new(std::ptr::null(), &CLONE)
}

unsafe fn new_wake(_: *const ()) {
    log("new.wake");
}

unsafe fn new_drop(_: *const ()) {}

unsafe fn clone_clone(_: *const ()) -> RawWaker {
    log("clone.clone");
    RawWaker::new(std::ptr::null(), &CLONE)
}

unsafe fn clone_wake(_: *const ()) {
    log("clone.wake");
}

unsafe fn clone_wake_by_ref(_: *const ()) {
    log("clone.wake_by_ref");
}

unsafe fn clone_drop(_: *const ()) {
    log("clone.drop");
}

static NEW: RawWakerVTable = RawWakerVTable::new(new_clone, new_wake, new_wake, new_drop);
static CLONE: RawWakerVTable =
    RawWakerVTable::new(clone_clone, clone_wake, clone_wake_by_ref, clone_drop);

struct Old;

impl Wake for Old {
    fn wake(self: Arc<Self>) {
        log("old.wake");
    }
}

impl Drop for Old {
    fn drop(&mut self) {
        log("old.drop");
    }
}

#[test]
fn send_during_replacement_clone_wakes_displaced_then_new_waker() {
    let (tx, mut rx) = unbounded();
    *TX.lock().unwrap() = Some(tx);
    {
        // The cancelled poll leaves a clone of the old waker registered.
        let old = Waker::from(Arc::new(Old));
        let mut cancelled = pin!(rx.recv());
        assert_eq!(
            cancelled.as_mut().poll(&mut Context::from_waker(&old)),
            Poll::Pending
        );
    }
    assert!(LOG.lock().unwrap().is_empty());

    ARMED.store(true, SeqCst);
    // SAFETY: every vtable function ignores the null data pointer.
    let new = unsafe { Waker::from_raw(RawWaker::new(std::ptr::null(), &NEW)) };
    let mut cx = Context::from_waker(&new);
    assert_eq!(
        pin!(rx.recv()).poll(&mut cx),
        Poll::Ready(Some(Arc::new(vec![7])))
    );
    // "old.drop" is the old waker's own consuming wake releasing its last
    // reference; the register path calls wake (+8), never drop (+0x18), on it.
    assert_eq!(
        *LOG.lock().unwrap(),
        ["new.clone", "old.wake", "old.drop", "clone.wake"]
    );
    assert_eq!(rx.pending(), 0);
    // The slot is empty after the failed release, so closing wakes nobody.
    drop(TX.lock().unwrap().take());
    assert_eq!(LOG.lock().unwrap().len(), 4);
    assert_eq!(pin!(rx.recv()).poll(&mut cx), Poll::Ready(None));
}
