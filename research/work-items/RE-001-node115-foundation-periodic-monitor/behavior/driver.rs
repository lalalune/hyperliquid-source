//! Offline driver for the unmodified production and scheduled modules.
#![allow(dead_code)]
#[path = "../../../../src/node115-base/src/production.rs"]
mod production;
#[path = "../../../../src/node115-base/src/scheduled.rs"]
mod scheduled;

use std::cell::RefCell;
use std::collections::VecDeque;
use std::future::Future;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::pin::Pin;
use std::sync::mpsc::{Sender, channel};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

thread_local! {
    static EVENTS: RefCell<Vec<String>> = RefCell::default();
    static SCRIPT: RefCell<VecDeque<char>> = RefCell::default();
}

fn event(name: &str) {
    EVENTS.with_borrow_mut(|v| v.push(name.into()));
}

// Only the separate EAGAIN executable links this stand-in. No thread starts there.
#[cfg(spawn_failure)]
#[unsafe(no_mangle)]
pub extern "C" fn __wrap_pthread_create(
    _: *mut usize,
    _: *const std::ffi::c_void,
    _: extern "C" fn(*mut std::ffi::c_void) -> *mut std::ffi::c_void,
    _: *mut std::ffi::c_void,
) -> i32 {
    11
}

struct Check(Sender<()>);

impl Clone for Check {
    fn clone(&self) -> Self {
        event("spawn");
        Self(self.0.clone())
    }
}

impl Check {
    fn complete(&self) {
        self.0.send(()).unwrap();
    }
}

struct Timer(bool);

impl Future for Timer {
    type Output = ();

    fn poll(mut self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<()> {
        event("poll");
        match SCRIPT.with_borrow_mut(|q| q.pop_front()).unwrap() {
            'P' => Poll::Pending,
            'R' => Poll::Ready(()),
            'D' => {
                self.0 = true;
                Poll::Ready(())
            }
            'X' => panic!("timer poll"),
            _ => unreachable!(),
        }
    }
}

impl Drop for Timer {
    fn drop(&mut self) {
        event("drop");
        assert!(!self.0, "timer release");
    }
}

fn timer(duration: Duration) -> Timer {
    event(&format!("wait{}", duration.as_secs()));
    assert_eq!(duration.subsec_nanos(), 0);
    if SCRIPT.with_borrow(|q| q.front() == Some(&'C')) {
        SCRIPT.with_borrow_mut(|q| q.pop_front());
        panic!("timer construction");
    }
    Timer(false)
}

fn exercise(script: &str) {
    assert_eq!(script == "S", cfg!(spawn_failure));
    SCRIPT.with_borrow_mut(|q| *q = script.chars().filter(|c| *c != '-').collect());
    let (tx, rx) = channel();
    let worker = Check(tx);
    let mut task = Box::pin(production::periodic(move || worker.complete(), timer));
    let mut cx = Context::from_waker(Waker::noop());
    while SCRIPT.with_borrow(|q| !q.is_empty()) {
        match catch_unwind(AssertUnwindSafe(|| task.as_mut().poll(&mut cx))) {
            Ok(Poll::Pending) => event("pending"),
            Ok(Poll::Ready(())) => panic!("periodic returned Ready"),
            Err(payload) => {
                if cfg!(spawn_failure) {
                    let text = payload.downcast_ref::<String>().unwrap();
                    assert!(text.contains("failed to spawn thread") && text.contains("code: 11"));
                    assert_eq!(SCRIPT.with_borrow_mut(|q| q.pop_front()), Some('S'));
                }
                event("panic");
                let result = catch_unwind(AssertUnwindSafe(|| task.as_mut().poll(&mut cx)));
                assert!(result.is_err());
                event("guard");
                break;
            }
        }
    }
    assert!(SCRIPT.with_borrow(|q| q.is_empty()));
    event("cancel");
    drop(task);
    let trace = EVENTS.with_borrow_mut(std::mem::take);
    // Cloning the worker is synchronous. Delivery order from detached
    // workers is unconstrained. Check their total after the final drop.
    let mut done = 0;
    loop {
        match rx.recv_timeout(Duration::from_secs(5)) {
            Ok(()) => done += 1,
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
            Err(_) => panic!("worker did not finish"),
        }
    }
    assert_eq!(
        done,
        if cfg!(spawn_failure) {
            0
        } else {
            trace.iter().filter(|s| *s == "spawn").count()
        }
    );
    println!("{script} {}", trace.join(","));
}

fn main() {
    std::panic::set_hook(Box::new(|_| {}));
    for script in std::env::args().skip(1) {
        exercise(&script);
    }
}
