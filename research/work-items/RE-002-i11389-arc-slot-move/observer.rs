// SPDX-License-Identifier: MIT
//! Single-threaded test hooks inside a temporary Tokio copy.
use std::cell::RefCell;
use std::collections::VecDeque;

type Stop = (u8, Box<dyn FnOnce()>);
thread_local! {
    static STOPS: RefCell<VecDeque<Stop>> = RefCell::new(VecDeque::new());
    static EVENTS: RefCell<Vec<String>> = const { RefCell::new(Vec::new()) };
}

/// Pause at the next matching boundary and call a nested sender.
pub fn schedule(site: u8, callback: impl FnOnce() + 'static) {
    STOPS.with(|list| list.borrow_mut().push_back((site, Box::new(callback))));
}

/// Read the log after all posts. A missed scheduling point is a failure.
pub fn take() -> String {
    STOPS.with(|list| assert!(list.borrow().is_empty()));
    EVENTS.with(|events| std::mem::take(&mut *events.borrow_mut()).join(" "))
}

pub(super) fn event(value: String) {
    EVENTS.with(|events| events.borrow_mut().push(value));
}

pub(super) fn stop(site: u8) {
    let next = STOPS.with(|list| {
        let mut list = list.borrow_mut();
        if matches!(list.front(), Some((kind, _)) if *kind == site) {
            list.pop_front()
        } else {
            None
        }
    });
    // End the RefCell borrow before a nested sender reaches its own stop.
    if let Some((_, invoke)) = next {
        invoke();
    }
}
