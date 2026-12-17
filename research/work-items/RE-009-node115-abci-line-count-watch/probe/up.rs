//! Other users of the shared path and of a thread that never returns.
use parking_lot::Mutex;
use std::{hint::black_box, sync::Arc, thread};
#[inline(never)]
pub fn user(p: &Arc<Mutex<String>>) -> Arc<Mutex<String>> {
    p.lock().push('a');
    p.clone()
}
#[inline(never)]
pub fn user2(p: Arc<Mutex<String>>) {
    drop(p)
}
#[inline(never)]
pub fn other_forever(n: u64) {
    thread::spawn(move || -> ! {
        loop {
            black_box(n);
        }
    });
}
