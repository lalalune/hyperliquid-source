#[path = "atomic_waker.rs"] mod atomic_waker;
use atomic_waker::AtomicWaker;
use std::sync::{Arc, atomic::{AtomicUsize, Ordering}};
use std::task::Context;

pub struct Watch {
    word: AtomicUsize,
    ready: AtomicWaker,
}

#[no_mangle]
pub fn read_watch(shared: &Arc<Watch>, cx: &Context<'_>) -> usize {
    shared.ready.register(cx.waker());
    shared.word.load(Ordering::Acquire)
}

#[no_mangle]
pub fn finish(slot: &mut Option<Arc<Ping>>) {
    let Some(shared) = slot.as_ref() else { return };
    shared.word.store(4, Ordering::Release);
    shared.ready.wake();
    *slot = None;
}

#[repr(C)]
pub struct Ping {
    word: AtomicUsize,
    other: [usize; 3],
    ready: AtomicWaker,
}
