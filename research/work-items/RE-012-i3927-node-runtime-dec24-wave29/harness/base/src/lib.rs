//! Upstream helper: the thread handle is made here, so the release of its result packet is an upstream call.
use std::{collections::BTreeMap, hint::black_box, thread::JoinHandle};

/// Result of the worker thread (stand-in, no layout claim).
pub struct Done(pub Option<Box<[u64; 4]>>, pub [u64; 6]);

#[inline(never)]
pub fn done() -> Done {
    Done(black_box(None), [0; 6])
}

#[inline(never)]
pub fn stop(h: JoinHandle<Done>) {
    black_box(h.join().is_ok());
}

#[inline(never)]
pub fn map() -> BTreeMap<String, String> {
    black_box(BTreeMap::new())
}
