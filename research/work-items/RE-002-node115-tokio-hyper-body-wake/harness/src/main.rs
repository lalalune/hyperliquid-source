//! RE-002 #3929. Retain typed Hyper Body and channel cleanup functions.
#![forbid(unsafe_code)]
use std::{hint::black_box, ptr::drop_in_place};

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn retain<T>() {
    black_box(drop_in_place::<T> as unsafe fn(*mut T));
}

fn main() {
    retain::<hyper::Body>();
    retain::<h2::RecvStream>();
    retain::<futures_channel::oneshot::Receiver<hyper::HeaderMap>>();
}
