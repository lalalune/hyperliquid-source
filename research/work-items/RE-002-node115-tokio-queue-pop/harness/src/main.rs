//! RE-002 #3929. Retain the bounded, unbounded and Hyper error cleanup paths.
#![forbid(unsafe_code)]
use bytes::Bytes;
use futures_channel::mpsc::{Receiver, UnboundedReceiver};
use std::{hint::black_box, ptr::drop_in_place};
type Message = Result<Bytes, hyper::Error>;

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn retain<T>() {
    black_box(drop_in_place::<T> as unsafe fn(*mut T));
}

fn main() {
    retain::<Receiver<Message>>();
    retain::<UnboundedReceiver<Message>>();
    retain::<hyper::Body>();
    retain::<Message>();
    retain::<hyper::Error>();
    black_box(Receiver::<Message>::try_recv as fn(&mut Receiver<Message>) -> _);
    black_box(UnboundedReceiver::<Message>::try_recv as fn(&mut UnboundedReceiver<Message>) -> _);
}
