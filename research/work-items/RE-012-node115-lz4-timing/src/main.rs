//! Keep both stream codecs in the object files. These futures are never polled.
use net_utils::tcp::asynchronous::Stream;
use std::{future::Future, hint::black_box};

#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn poll<F: Future>(_: F) -> *const () {
    F::poll as *const ()
}

fn write(stream: &mut Stream, bytes: &[u8]) -> *const () {
    poll(stream.write_frame(bytes, None))
}

fn read(stream: &mut Stream, limit: u64) -> *const () {
    poll(stream.read_frame(limit, true))
}

fn main() {
    black_box([write as *const (), read as *const ()]);
}
