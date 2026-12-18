//! Compile-only roots for the channel used by the frame listener.
#![allow(dead_code)]
#[path = "../../../src/net-utils/src/channel.rs"]
mod channel;

use channel::Sender;
use std::hint::black_box;

#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    black_box(channel::unbounded::<Vec<u8>> as *const ());
    black_box(std::ptr::drop_in_place::<Sender<Vec<u8>>> as *const ());
    black_box(Sender::<Vec<u8>>::send_status as *const ());
}
