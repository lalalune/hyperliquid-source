//! Keep the derived Debug of TcpGreeting, by value and behind one reference.
#![forbid(unsafe_code)]
use core::{fmt::Debug, hint::black_box};
use net_utils::gossip::TcpGreeting;

#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    black_box([<TcpGreeting as Debug>::fmt as *const (), <&TcpGreeting as Debug>::fmt as *const ()]);
}
