use anyhow::Result;
use net_utils::tcp::asynchronous::Stream;
use std::{
    pin::pin,
    task::{Context, Poll},
};

fn header(stream: &mut Stream, cx: &mut Context<'_>) -> Poll<Result<(u32, u8)>> {
    tcp_polls_115::drive(pin!(stream.read_header()), cx)
}

#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    std::hint::black_box(header as *const ());
}
