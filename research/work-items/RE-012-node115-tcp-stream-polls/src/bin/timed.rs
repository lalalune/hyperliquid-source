use anyhow::Result;
use net_utils::tcp::asynchronous::Stream;
use std::{
    pin::pin,
    task::{Context, Poll},
    time::Duration,
};
use tokio::time::{error::Elapsed, timeout};

fn timed(
    stream: &mut Stream,
    bytes: &mut [u8],
    wait: Duration,
    cx: &mut Context<'_>,
) -> Poll<Result<Result<usize>, Elapsed>> {
    tcp_polls_115::drive(pin!(timeout(wait, stream.read_exact(bytes))), cx)
}

#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    std::hint::black_box(timed as *const ());
}
