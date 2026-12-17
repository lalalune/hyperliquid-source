//! Keep the RPC response poll and destructor in the static link.
use net_utils::tcp::client::Client;
use std::{future::Future, hint::black_box};

#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

type Roots = (*const (), *const ());

fn roots<F: Future>(_: &F) -> Roots {
    (
        F::poll as *const (),
        std::ptr::drop_in_place::<F> as *const (),
    )
}

#[inline(never)]
fn alert(message: std::fmt::Arguments<'_>) {
    black_box(message);
}

fn frame(
    stream: &mut net_utils::tcp::asynchronous::Stream,
    timed: bool,
    desc: &str,
    limit: u64,
) -> Roots {
    roots(&stream.read_bytes(timed, desc, limit, alert))
}

fn response(client: &mut Client, limit: u64, seconds: f64) -> Roots {
    roots(
        &client.read_response_with_alert(limit, seconds, alert, |data, limit, mode, desc| {
            Ok((data.len(), limit, mode, desc.len()))
        }),
    )
}

fn main() {
    black_box([frame as *const (), response as *const ()]);
}
