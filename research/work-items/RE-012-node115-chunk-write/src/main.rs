//! Keep concrete frame, client and queue write futures. Never poll them.
use net_utils::tcp::{
    asynchronous::Stream,
    client::{Client, Outbound},
};
use std::{
    future::Future,
    hint::black_box,
    time::{Duration, Instant},
};

#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

type Roots = (*const (), *const ());

fn roots<F: Future>(_: &F) -> Roots {
    (
        F::poll as *const (),
        std::ptr::drop_in_place::<F> as *const (),
    )
}

fn frame(stream: &mut Stream, bytes: &[u8], wait: Option<Duration>) -> Roots {
    roots(&stream.write_frame(bytes, wait))
}

fn write(client: &mut Client, bytes: &[u8], seconds: f64) -> Roots {
    roots(&client.write(bytes, seconds))
}

fn queue(worker: &mut Outbound, time: Instant, bytes: &[u8]) -> Roots {
    roots(&worker.send(time, bytes))
}

fn main() {
    black_box([frame as *const (), write as *const (), queue as *const ()]);
}
