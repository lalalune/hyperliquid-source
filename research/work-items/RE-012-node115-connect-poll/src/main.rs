//! Retain the TcpClient connect poll (node #115 0x5ab2680) and its cancellation
//! paths. No future is polled. `other` is a second anyhow format caller so
//! LLVM keeps anyhow::__private::format_err generic over its template, as
//! in the node, where it has many callers (0x5aa9050 takes template and args).
use net_utils::tcp::{
    asynchronous::Stream,
    client::{Client, Outbound},
};
use std::{future::Future, hint::black_box, net::SocketAddr, time::Instant};

#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

type Roots = (*const (), *const ());

fn roots<F: Future>(_: &F) -> Roots {
    (
        F::poll as *const (),
        std::ptr::drop_in_place::<F> as *const (),
    )
}

fn dial(address: SocketAddr) -> Roots {
    roots(&peer(address))
}

fn connect(client: &mut Client, seconds: f64) -> Roots {
    roots(&client.connect(seconds))
}

fn write(client: &mut Client, bytes: &[u8], seconds: f64) -> Roots {
    roots(&client.write(bytes, seconds))
}

fn queue(worker: &mut Outbound, time: Instant, bytes: &[u8]) -> Roots {
    roots(&worker.send(time, bytes))
}

fn other(value: u64) -> anyhow::Error {
    anyhow::anyhow!("driver {value}")
}

fn main() {
    black_box(other as *const ());
    black_box([
        dial as *const (),
        bridge as *const (),
        connect as *const (),
        write as *const (),
        queue as *const (),
    ]);
    // The connector passes borrowed I/O errors to 0x5a4b8f0 and
    // releases socket and stream state during cancellation.
    black_box(std::ptr::drop_in_place::<std::io::Error> as *const ());
    black_box(std::ptr::drop_in_place::<Stream> as *const ());
    black_box(std::ptr::drop_in_place::<Option<Stream>> as *const ());
}

async fn peer(address: SocketAddr) -> Option<SocketAddr> {
    Stream::connect(address).await.ok()?.peer_addr().ok()
}

async fn relay(address: SocketAddr, next: SocketAddr) -> Option<SocketAddr> {
    let left = Stream::connect(address).await.ok()?;
    let right = Stream::connect(next).await.ok()?;
    right.peer_addr().ok().or_else(|| left.peer_addr().ok())
}

fn bridge(address: SocketAddr) -> Roots {
    roots(&relay(address, address))
}
