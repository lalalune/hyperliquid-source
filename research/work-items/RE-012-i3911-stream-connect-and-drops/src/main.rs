//! Retain Stream::connect (with outlined tokio::net::TcpStream::connect_mio)
//! and first-party Stream/Traffic/Compression drop_in_place paths.
//! No future is polled and no socket is opened.

use net_utils::tcp::asynchronous::Stream;
use std::{future::Future, hint::black_box, net::SocketAddr};

#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

type Roots = (*const (), *const ());

fn roots<F: Future>(_: &F) -> Roots {
    (
        F::poll as *const (),
        std::ptr::drop_in_place::<F> as *const (),
    )
}

async fn peer(address: SocketAddr) -> Option<SocketAddr> {
    Stream::connect(address).await.ok()?.peer_addr().ok()
}

async fn relay(address: SocketAddr, next: SocketAddr) -> Option<SocketAddr> {
    let left = Stream::connect(address).await.ok()?;
    let right = Stream::connect(next).await.ok()?;
    right.peer_addr().ok().or_else(|| left.peer_addr().ok())
}

async fn via_socket(
    sock: tokio::net::TcpSocket,
    address: SocketAddr,
) -> std::io::Result<tokio::net::TcpStream> {
    sock.connect(address).await
}

fn dial(address: SocketAddr) -> Roots {
    roots(&peer(address))
}

fn bridge(address: SocketAddr) -> Roots {
    roots(&relay(address, address))
}

fn dial_sock(sock: tokio::net::TcpSocket, address: SocketAddr) -> Roots {
    roots(&via_socket(sock, address))
}

fn main() {
    black_box([
        dial as *const (),
        bridge as *const (),
        dial_sock as *const (),
    ]);
    black_box(std::ptr::drop_in_place::<std::io::Error> as *const ());
    black_box(std::ptr::drop_in_place::<Stream> as *const ());
    black_box(std::ptr::drop_in_place::<Option<Stream>> as *const ());
}
