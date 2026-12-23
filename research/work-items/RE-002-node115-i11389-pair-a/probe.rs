use axum::{extract::ConnectInfo, middleware::AddExtension, Router};
use hyper::server::conn::{AddrStream, Http};
use std::{future::Future, hint::black_box, net::SocketAddr, pin::Pin};

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

type Peer = AddExtension<Router, ConnectInfo<SocketAddr>>;

fn connection(io: AddrStream, service: Peer) -> Pin<Box<dyn Future<Output = hyper::Result<()>>>> {
    Box::pin(Http::new().serve_connection(io, service).with_upgrades())
}

fn main() {
    black_box(connection as fn(_, _) -> _);
}
