#![forbid(unsafe_code)]
use axum::{Router, Extension, extract::ConnectInfo};
use std::{hint::black_box, net::SocketAddr};
use hyper::server::conn::{AddrStream, Http};
use tower::Layer;
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[inline(never)]
pub fn with_info(stream: AddrStream, router: Router, address: SocketAddr) {
 let svc = Extension(ConnectInfo(address)).layer(router);
 drop(black_box(Http::new().serve_connection(stream,svc)));
}
#[inline(never)]
pub fn plain(stream: AddrStream, router: Router) {
 drop(black_box(Http::new().serve_connection(stream,router)));
}
