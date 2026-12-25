#![forbid(unsafe_code)]
//! Uses both hyper copies and axum-core so that rustc emits the functions of the compared rows. Compiled, never run.
use std::{convert::Infallible, hint::black_box as bb, net::SocketAddr};

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

macro_rules! client { ($m:ident, $h:ident) => { mod $m {
    pub async fn get(uri: $h::Uri, h2: bool) -> usize {
        let c: $h::Client<$h::client::HttpConnector, $h::Body> = $h::Client::builder().http2_only(h2).build_http();
        match c.get(uri).await { Ok(r) => $h::body::to_bytes(r.into_body()).await.map(|b| b.len()).unwrap_or(0), Err(_) => 0 }
    }
} } }
client!(client, hyper);
client!(fork, hyper_fork);

mod server {
    use super::*;
    use hyper::{Body, Request, Response, Server, service::{make_service_fn, service_fn}};
    pub async fn serve(a: SocketAddr, h2: bool) {
        let mk = make_service_fn(|_| async { Ok::<_, Infallible>(service_fn(|_: Request<Body>| async { Ok::<_, Infallible>(Response::new(Body::from("ok"))) })) });
        let _ = Server::bind(&a).http2_only(h2).serve(mk).await;
    }
    pub fn limited(r: Request<Body>) -> bool { axum_core::RequestExt::into_limited_body(r).is_ok() }
}

fn main() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let h2 = bb(false);
    match bb(std::env::args().count()) {
        5 => rt.block_on(server::serve(bb("127.0.0.1:1").parse().unwrap(), h2)),
        6 => { bb(rt.block_on(client::get(bb("http://127.0.0.1:1/").parse().unwrap(), h2))); }
        7 => { bb(rt.block_on(fork::get(bb("http://127.0.0.1:1/").parse().unwrap(), h2))); }
        8 => { bb(server::limited(hyper::Request::new(hyper::Body::empty()))); }
        _ => {}
    }
}
