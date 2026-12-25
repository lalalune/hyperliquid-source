#![forbid(unsafe_code)]
//! HTTP/1 and HTTP/2 clients and a server over the node's hyper fork. Nothing here is meant to run.
use hyper::client::{Client, HttpConnector};
use hyper::service::{make_service_fn, service_fn};
use hyper::{Body, Request, Response, Server};
use std::{convert::Infallible, hint::black_box as bb};

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

async fn plain(uri: hyper::Uri, h2: bool) -> usize {
    let c: Client<HttpConnector, Body> = Client::builder().http2_only(h2).build_http();
    match c.get(uri).await {
        Ok(r) => hyper::body::to_bytes(r.into_body()).await.map(|b| b.len()).unwrap_or(0),
        Err(_) => 0,
    }
}

async fn tls(uri: hyper::Uri, body: Vec<u8>) -> usize {
    let c: Client<_, Body> = Client::builder().build(hyper_tls::HttpsConnector::new());
    match c.request(Request::post(uri).body(Body::from(body)).unwrap()).await {
        Ok(r) => hyper::body::to_bytes(r.into_body()).await.map(|b| b.len()).unwrap_or(0),
        Err(_) => 0,
    }
}

async fn serve(addr: std::net::SocketAddr) {
    let mk = make_service_fn(|_| async {
        Ok::<_, Infallible>(service_fn(|_: Request<Body>| async { Ok::<_, Infallible>(Response::new(Body::from("ok"))) }))
    });
    let _ = Server::bind(&addr).serve(mk).await;
}

fn main() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let uri = || bb("http://127.0.0.1:1/").parse().unwrap();
    match bb(std::env::args().count()) {
        5 => rt.block_on(serve(bb("127.0.0.1:1").parse().unwrap())),
        6 => println!("{}", rt.block_on(plain(uri(), bb(true)))),
        7 => println!("{}", rt.block_on(tls(uri(), vec![1]))),
        _ => {}
    }
}
