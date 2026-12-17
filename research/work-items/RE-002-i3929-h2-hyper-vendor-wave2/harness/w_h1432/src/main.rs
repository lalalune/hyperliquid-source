#![forbid(unsafe_code)]
#![allow(dead_code, unused_imports, unused_variables)]

use hyper::client::HttpConnector;
use hyper::service::{make_service_fn, service_fn};
use hyper::{Body, Client, Request, Response, Server, Uri};
use hyper_tls::HttpsConnector;
use std::convert::Infallible;
use std::hint::black_box;
use std::net::SocketAddr;
use std::time::Duration;
use tikv_jemallocator::Jemalloc;

#[global_allocator]
static GLOBAL: Jemalloc = Jemalloc;

#[inline(never)]
async fn ex_c(uri: Uri) {
    let client: Client<HttpsConnector<HttpConnector>, Body> = Client::builder()
        .pool_idle_timeout(Duration::from_secs(30))
        .http2_adaptive_window(true)
        .http2_keep_alive_interval(Some(Duration::from_secs(10)))
        .http2_keep_alive_timeout(Duration::from_secs(5))
        .http2_keep_alive_while_idle(true)
        .build(HttpsConnector::new());
    let req = Request::builder().method("POST").uri(uri.clone()).header("content-type", "application/json").body(Body::from(black_box(b"{}".to_vec()))).unwrap();
    if let Ok(r) = client.request(req).await {
        let _ = black_box(hyper::body::to_bytes(r.into_body()).await);
    }
    let _ = black_box(client.get(uri.clone()).await);
    let c2: Client<HttpsConnector<HttpConnector>, Body> = Client::builder().http2_only(true).build(HttpsConnector::new());
    let _ = black_box(c2.get(uri.clone()).await);
    let p: Client<HttpConnector, Body> = Client::builder().build_http();
    let _ = black_box(p.get(uri).await);
}

#[inline(never)]
async fn ex_s(addr: SocketAddr) {
    let ms = make_service_fn(|_c: &hyper::server::conn::AddrStream| async {
        Ok::<_, Infallible>(service_fn(|req: Request<Body>| async move {
            let b = hyper::body::to_bytes(req.into_body()).await.unwrap_or_default();
            Ok::<_, Infallible>(Response::new(Body::from(b)))
        }))
    });
    let _ = Server::bind(&addr).http2_adaptive_window(true).serve(ms).await;
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 99 { return; }
    let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build().unwrap();
    let uri: Uri = args[1].parse().unwrap();
    let addr: SocketAddr = args[2].parse().unwrap();
    rt.block_on(async move { ex_c(uri).await; ex_s(addr).await; });
}
