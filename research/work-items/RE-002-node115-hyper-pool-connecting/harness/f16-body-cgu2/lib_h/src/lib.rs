#![forbid(unsafe_code)]
#![allow(dead_code, unused_imports, unused_variables)]

use bytes::Bytes;
use http::{Request, Response, StatusCode, Uri};
use http_body::{Empty, Full};
use hyper::client::HttpConnector;
use hyper::service::{make_service_fn, service_fn};
use hyper::{Body, Client, Server};
use hyper_tls::HttpsConnector;
use std::convert::Infallible;
use std::hint::black_box;
use std::net::SocketAddr;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;

#[inline(never)]
pub async fn ex_client_1(uri: Uri) {
    let mut http = HttpConnector::new();
    http.enforce_http(false);
    http.set_nodelay(true);
    http.set_keepalive(Some(Duration::from_secs(30)));
    http.set_connect_timeout(Some(Duration::from_secs(10)));
    let https = HttpsConnector::new_with_connector(http);
    let client: Client<HttpsConnector<HttpConnector>, Body> = Client::builder()
        .pool_idle_timeout(Duration::from_secs(30))
        .pool_max_idle_per_host(32)
        .http1_title_case_headers(true)
        .http1_preserve_header_case(true)
        .http2_adaptive_window(true)
        .http2_keep_alive_interval(Some(Duration::from_secs(10)))
        .http2_keep_alive_timeout(Duration::from_secs(5))
        .http2_keep_alive_while_idle(true)
        .retry_canceled_requests(true)
        .set_host(true)
        .build(https);
    let req = Request::builder().method("POST").uri(uri.clone()).header("content-type", "application/json").body(Body::from(black_box(b"{}".to_vec()))).unwrap();
    if let Ok(mut r) = client.request(req).await {
        let _ = black_box(hyper::upgrade::on(&mut r).await);
        let _ = black_box(hyper::body::to_bytes(r.into_body()).await);
    }
    let (mut sender, body) = Body::channel();
    let _ = sender.send_data(Bytes::from_static(b"chunk")).await;
    let req2 = Request::builder().method("PUT").uri(uri.clone()).body(body).unwrap();
    let _ = black_box(client.request(req2).await);
    let _ = black_box(client.get(uri).await);
}

#[inline(never)]
pub async fn ex_client_2(uri: Uri) {
    let c2: Client<HttpsConnector<HttpConnector>, Body> = Client::builder().http2_only(true).build(HttpsConnector::new());
    let _ = black_box(c2.get(uri.clone()).await);
    if false { let cf: Client<HttpsConnector<HttpConnector>, Body> = Client::builder().build(HttpsConnector::new());
    let _ = black_box(cf.request(Request::builder().uri(uri.clone()).body(Body::empty()).unwrap()).await); }
    if false { let ce: Client<HttpsConnector<HttpConnector>, Body> = Client::builder().build(HttpsConnector::new());
    let _ = black_box(ce.request(Request::builder().uri(uri.clone()).body(Body::empty()).unwrap()).await); }
    let p: Client<HttpConnector, Body> = Client::builder().http2_adaptive_window(true).build_http();
    let _ = black_box(p.get(uri.clone()).await);
    let p2: Client<HttpConnector, Body> = Client::builder().http2_only(true).build_http();
    let _ = black_box(p2.get(uri).await);
}

#[inline(never)]
pub async fn ex_server(addr: SocketAddr) {
    let ms1 = make_service_fn(|_c: &hyper::server::conn::AddrStream| async {
        Ok::<_, Infallible>(service_fn(|mut req: Request<Body>| async move {
            let _ = hyper::upgrade::on(&mut req).await;
            let b = hyper::body::to_bytes(req.into_body()).await.unwrap_or_default();
            Ok::<_, Infallible>(Response::new(Body::from(b)))
        }))
    });
    let _ = Server::bind(&addr)
        .http1_keepalive(true)
        .http1_half_close(true)
        .http2_adaptive_window(true)
        .http2_keep_alive_interval(Some(Duration::from_secs(10)))
        .http2_keep_alive_timeout(Duration::from_secs(5))
        .serve(ms1)
        .await;
    let ms2 = make_service_fn(|_c: &hyper::server::conn::AddrStream| async {
        Ok::<_, Infallible>(service_fn(|_r: Request<Body>| async {
            Ok::<_, Infallible>(Response::new(Full::new(Bytes::from_static(b"ok"))))
        }))
    });
    let _ = Server::bind(&addr).http2_only(true).serve(ms2).await;
    let ms3 = make_service_fn(|_c: &hyper::server::conn::AddrStream| async {
        Ok::<_, Infallible>(service_fn(|_r: Request<Body>| async {
            Ok::<_, Infallible>(Response::new(Body::empty()))
        }))
    });
    let _ = Server::bind(&addr).http1_only(true).serve(ms3).await;
}

#[inline(never)]
pub async fn ex_conn<T: AsyncRead + AsyncWrite + Unpin + Send + 'static>(io1: T, io2: T, io3: T, io4: T) {
    if let Ok((mut sr, conn)) = hyper::client::conn::Builder::new().http1_title_case_headers(true).handshake::<T, Body>(io1).await {
        let _ = tokio::spawn(async move { let _ = conn.await; });
        let _ = black_box(sr.send_request(Request::builder().uri("/").body(Body::empty()).unwrap()).await);
    }
    if let Ok((mut sr, conn)) = hyper::client::conn::Builder::new().http2_only(true).handshake::<T, Body>(io2).await {
        let _ = tokio::spawn(async move { let _ = conn.await; });
        let _ = black_box(sr.send_request(Request::builder().uri("/").body(Body::empty()).unwrap()).await);
    }
    let _ = hyper::server::conn::Http::new().http1_only(true).serve_connection(io3, service_fn(|_r: Request<Body>| async {
        Ok::<_, Infallible>(Response::new(Body::empty()))
    })).await;
    let _ = hyper::server::conn::Http::new().http2_only(true).serve_connection(io4, service_fn(|_r: Request<Body>| async {
        Ok::<_, Infallible>(Response::new(Body::empty()))
    })).await;
}

pub async fn exercise_all(s_uri: &str, s_addr: &str) {
    let uri: Uri = s_uri.parse().unwrap();
    let addr: SocketAddr = s_addr.parse().unwrap();
    ex_client_1(uri.clone()).await;
    ex_client_2(uri).await;
    ex_server(addr).await;
    if let (Ok(a), Ok(b), Ok(c), Ok(d)) = (TcpStream::connect(addr).await, TcpStream::connect(addr).await, TcpStream::connect(addr).await, TcpStream::connect(addr).await) {
        ex_conn(a, b, c, d).await;
    }
    if let (Ok(a), Ok(b), Ok(c), Ok(d), Ok(cx)) = (
        TcpStream::connect(addr).await, TcpStream::connect(addr).await,
        TcpStream::connect(addr).await, TcpStream::connect(addr).await,
        native_tls::TlsConnector::builder().build(),
    ) {
        let cx = tokio_native_tls::TlsConnector::from(cx);
        if let (Ok(a), Ok(b), Ok(c), Ok(d)) = (cx.connect("e", a).await, cx.connect("e", b).await, cx.connect("e", c).await, cx.connect("e", d).await) {
            ex_conn(a, b, c, d).await;
        }
    }
}
