#![forbid(unsafe_code)]
#![allow(dead_code, unused_imports, unused_variables)]

use axum::body::{Body as AxumBody, BoxBody};
use axum::extract::{Json, Query, State};
use axum::response::IntoResponse;
use axum::routing::{get, post};
use axum::Router;
use bytes::Bytes;
use hyper::client::HttpConnector;
use hyper::service::{make_service_fn, service_fn};
use hyper::{Body, Client, Request, Response, Server, StatusCode, Uri};
use hyper_tls::{HttpsConnector, MaybeHttpsStream};
use std::collections::HashMap;
use std::convert::Infallible;
use std::hint::black_box;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tikv_jemallocator::Jemalloc;
use tokio::net::TcpStream;

#[global_allocator]
static GLOBAL: Jemalloc = Jemalloc;

#[inline(never)]
async fn ex_hyper_tls_client(uri: Uri) {
    let https = HttpsConnector::new();
    let client: Client<HttpsConnector<HttpConnector>, Body> = Client::builder()
        .pool_idle_timeout(Duration::from_secs(30))
        .http2_adaptive_window(true)
        .http2_keep_alive_interval(Some(Duration::from_secs(10)))
        .http2_keep_alive_timeout(Duration::from_secs(5))
        .http2_keep_alive_while_idle(true)
        .build(https);
    let req = Request::builder()
        .method("POST")
        .uri(uri.clone())
        .header("content-type", "application/json")
        .body(Body::from(black_box(b"{}".to_vec())))
        .unwrap();
    let resp = client.request(req).await;
    if let Ok(r) = resp {
        let _ = black_box(hyper::body::to_bytes(r.into_body()).await);
    }
    let _ = black_box(client.get(uri.clone()).await);

    // HTTP/2-only HTTPS client
    let https2 = HttpsConnector::new();
    let c2: Client<HttpsConnector<HttpConnector>, Body> = Client::builder()
        .http2_only(true)
        .build(https2);
    let _ = black_box(c2.get(uri.clone()).await);

    // Plain HTTP client (HTTP/1 + HTTP/2)
    let plain: Client<HttpConnector, Body> = Client::builder()
        .http2_adaptive_window(true)
        .build_http();
    let _ = black_box(plain.get(uri.clone()).await);
    let plain2: Client<HttpConnector, Body> = Client::builder()
        .http2_only(true)
        .build_http();
    let _ = black_box(plain2.get(uri).await);
}

#[inline(never)]
async fn ex_hyper_server(addr: SocketAddr) {
    let make_svc = make_service_fn(|_conn: &hyper::server::conn::AddrStream| async {
        Ok::<_, Infallible>(service_fn(|req: Request<Body>| async move {
            let b = hyper::body::to_bytes(req.into_body()).await.unwrap_or_default();
            Ok::<_, Infallible>(Response::new(Body::from(b)))
        }))
    });
    let _ = Server::bind(&addr)
        .http1_keepalive(true)
        .http2_adaptive_window(true)
        .http2_keep_alive_interval(Some(Duration::from_secs(10)))
        .http2_keep_alive_timeout(Duration::from_secs(5))
        .serve(make_svc)
        .await;

    let make_svc2 = make_service_fn(|_conn: &hyper::server::conn::AddrStream| async {
        Ok::<_, Infallible>(service_fn(|_req: Request<Body>| async {
            Ok::<_, Infallible>(Response::new(Body::empty()))
        }))
    });
    let _ = Server::bind(&addr).http2_only(true).serve(make_svc2).await;

    // Axum 0.6 server with http1 + http2 + BoxBody
    let app = Router::new()
        .route("/info", post(|Json(v): Json<serde_json::Value>| async move { Json(v) }))
        .route("/health", get(|Query(q): Query<HashMap<String, String>>| async move { format!("{:?}", q) }));
    let _ = axum::Server::bind(&addr).serve(app.into_make_service()).await;
}

#[inline(never)]
async fn ex_h2_direct(addr: SocketAddr) {
    if let Ok(tcp) = TcpStream::connect(addr).await {
        if let Ok((send_req, conn)) = h2::client::Builder::new()
            .initial_window_size(1 << 20)
            .initial_connection_window_size(1 << 21)
            .max_frame_size(16384)
            .enable_push(false)
            .handshake::<TcpStream, Bytes>(tcp)
            .await
        {
            let _ = tokio::spawn(async move { let _ = conn.await; });
            if let Ok(mut ready) = send_req.ready().await {
                let req = http::Request::builder().method("POST").uri("https://example.com/").body(()).unwrap();
                if let Ok((resp_fut, mut send_stream)) = ready.send_request(req, false) {
                    send_stream.reserve_capacity(1024);
                    let _ = send_stream.send_data(Bytes::from_static(b"hello"), false);
                    let mut trailers = http::HeaderMap::new();
                    trailers.insert("x-t", http::HeaderValue::from_static("1"));
                    let _ = send_stream.send_trailers(trailers);
                    send_stream.send_reset(h2::Reason::CANCEL);
                    if let Ok(resp) = resp_fut.await {
                        let mut body = resp.into_body();
                        while let Some(Ok(chunk)) = body.data().await {
                            let _ = body.flow_control().release_capacity(chunk.len());
                        }
                        let _ = black_box(body.trailers().await);
                    }
                }
            }
        }
    }

    if let Ok(tcp) = TcpStream::connect(addr).await {
        if let Ok(mut conn) = h2::server::Builder::new()
            .initial_window_size(1 << 20)
            .max_concurrent_streams(256)
            .handshake::<TcpStream, Bytes>(tcp)
            .await
        {
            if let Some(mut pp) = conn.ping_pong() {
                let _ = pp.send_ping(h2::Ping::opaque());
                let _ = pp.ping(h2::Ping::opaque()).await;
            }
            while let Some(Ok((req, mut respond))) = conn.accept().await {
                let mut body = req.into_body();
                while let Some(Ok(chunk)) = body.data().await {
                    let _ = body.flow_control().release_capacity(chunk.len());
                }
                let resp = http::Response::builder().status(StatusCode::OK).body(()).unwrap();
                if let Ok(mut s) = respond.send_response(resp, false) {
                    let _ = s.send_data(Bytes::from_static(b"ok"), true);
                }
            }
        }
    }

    // Direct tokio-native-tls handshake + hyper::client::conn + h2 over TlsStream<TcpStream>
    if let (Ok(tcp), Ok(cx)) = (TcpStream::connect(addr).await, native_tls::TlsConnector::builder().build()) {
        let cx = tokio_native_tls::TlsConnector::from(cx);
        if let Ok(tls) = cx.connect("example.com", tcp).await {
            if let Ok((mut sr, conn)) = hyper::client::conn::Builder::new()
                .http2_only(true)
                .handshake::<_, Body>(tls)
                .await
            {
                let _ = tokio::spawn(async move { let _ = conn.await; });
                let req = Request::builder().uri("/").body(Body::empty()).unwrap();
                let _ = black_box(sr.send_request(req).await);
            }
        }
    }
    if let (Ok(tcp), Ok(cx)) = (TcpStream::connect(addr).await, native_tls::TlsConnector::builder().build()) {
        let cx = tokio_native_tls::TlsConnector::from(cx);
        if let Ok(tls) = cx.connect("example.com", tcp).await {
            if let Ok((mut sr, conn)) = hyper::client::conn::Builder::new()
                .handshake::<_, Body>(tls)
                .await
            {
                let _ = tokio::spawn(async move { let _ = conn.await; });
                let req = Request::builder().uri("/").body(Body::empty()).unwrap();
                let _ = black_box(sr.send_request(req).await);
            }
        }
    }
    if let (Ok(tcp), Ok(cx)) = (TcpStream::connect(addr).await, native_tls::TlsConnector::builder().build()) {
        let cx = tokio_native_tls::TlsConnector::from(cx);
        if let Ok(tls) = cx.connect("example.com", tcp).await {
            let _ = hyper::server::conn::Http::new()
                .http2_only(true)
                .serve_connection(tls, service_fn(|_r: Request<Body>| async {
                    Ok::<_, Infallible>(Response::new(Body::empty()))
                }))
                .await;
        }
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 99 { return; }
    let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build().unwrap();
    let uri: Uri = args[1].parse().unwrap();
    let addr: SocketAddr = args[2].parse().unwrap();
    rt.block_on(async move {
        ex_hyper_tls_client(uri).await;
        ex_hyper_server(addr).await;
        ex_h2_direct(addr).await;
    });
}
