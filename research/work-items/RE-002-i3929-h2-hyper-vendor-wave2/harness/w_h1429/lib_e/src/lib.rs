#![forbid(unsafe_code)]
#![allow(dead_code, unused_imports, unused_variables)]

use axum::body::BoxBody;
use axum::extract::{ConnectInfo, Extension, Json, MatchedPath, OriginalUri, Path, Query, State};
use axum::routing::{get, post};
use axum::Router;
use bytes::{Buf, Bytes};
use http::header::{HeaderMap, HeaderName, HeaderValue};
use http::{Request, Response, StatusCode, Uri};
use http_body::{Empty, Full};
use hyper::client::HttpConnector;
use hyper::service::{make_service_fn, service_fn};
use hyper::{Body, Client, Server};
use hyper_tls::HttpsConnector;
use std::collections::HashMap;
use std::convert::Infallible;
use std::hint::black_box;
use std::io::Cursor;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, BufStream, DuplexStream};
use tokio::net::TcpStream;

#[inline(never)]
pub fn ex_header_map(raw: &[u8], s: &str) {
    let mut hm: HeaderMap<HeaderValue> = HeaderMap::with_capacity(black_box(16));
    let name = HeaderName::from_bytes(black_box(raw)).unwrap_or(http::header::CONTENT_TYPE);
    let val = HeaderValue::from_bytes(black_box(raw)).unwrap_or(HeaderValue::from_static("a"));
    hm.insert(http::header::CONTENT_TYPE, val.clone());
    hm.insert("x-custom", val.clone());
    hm.insert(name.clone(), val.clone());
    hm.append(http::header::ACCEPT, val.clone());
    hm.append("x-custom", val.clone());
    hm.append(name.clone(), val.clone());
    let _ = black_box(hm.get("x-custom"));
    let _ = black_box(hm.get(&name));
    let _ = black_box(hm.get_all("x-custom").iter().count());
    let _ = black_box(hm.get_all(&name).iter().count());
    let _ = black_box(hm.entry("x-entry").or_insert(val.clone()));
    let _ = black_box(hm.entry(name.clone()).or_insert(val.clone()));
    let _ = black_box(hm.try_entry("x-try"));
    let _ = black_box(hm.remove("x-custom"));
    let _ = black_box(hm.remove(&name));
    let _ = black_box(hm.try_reserve(64));
    hm.reserve(128);
    let hm2 = hm.clone();
    let _ = black_box(hm == hm2);
    let _ = black_box(format!("{:?}", hm));
    let drained: Vec<_> = hm.drain().collect();
    let _ = black_box(drained);
    let mut hm3: HeaderMap<HeaderValue> = HeaderMap::new();
    hm3.extend(hm2.into_iter());
    let _ = black_box(hm3);
    let mut hs: HeaderMap<String> = HeaderMap::default();
    hs.insert("k", s.to_string());
    hs.append(name, s.to_string());
    let _ = black_box(hs.remove("k"));
    let _ = black_box(hs.clone());
}

#[inline(never)]
pub async fn ex_clients(uri: Uri) {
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
    let plain: Client<HttpConnector, Body> = Client::builder().http2_adaptive_window(true).build_http();
    let _ = black_box(plain.get(uri.clone()).await);
    let plain2: Client<HttpConnector, Body> = Client::builder().http2_only(true).build_http();
    let _ = black_box(plain2.get(uri.clone()).await);
    let c_full: Client<HttpsConnector<HttpConnector>, Full<Bytes>> = Client::builder().build(HttpsConnector::new());
    let _ = black_box(c_full.request(Request::builder().uri(uri.clone()).body(Full::new(Bytes::new())).unwrap()).await);
    let c_empty: Client<HttpsConnector<HttpConnector>, Empty<Bytes>> = Client::builder().build(HttpsConnector::new());
    let _ = black_box(c_empty.request(Request::builder().uri(uri.clone()).body(Empty::new()).unwrap()).await);
    let c_box: Client<HttpsConnector<HttpConnector>, BoxBody> = Client::builder().build(HttpsConnector::new());
    let _ = black_box(c_box.request(Request::builder().uri(uri).body(BoxBody::default()).unwrap()).await);
}

#[inline(never)]
pub async fn ex_servers(addr: SocketAddr) {
    let ms1 = make_service_fn(|_c: &hyper::server::conn::AddrStream| async {
        Ok::<_, Infallible>(service_fn(|_r: Request<Body>| async {
            Ok::<_, Infallible>(Response::new(Full::new(Bytes::from_static(b"hi"))))
        }))
    });
    let _ = Server::bind(&addr).serve(ms1).await;
    let ms2 = make_service_fn(|_c: &hyper::server::conn::AddrStream| async {
        Ok::<_, Infallible>(service_fn(|_r: Request<Body>| async {
            Ok::<_, Infallible>(Response::new(BoxBody::default()))
        }))
    });
    let _ = Server::bind(&addr).serve(ms2).await;
    let app: Router = Router::new()
        .route("/a/:id", get(|State(st): State<Arc<String>>, Path(id): Path<String>, mp: MatchedPath, uri: OriginalUri| async move {
            format!("{} {} {} {}", st, id, mp.as_str(), uri.0)
        }))
        .route("/b", post(|ConnectInfo(ci): ConnectInfo<SocketAddr>, Extension(e): Extension<Arc<u64>>, Json(v): Json<serde_json::Value>| async move {
            Json(serde_json::json!({"ci": ci.to_string(), "e": *e, "v": v}))
        }))
        .layer(Extension(Arc::new(1u64)))
        .with_state(Arc::new(String::new()));
    let _ = axum::Server::bind(&addr).serve(app.into_make_service_with_connect_info::<SocketAddr>()).await;
    let app2: Router = Router::new().route("/h", get(|Query(q): Query<HashMap<String, String>>| async move { format!("{:?}", q) }));
    let _ = axum::Server::bind(&addr).http2_only(true).serve(app2.into_make_service()).await;
}

#[inline(never)]
pub async fn ex_h2_io<T: AsyncRead + AsyncWrite + Unpin + Send + 'static, B: Buf + Send + 'static>(io1: T, io2: T, b1: B, b2: B) {
    if let Ok((send_req, conn)) = h2::client::Builder::new()
        .initial_window_size(1 << 20)
        .initial_connection_window_size(1 << 21)
        .max_frame_size(16384)
        .enable_push(false)
        .handshake::<T, B>(io1)
        .await
    {
        let _ = tokio::spawn(async move { let _ = conn.await; });
        if let Ok(mut ready) = send_req.ready().await {
            let req = Request::builder().method("POST").uri("https://example.com/").body(()).unwrap();
            if let Ok((resp_fut, mut s)) = ready.send_request(req, false) {
                s.reserve_capacity(1024);
                let _ = s.send_data(b1, false);
                let mut tr = HeaderMap::new();
                tr.insert("x-t", HeaderValue::from_static("1"));
                let _ = s.send_trailers(tr);
                s.send_reset(h2::Reason::CANCEL);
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
    if let Ok(mut conn) = h2::server::Builder::new()
        .initial_window_size(1 << 20)
        .max_concurrent_streams(256)
        .handshake::<T, B>(io2)
        .await
    {
        if let Some(mut pp) = conn.ping_pong() {
            let _ = pp.send_ping(h2::Ping::opaque());
            let _ = pp.ping(h2::Ping::opaque()).await;
        }
        if let Some(Ok((req, mut respond))) = conn.accept().await {
            let mut body = req.into_body();
            while let Some(Ok(chunk)) = body.data().await {
                let _ = body.flow_control().release_capacity(chunk.len());
            }
            let resp = Response::builder().status(StatusCode::OK).body(()).unwrap();
            if let Ok(mut s) = respond.send_response(resp, false) {
                let _ = s.send_data(b2, true);
            }
        }
    }
}

pub async fn exercise_all(s_uri: &str, s_addr: &str) {
    ex_header_map(s_uri.as_bytes(), s_uri);
    let uri: Uri = s_uri.parse().unwrap();
    let addr: SocketAddr = s_addr.parse().unwrap();
    ex_clients(uri).await;
    ex_servers(addr).await;
    if let (Ok(t1), Ok(t2)) = (TcpStream::connect(addr).await, TcpStream::connect(addr).await) {
        ex_h2_io(t1, t2, Bytes::new(), Bytes::new()).await;
    }
    if let (Ok(t1), Ok(t2)) = (TcpStream::connect(addr).await, TcpStream::connect(addr).await) {
        ex_h2_io(t1, t2, Cursor::new(Bytes::new()), Cursor::new(Bytes::new())).await;
    }
    if let (Ok(t1), Ok(t2)) = (TcpStream::connect(addr).await, TcpStream::connect(addr).await) {
        ex_h2_io(BufStream::new(t1), BufStream::new(t2), Bytes::new(), Bytes::new()).await;
    }
    let (d1, d2) = tokio::io::duplex(4096);
    ex_h2_io(d1, d2, Bytes::new(), Bytes::new()).await;
    if let (Ok(t1), Ok(t2), Ok(cx)) = (
        TcpStream::connect(addr).await, TcpStream::connect(addr).await,
        native_tls::TlsConnector::builder().build(),
    ) {
        let cx = tokio_native_tls::TlsConnector::from(cx);
        if let (Ok(a), Ok(b)) = (cx.connect("e", t1).await, cx.connect("e", t2).await) {
            ex_h2_io(a, b, Bytes::new(), Bytes::new()).await;
        }
    }
}
