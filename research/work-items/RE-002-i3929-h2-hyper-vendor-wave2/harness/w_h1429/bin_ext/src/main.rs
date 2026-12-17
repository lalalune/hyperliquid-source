#![forbid(unsafe_code)]
#![allow(dead_code, unused_imports, unused_variables)]

use axum::body::BoxBody;
use axum::extract::{ConnectInfo, Extension, Json, MatchedPath, OriginalUri, Path, Query, State};
use axum::routing::{get, post};
use axum::Router;
use bytes::{Buf, Bytes};
use http::header::{HeaderMap, HeaderName, HeaderValue};
use http::{Request, Response, StatusCode, Uri};
use http_body::{Empty, Full, Limited};
use hyper::client::HttpConnector;
use hyper::service::{make_service_fn, service_fn};
use hyper::{Body, Client, Server};
use hyper_tls::{HttpsConnector, MaybeHttpsStream};
use std::collections::HashMap;
use std::convert::Infallible;
use std::hint::black_box;
use std::io::Cursor;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;
use tikv_jemallocator::Jemalloc;
use tokio::io::{AsyncRead, AsyncWrite, BufStream, DuplexStream};
use tokio::net::TcpStream;

#[global_allocator]
static GLOBAL: Jemalloc = Jemalloc;

#[inline(never)]
fn ex_header_map(raw: &[u8], s: &str) {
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
    // Non-HeaderValue HeaderMap<String> & HeaderMap<Vec<u8>>
    let mut hs: HeaderMap<String> = HeaderMap::default();
    hs.insert("k", s.to_string());
    hs.append(name.clone(), s.to_string());
    let _ = black_box(hs.remove("k"));
    let _ = black_box(hs.clone());
}

#[inline(never)]
async fn ex_h2_bufs_and_streams(addr: SocketAddr, uri: Uri) {
    // Client with BoxBody, Full<Bytes>, Empty<Bytes>, Limited<Body>
    let c_full: Client<HttpsConnector<HttpConnector>, Full<Bytes>> = Client::builder().build(HttpsConnector::new());
    let _ = black_box(c_full.request(Request::builder().uri(uri.clone()).body(Full::new(Bytes::new())).unwrap()).await);
    let c_empty: Client<HttpsConnector<HttpConnector>, Empty<Bytes>> = Client::builder().build(HttpsConnector::new());
    let _ = black_box(c_empty.request(Request::builder().uri(uri.clone()).body(Empty::new()).unwrap()).await);
    let c_box: Client<HttpsConnector<HttpConnector>, BoxBody> = Client::builder().build(HttpsConnector::new());
    let _ = black_box(c_box.request(Request::builder().uri(uri.clone()).body(BoxBody::default()).unwrap()).await);

    // Server with Full<Bytes>, BoxBody, Limited<Body>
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

    // Direct h2 with Cursor<Bytes>, Cursor<Vec<u8>>, Box<dyn Buf + Send>
    if let Ok(tcp) = TcpStream::connect(addr).await {
        if let Ok((send_req, conn)) = h2::client::Builder::new().handshake::<TcpStream, Cursor<Bytes>>(tcp).await {
            let _ = tokio::spawn(async move { let _ = conn.await; });
            if let Ok(mut ready) = send_req.ready().await {
                let req = Request::builder().uri("https://example.com/").body(()).unwrap();
                if let Ok((_, mut s)) = ready.send_request(req, false) {
                    let _ = s.send_data(Cursor::new(Bytes::from_static(b"x")), true);
                }
            }
        }
    }
    if let Ok(tcp) = TcpStream::connect(addr).await {
        if let Ok(mut conn) = h2::server::Builder::new().handshake::<TcpStream, Cursor<Bytes>>(tcp).await {
            while let Some(Ok((_req, mut respond))) = conn.accept().await {
                let resp = Response::builder().status(StatusCode::OK).body(()).unwrap();
                if let Ok(mut s) = respond.send_response(resp, false) {
                    let _ = s.send_data(Cursor::new(Bytes::from_static(b"y")), true);
                }
            }
        }
    }
    // h2 over BufStream<TcpStream> and DuplexStream
    if let Ok(tcp) = TcpStream::connect(addr).await {
        let bs = BufStream::new(tcp);
        if let Ok((_sr, conn)) = h2::client::Builder::new().handshake::<BufStream<TcpStream>, Bytes>(bs).await {
            let _ = conn.await;
        }
    }
    let (d1, _d2) = tokio::io::duplex(4096);
    if let Ok((_sr, conn)) = h2::client::Builder::new().handshake::<DuplexStream, Bytes>(d1).await {
        let _ = conn.await;
    }

    // Axum 0.6 with State, Path, Extension, MatchedPath, OriginalUri, ConnectInfo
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
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 99 { return; }
    ex_header_map(args[1].as_bytes(), &args[1]);
    let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build().unwrap();
    let uri: Uri = args[1].parse().unwrap();
    let addr: SocketAddr = args[2].parse().unwrap();
    rt.block_on(ex_h2_bufs_and_streams(addr, uri));
}
