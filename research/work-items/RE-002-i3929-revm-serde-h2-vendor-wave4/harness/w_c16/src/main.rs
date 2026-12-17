#![forbid(unsafe_code)]
#![allow(dead_code, unused_imports, unused_variables)]

use bytes::{Buf, Bytes};
use futures_util::future::poll_fn;
use http::header::{HeaderMap, HeaderValue};
use http::{Request, Response, StatusCode, Uri};
use http_body::{Empty, Full};
use hyper::client::HttpConnector;
use hyper::service::{make_service_fn, service_fn};
use hyper::{Body, Client, Server};
use hyper_tls::HttpsConnector;
use std::convert::Infallible;
use std::hint::black_box;
use std::io::Cursor;
use std::net::SocketAddr;
use std::time::Duration;
use tikv_jemallocator::Jemalloc;
use tokio::io::{AsyncRead, AsyncWrite, BufStream, DuplexStream};
use tokio::net::TcpStream;

#[global_allocator]
static GLOBAL: Jemalloc = Jemalloc;

#[inline(never)]
async fn ex_h2_full<T: AsyncRead + AsyncWrite + Unpin + Send + 'static, B: Buf + Send + 'static>(io1: T, io2: T, b1: B, b2: B) {
    if let Ok((send_req, mut conn)) = h2::client::Builder::new()
        .initial_window_size(1 << 20)
        .initial_connection_window_size(1 << 21)
        .max_frame_size(16384)
        .max_header_list_size(65536)
        .max_concurrent_reset_streams(64)
        .enable_push(true)
        .handshake::<T, B>(io1)
        .await
    {
        conn.set_target_window_size(1 << 21);
        let _ = conn.set_initial_window_size(1 << 20);
        if let Some(mut pp) = conn.ping_pong() {
            let _ = pp.send_ping(h2::Ping::opaque());
            let _ = pp.ping(h2::Ping::opaque()).await;
        }
        let _ = tokio::spawn(async move { let _ = conn.await; });
        if let Ok(mut ready) = send_req.ready().await {
            let req = Request::builder().method("POST").uri("https://example.com/").body(()).unwrap();
            if let Ok((mut resp_fut, mut s)) = ready.send_request(req, false) {
                s.reserve_capacity(2048);
                let _ = black_box(s.capacity());
                let _ = poll_fn(|cx| s.poll_capacity(cx)).await;
                let _ = s.send_data(b1, false);
                let mut tr = HeaderMap::new();
                tr.insert("x-t", HeaderValue::from_static("1"));
                let _ = s.send_trailers(tr);
                let _ = poll_fn(|cx| s.poll_reset(cx)).await;
                s.send_reset(h2::Reason::CANCEL);
                let mut pp = resp_fut.push_promises();
                while let Some(Ok(p)) = pp.push_promise().await {
                    let (_, r) = p.into_parts();
                    let _ = black_box(r.await);
                }
                if let Ok(resp) = resp_fut.await {
                    let mut body = resp.into_body();
                    let _ = black_box(body.is_end_stream());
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
        .initial_connection_window_size(1 << 21)
        .max_concurrent_streams(256)
        .max_frame_size(16384)
        .max_header_list_size(65536)
        .max_send_buffer_size(1 << 20)
        .handshake::<T, B>(io2)
        .await
    {
        conn.set_target_window_size(1 << 21);
        let _ = conn.set_initial_window_size(1 << 20);
        if let Some(mut pp) = conn.ping_pong() {
            let _ = pp.send_ping(h2::Ping::opaque());
            let _ = pp.ping(h2::Ping::opaque()).await;
        }
        if let Some(Ok((req, mut respond))) = conn.accept().await {
            let mut body = req.into_body();
            while let Some(Ok(chunk)) = body.data().await {
                let _ = body.flow_control().release_capacity(chunk.len());
            }
            let _ = black_box(body.trailers().await);
            let push_req = Request::builder().uri("https://example.com/push").body(()).unwrap();
            if let Ok(mut push_resp) = respond.push_request(push_req) {
                let _ = push_resp.send_response(Response::new(()), true);
            }
            let resp = Response::builder().status(StatusCode::OK).body(()).unwrap();
            if let Ok(mut s) = respond.send_response(resp, false) {
                s.reserve_capacity(2048);
                let _ = poll_fn(|cx| s.poll_capacity(cx)).await;
                let _ = s.send_data(b2, false);
                let mut tr = HeaderMap::new();
                tr.insert("x-tr", HeaderValue::from_static("2"));
                let _ = s.send_trailers(tr);
                let _ = poll_fn(|cx| s.poll_reset(cx)).await;
                s.send_reset(h2::Reason::NO_ERROR);
            }
            respond.send_reset(h2::Reason::CANCEL);
        }
        conn.graceful_shutdown();
        conn.abrupt_shutdown(h2::Reason::NO_ERROR);
    }
}

#[inline(never)]
async fn ex_hyper_all(uri: Uri, addr: SocketAddr) {
    let client: Client<HttpsConnector<HttpConnector>, Body> = Client::builder()
        .pool_idle_timeout(Duration::from_secs(30))
        .http2_adaptive_window(true)
        .http2_keep_alive_interval(Some(Duration::from_secs(10)))
        .http2_keep_alive_timeout(Duration::from_secs(5))
        .http2_keep_alive_while_idle(true)
        .build(HttpsConnector::new());
    let req = Request::builder().method("POST").uri(uri.clone()).body(Body::from(black_box(b"{}".to_vec()))).unwrap();
    if let Ok(r) = client.request(req).await {
        let _ = black_box(hyper::body::aggregate(r.into_body()).await);
    }
    let cf: Client<HttpsConnector<HttpConnector>, Full<Bytes>> = Client::builder().http2_only(true).build(HttpsConnector::new());
    let _ = black_box(cf.request(Request::builder().uri(uri.clone()).body(Full::new(Bytes::new())).unwrap()).await);
    let ce: Client<HttpsConnector<HttpConnector>, Empty<Bytes>> = Client::builder().http2_only(true).build(HttpsConnector::new());
    let _ = black_box(ce.request(Request::builder().uri(uri.clone()).body(Empty::new()).unwrap()).await);
    let ms = make_service_fn(|_c: &hyper::server::conn::AddrStream| async {
        Ok::<_, Infallible>(service_fn(|req: Request<Body>| async move {
            let _ = hyper::body::aggregate(req.into_body()).await;
            Ok::<_, Infallible>(Response::new(Full::new(Bytes::from_static(b"ok"))))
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
    rt.block_on(async move {
        ex_hyper_all(uri, addr).await;
        if let (Ok(t1), Ok(t2)) = (TcpStream::connect(addr).await, TcpStream::connect(addr).await) {
            ex_h2_full(t1, t2, Bytes::new(), Bytes::new()).await;
        }
        if let (Ok(t1), Ok(t2)) = (TcpStream::connect(addr).await, TcpStream::connect(addr).await) {
            ex_h2_full(t1, t2, Cursor::new(Bytes::new()), Cursor::new(Bytes::new())).await;
        }
        if let (Ok(t1), Ok(t2)) = (TcpStream::connect(addr).await, TcpStream::connect(addr).await) {
            ex_h2_full(BufStream::new(t1), BufStream::new(t2), Bytes::new(), Bytes::new()).await;
        }
        let (d1, d2) = tokio::io::duplex(4096);
        ex_h2_full(d1, d2, Bytes::new(), Bytes::new()).await;
        if let (Ok(t1), Ok(t2), Ok(cx)) = (
            TcpStream::connect(addr).await, TcpStream::connect(addr).await,
            native_tls::TlsConnector::builder().build(),
        ) {
            let cx = tokio_native_tls::TlsConnector::from(cx);
            if let (Ok(a), Ok(b)) = (cx.connect("e", t1).await, cx.connect("e", t2).await) {
                ex_h2_full(a, b, Bytes::new(), Bytes::new()).await;
            }
        }
    });
}
