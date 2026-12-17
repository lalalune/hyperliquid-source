#![forbid(unsafe_code)]
use axum::routing::{get, post};
use bytes::{Buf, BufMut, Bytes, BytesMut};
use futures_util::future::{self, FutureExt};
use http::header::{HeaderMap, HeaderName, HeaderValue};
use std::pin::Pin;
use tokio::io::{AsyncRead, AsyncWrite, DuplexStream};
use tokio::net::TcpStream;

trait IoStream: AsyncRead + AsyncWrite + Send + Unpin {}
impl<T: AsyncRead + AsyncWrite + Send + Unpin> IoStream for T {}

#[inline(never)]
fn exercise_header_map<T: Clone>(v: T) {
    let mut m: HeaderMap<T> = HeaderMap::with_capacity(8);
    let k1 = HeaderName::from_static("content-type");
    let k2 = HeaderName::from_static("x-custom-id");
    m.insert(k1.clone(), v.clone());
    m.append(k1.clone(), v.clone());
    m.append(k2.clone(), v.clone());
    let _ = std::hint::black_box(m.get(&k1));
    let _ = std::hint::black_box(m.get_mut(&k1));
    for x in m.get_all(&k1).iter() {
        std::hint::black_box(x);
    }
    let _ = std::hint::black_box(m.entry(k2.clone()).or_insert_with(|| v.clone()));
    m.reserve(64);
    let _ = std::hint::black_box(m.try_reserve(128));
    let m2 = m.clone();
    for (k, val) in m2.into_iter() {
        std::hint::black_box((k, val));
    }
    for (k, val) in m.drain() {
        std::hint::black_box((k, val));
    }
    let _ = std::hint::black_box(m.remove(&k1));
    std::hint::black_box(m);
}

#[inline(never)]
fn exercise_bytes() {
    let mut bm = BytesMut::with_capacity(64);
    bm.put_slice(b"hello world");
    bm.reserve(256);
    let a = bm.split_to(5).freeze();
    let b = bm.split().freeze();
    let mut ch = a.clone().chain(b.clone());
    let mut out = [0u8; 16];
    let n = ch.remaining().min(out.len());
    ch.copy_to_slice(&mut out[..n]);
    let s = a.slice(0..2);
    let _ = std::hint::black_box((s, out, ch.chunks_vectored(&mut [])));
}

#[inline(never)]
fn exercise_want() {
    let (giver, mut taker) = want::new();
    let _ = std::hint::black_box(giver.is_canceled());
    let _ = std::hint::black_box(taker.want());
    taker.cancel();
    let _ = std::hint::black_box(giver.give());
    drop((giver, taker));
}

#[inline(never)]
async fn exercise_h2_io<T>(io: T)
where
    T: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    if let Ok((send_req, conn)) = h2::client::Builder::new()
        .initial_window_size(1 << 20)
        .max_frame_size(16384)
        .handshake::<T, Bytes>(io)
        .await
    {
        if let Ok(mut send_req) = send_req.ready().await {
            let req = http::Request::builder()
                .method("POST")
                .uri("https://example.invalid/")
                .body(())
                .unwrap();
            if let Ok((resp_fut, mut send_stream)) = send_req.send_request(req, false) {
                let _ = send_stream.send_data(Bytes::from_static(b"payload"), true);
                let _ = std::hint::black_box(resp_fut.await);
            }
        }
        let _ = std::hint::black_box(conn.await);
    }
}

#[inline(never)]
async fn exercise_h2_server<T>(io: T)
where
    T: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    if let Ok(mut conn) = h2::server::Builder::new().handshake::<T, Bytes>(io).await {
        while let Some(Ok((req, mut respond))) = conn.accept().await {
            std::hint::black_box(req.uri());
            let resp = http::Response::builder().status(200).body(()).unwrap();
            if let Ok(mut send) = respond.send_response(resp, false) {
                let _ = send.send_data(Bytes::from_static(b"ok"), true);
            }
        }
    }
}

#[inline(never)]
async fn exercise_hyper_client_server() {
    // HTTPS client (hyper + hyper_tls + h2 over MaybeHttpsStream)
    let https = hyper_tls::HttpsConnector::new();
    let client: hyper::Client<_, hyper::Body> = hyper::Client::builder()
        .http2_only(false)
        .build(https);
    let req = hyper::Request::builder()
        .method("POST")
        .uri("https://127.0.0.1:1/")
        .body(hyper::Body::from(Bytes::from_static(b"{}")))
        .unwrap();
    let _ = std::hint::black_box(client.request(req).await);

    // HTTP/1 + HTTP/2 server with axum Router
    let app: axum::Router = axum::Router::new()
        .route("/info", post(|body: String| async move { body }))
        .route("/health", get(|| async { "ok" }));
    if let Ok(addr) = "127.0.0.1:0".parse() {
        let srv = axum::Server::bind(&addr).serve(app.into_make_service());
        let f1 = Box::pin(srv);
        let f2 = future::ready(());
        let _ = std::hint::black_box(future::select(f1, f2).await);
    }
}

#[inline(never)]
fn exercise_matchit_and_jsonrpsee() {
    let mut router: matchit::Router<u64> = matchit::Router::new();
    let _ = router.insert("/v1/:id/info", 1);
    let _ = router.insert("/v1/*rest", 2);
    let _ = std::hint::black_box(router.at("/v1/42/info"));

    let raw = std::hint::black_box(r#"{"jsonrpc":"2.0","id":1,"method":"eth_blockNumber","params":[]}"#);
    if let Ok(req) = serde_json::from_str::<jsonrpsee_types::Request<'_>>(raw) {
        let params = jsonrpsee_types::Params::new(req.params.as_ref().map(|p| p.get()));
        let _ = std::hint::black_box(params.parse::<Vec<String>>());
        let _ = std::hint::black_box(params.one::<u64>());
        let _ = std::hint::black_box(params.sequence());
    }
    let resp = jsonrpsee_core::server::MethodResponse::response(
        jsonrpsee_types::Id::Number(1),
        jsonrpsee_core::server::ResponsePayload::success(42u64),
        1024 * 1024,
    );
    let _ = std::hint::black_box(resp.as_json());
    let err_resp = jsonrpsee_core::server::MethodResponse::error(
        jsonrpsee_types::Id::Number(2),
        jsonrpsee_types::ErrorObject::owned(-32601, "Method not found", None::<()>),
    );
    let _ = std::hint::black_box(err_resp.as_json());
}

pub fn exercise_all() {
    exercise_header_map(HeaderValue::from_static("application/json"));
    exercise_header_map(String::new());
    exercise_header_map(0u64);
    exercise_header_map(Vec::<u8>::new());
    exercise_bytes();
    exercise_want();
    exercise_matchit_and_jsonrpsee();

    if std::hint::black_box(false) {
        let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build().unwrap();
        rt.block_on(async {
            let (a, b): (DuplexStream, DuplexStream) = tokio::io::duplex(64);
            let _ = future::select(Box::pin(exercise_h2_io(a)), Box::pin(exercise_h2_server(b))).await;
            if let Ok(tcp) = TcpStream::connect("127.0.0.1:1").await {
                let _ = exercise_h2_io(tcp).await;
            }
            if let Ok(tcp2) = TcpStream::connect("127.0.0.1:1").await {
                let _ = exercise_h2_server(tcp2).await;
            }
            if let (Ok(tcp3), Ok(cx)) = (
                TcpStream::connect("127.0.0.1:1").await,
                native_tls::TlsConnector::new(),
            ) {
                let tcx = tokio_native_tls::TlsConnector::from(cx);
                if let Ok(tls) = tcx.connect("example.invalid", tcp3).await {
                    let _ = exercise_h2_io(tls).await;
                }
            }
            let (c, _): (DuplexStream, DuplexStream) = tokio::io::duplex(64);
            let boxed: Pin<Box<dyn IoStream>> = Box::pin(c);
            let _ = exercise_h2_io(boxed).map(|_| 1u64).await;
            exercise_hyper_client_server().await;
        });
    }
}
