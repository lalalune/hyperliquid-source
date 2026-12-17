#![forbid(unsafe_code)]

use bytes::{Buf, BufMut, Bytes, BytesMut};
use futures_util::{FutureExt, StreamExt};
use http::{HeaderMap, HeaderName, HeaderValue, Method, Request, Response, StatusCode, Uri};
use hyper::service::{make_service_fn, service_fn};
use hyper::{Body, Client, Server};
use std::convert::Infallible;
use std::hint::black_box as bb;
use std::net::SocketAddr;
use std::time::Duration;

#[inline(never)]
pub fn exercise_http_headermap<T: Clone + PartialEq + std::fmt::Debug>(
    val: T,
    val2: T,
    k1: &str,
    k2: &str,
) -> usize {
    let mut m: HeaderMap<T> = HeaderMap::with_capacity(bb(8));
    m.try_reserve(bb(32)).ok();
    let hn1 = HeaderName::from_bytes(k1.as_bytes()).unwrap();
    let hn2 = HeaderName::from_bytes(k2.as_bytes()).unwrap();
    m.insert(hn1.clone(), val.clone());
    m.append(hn1.clone(), val2.clone());
    m.entry(hn2.clone()).or_insert_with(|| val.clone());
    if let http::header::Entry::Occupied(mut o) = m.entry(hn1.clone()) {
        o.append(val.clone());
        let _ = o.insert(val2.clone());
        let _ = o.get_mut();
    }
    let m2 = m.clone();
    let mut cnt = m2.len() + m.keys_len();
    for (k, v) in m.iter() {
        cnt += k.as_str().len() + usize::from(*v == val);
    }
    for v in m.get_all(&hn1).iter() {
        cnt += usize::from(*v == val2);
    }
    let _ = m.remove(&hn1);
    let _ = m.drain().count();
    m.extend(m2);
    cnt + m.into_iter().count()
}

#[inline(never)]
pub fn exercise_http_types(raw_uri: &str, raw_hdr: &str) -> usize {
    let uri: Uri = raw_uri.parse().unwrap_or_default();
    let mut parts = uri.clone().into_parts();
    parts.path_and_query = Some("/v1/info?a=1&b=2".parse().unwrap());
    let uri2 = Uri::from_parts(parts).unwrap_or(uri);
    let hv = HeaderValue::from_str(raw_hdr).unwrap_or_else(|_| HeaderValue::from_static("x"));
    let hn = HeaderName::from_bytes(b"x-custom-header").unwrap();
    let mut req = Request::builder()
        .method(Method::POST)
        .uri(uri2)
        .header(hn, hv.clone())
        .body(Bytes::from_static(b"hello"))
        .unwrap();
    req.headers_mut()
        .insert(http::header::CONTENT_TYPE, HeaderValue::from_static("application/json"));
    let resp = Response::builder()
        .status(StatusCode::OK)
        .header(http::header::CONTENT_LENGTH, "5")
        .body(Bytes::from_static(b"world"))
        .unwrap();
    req.uri().to_string().len() + resp.status().as_u16() as usize + hv.as_bytes().len()
}

#[inline(never)]
pub fn exercise_bytes(input: &[u8]) -> usize {
    let mut bm = BytesMut::with_capacity(bb(128));
    bm.put_slice(input);
    bm.put_u64(bb(42));
    bm.put_u32_le(bb(7));
    bm.reserve(bb(512));
    let b1 = bm.split_to(bm.len().min(8)).freeze();
    let b2 = bm.freeze();
    let b3 = b1.slice(..b1.len().min(4));
    let mut chain = b3.chain(b2.clone());
    let mut out = vec![0u8; chain.remaining()];
    chain.copy_to_slice(&mut out);
    let b4 = Bytes::copy_from_slice(&out);
    let mut bm2 = BytesMut::from(b4.as_ref());
    bm2.unsplit(BytesMut::from(&b"tail"[..]));
    bm2.len() + b1.len()
}

#[inline(never)]
pub fn exercise_httparse(buf: &[u8]) -> usize {
    let mut headers = [httparse::EMPTY_HEADER; 32];
    let mut req = httparse::Request::new(&mut headers);
    let r1 = req.parse(buf).ok().map(|s| s.is_complete() as usize).unwrap_or(0);
    let mut headers2 = [httparse::EMPTY_HEADER; 32];
    let mut resp = httparse::Response::new(&mut headers2);
    let r2 = resp.parse(buf).ok().map(|s| s.is_complete() as usize).unwrap_or(0);
    let r3 = httparse::parse_chunk_size(buf).ok().map(|s| s.is_complete() as usize).unwrap_or(0);
    r1 + r2 + r3
}

#[inline(never)]
pub fn exercise_matchit(p: &str) -> usize {
    let mut router = matchit::Router::new();
    let _ = router.insert("/info", 1usize);
    let _ = router.insert("/exchange/:id", 2usize);
    let _ = router.insert("/evm/*rest", 3usize);
    router.at(p).map(|m| *m.value + m.params.len()).unwrap_or(0)
}

#[inline(never)]
pub async fn exercise_hyper_server(addr: SocketAddr) -> Result<(), hyper::Error> {
    let make_svc = make_service_fn(|_conn: &hyper::server::conn::AddrStream| async {
        Ok::<_, Infallible>(service_fn(|req: Request<Body>| async move {
            let body_bytes = hyper::body::to_bytes(req.into_body()).await?;
            let mut resp = Response::new(Body::from(body_bytes));
            resp.headers_mut()
                .insert(http::header::CONTENT_TYPE, HeaderValue::from_static("application/json"));
            Ok::<_, hyper::Error>(resp)
        }))
    });
    Server::bind(&addr)
        .http1_keepalive(true)
        .http2_adaptive_window(true)
        .http2_keep_alive_interval(Some(Duration::from_secs(10)))
        .http2_keep_alive_timeout(Duration::from_secs(5))
        .serve(make_svc)
        .await
}

#[inline(never)]
pub async fn exercise_hyper_http_conn(stream: tokio::net::TcpStream) -> Result<(), hyper::Error> {
    let svc = service_fn(|req: Request<Body>| async move {
        let (parts, body) = req.into_parts();
        let bytes = hyper::body::to_bytes(body).await?;
        let mut r = Response::new(Body::from(bytes));
        *r.headers_mut() = parts.headers;
        Ok::<_, hyper::Error>(r)
    });
    if bb(true) {
        hyper::server::conn::Http::new()
            .http1_only(true)
            .http1_keep_alive(true)
            .serve_connection(stream, svc)
            .with_upgrades()
            .await
    } else {
        hyper::server::conn::Http::new()
            .http2_only(true)
            .http2_adaptive_window(true)
            .http2_keep_alive_interval(Some(Duration::from_secs(10)))
            .serve_connection(stream, svc)
            .await
    }
}

#[inline(never)]
pub async fn exercise_hyper_clients(uri: Uri) -> usize {
    let http_client: Client<hyper::client::HttpConnector, Body> = Client::builder()
        .pool_idle_timeout(Duration::from_secs(30))
        .http2_adaptive_window(true)
        .build_http();
    let r1 = http_client.get(uri.clone()).await;
    let https = hyper_tls::HttpsConnector::new();
    let https_client: Client<hyper_tls::HttpsConnector<hyper::client::HttpConnector>, Body> =
        Client::builder()
            .pool_idle_timeout(Duration::from_secs(30))
            .http2_keep_alive_interval(Some(Duration::from_secs(15)))
            .build(https);
    let req = Request::post(uri.clone())
        .header("content-type", "application/json")
        .body(Body::from(vec![1u8; 64]))
        .unwrap();
    let r2 = https_client.request(req).await;
    let (mut sender, body) = Body::channel();
    let _ = sender.send_data(Bytes::from_static(b"chunk")).await;
    let req2 = Request::post(uri).body(body).unwrap();
    let r3 = https_client.request(req2).await;
    usize::from(r1.is_ok()) + usize::from(r2.is_ok()) + usize::from(r3.is_ok())
}

#[inline(never)]
pub async fn exercise_h2_direct(stream: tokio::net::TcpStream) -> usize {
    let mut acc = 0usize;
    if bb(true) {
        if let Ok((mut send_req, conn)) = h2::client::Builder::new()
            .initial_window_size(1 << 20)
            .initial_connection_window_size(1 << 21)
            .max_frame_size(1 << 15)
            .handshake::<_, Bytes>(stream)
            .await
        {
            tokio::spawn(async move {
                let _ = conn.await;
            });
            let req = Request::post("https://example.com/").body(()).unwrap();
            if let Ok((resp_fut, mut send_stream)) = send_req.send_request(req, false) {
                let _ = send_stream.send_data(Bytes::from_static(b"payload"), true);
                if let Ok(resp) = resp_fut.await {
                    let mut body = resp.into_body();
                    while let Some(Ok(chunk)) = body.data().await {
                        acc += chunk.len();
                        let _ = body.flow_control().release_capacity(chunk.len());
                    }
                    if let Ok(Some(tr)) = body.trailers().await {
                        acc += tr.len();
                    }
                }
            }
        }
    } else if let Ok(mut conn) = h2::server::Builder::new()
        .initial_window_size(1 << 20)
        .max_concurrent_streams(256)
        .handshake::<_, Bytes>(stream)
        .await
    {
        while let Some(Ok((req, mut respond))) = conn.accept().await {
            let mut body = req.into_body();
            while let Some(Ok(chunk)) = body.data().await {
                acc += chunk.len();
            }
            let resp = Response::builder().status(200).body(()).unwrap();
            if let Ok(mut send) = respond.send_response(resp, false) {
                let _ = send.send_data(Bytes::from_static(b"ok"), true);
            }
        }
    }
    acc
}

#[inline(never)]
pub async fn exercise_h2_tls(stream: tokio_native_tls::TlsStream<tokio::net::TcpStream>) -> usize {
    let mut acc = 0usize;
    if let Ok((mut send_req, conn)) = h2::client::Builder::new().handshake::<_, Bytes>(stream).await {
        tokio::spawn(async move {
            let _ = conn.await;
        });
        let req = Request::get("https://example.com/").body(()).unwrap();
        if let Ok((resp_fut, _)) = send_req.send_request(req, true) {
            if let Ok(resp) = resp_fut.await {
                acc += resp.status().as_u16() as usize;
            }
        }
    }
    acc
}

#[inline(never)]
pub async fn exercise_axum(addr: SocketAddr) -> Result<(), hyper::Error> {
    #[derive(serde::Deserialize, serde::Serialize)]
    struct Payload {
        a: u64,
        b: String,
    }
    let app = axum::Router::new()
        .route("/info", axum::routing::post(|axum::Json(p): axum::Json<Payload>| async move { axum::Json(p) }))
        .route(
            "/q",
            axum::routing::get(|axum::extract::Query(q): axum::extract::Query<std::collections::HashMap<String, String>>| async move {
                axum::Json(q)
            }),
        )
        .route(
            "/p/:id",
            axum::routing::get(|axum::extract::Path(id): axum::extract::Path<String>, hdrs: HeaderMap| async move {
                (StatusCode::OK, format!("{}:{}", id, hdrs.len()))
            }),
        );
    axum::Server::bind(&addr).serve(app.into_make_service()).await
}

#[inline(never)]
pub async fn exercise_jsonrpsee(raw: &str) -> usize {
    let mut module = jsonrpsee_core::server::RpcModule::new(());
    let _ = module.register_method("eth_blockNumber", |params, _, _| {
        let v: serde_json::Value = params.one().unwrap_or(serde_json::Value::Null);
        Ok::<_, jsonrpsee_types::ErrorObjectOwned>(v)
    });
    let _ = module.register_async_method("eth_call", |params, _, _| async move {
        let v: Vec<serde_json::Value> = params.parse().unwrap_or_default();
        Ok::<_, jsonrpsee_types::ErrorObjectOwned>(v.len())
    });
    let req: Result<jsonrpsee_types::Request<'_>, _> = serde_json::from_str(raw);
    let mut n = usize::from(req.is_ok()) + module.method_names().count();
    if let Ok((resp, _)) = module.raw_json_request(raw, 1).await {
        n += resp.get().len();
    }
    n
}

#[inline(never)]
pub async fn exercise_tls_and_futures(host: &str) -> usize {
    let tls = native_tls::TlsConnector::builder()
        .danger_accept_invalid_certs(false)
        .build()
        .unwrap();
    let cx = tokio_native_tls::TlsConnector::from(tls);
    let mut acc = 0usize;
    if let Ok(tcp) = tokio::net::TcpStream::connect("127.0.0.1:1").await {
        if let Ok(s) = cx.connect(host, tcp).await {
            acc += exercise_h2_tls(s).await;
        }
    }
    let ssl = openssl::ssl::SslConnector::builder(openssl::ssl::SslMethod::tls()).unwrap().build();
    acc += usize::from(ssl.configure().is_ok());

    let mut futs = futures_util::stream::FuturesUnordered::new();
    for i in 0..4usize {
        futs.push(async move { bb(i) + 1 }.boxed());
    }
    while let Some(v) = futs.next().await {
        acc += v;
    }
    let (gw, mut tr) = want::new();
    let _ = tr.want();
    gw.give();
    acc
}
