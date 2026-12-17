#![forbid(unsafe_code)]

use axum::body::BoxBody;
use axum::extract::{Extension, Form, MatchedPath, OriginalUri, Path, Query, State};
use axum::response::IntoResponse;
use bytes::{Buf, BufMut, Bytes, BytesMut};
use futures_util::{FutureExt, StreamExt};
use http::{HeaderMap, HeaderName, Method, Request, Response, StatusCode, Uri};
use hyper::service::{make_service_fn, service_fn};
use hyper::{Body, Client, Server};
use std::collections::HashMap;
use std::convert::Infallible;
use std::hint::black_box as bb;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

#[derive(Clone, Debug, Default, serde::Serialize, serde::Deserialize)]
pub struct Ctx1(pub u64);
#[derive(Clone, Debug, Default, serde::Serialize, serde::Deserialize)]
pub struct Ctx2(pub u64, pub u64);
#[derive(Clone, Debug, Default, serde::Serialize, serde::Deserialize)]
pub struct Ctx4(pub [u64; 4]);
#[derive(Clone, Debug, Default, serde::Serialize, serde::Deserialize)]
pub struct CtxStr(pub String, pub u64);

#[inline(never)]
pub fn ex_headermap<T: Clone + PartialEq + std::fmt::Debug>(val: T, val2: T, k1: &str, k2: &str) -> usize {
    let mut m: HeaderMap<T> = HeaderMap::with_capacity(bb(8));
    m.try_reserve(bb(32)).ok();
    let hn1 = HeaderName::from_bytes(k1.as_bytes()).unwrap();
    let hn2 = HeaderName::from_bytes(k2.as_bytes()).unwrap();
    m.insert(hn1.clone(), val.clone());
    m.append(hn1.clone(), val2.clone());
    let _ = m.try_insert(hn2.clone(), val.clone());
    let _ = m.try_append(hn2.clone(), val2.clone());
    if let Ok(e) = m.try_entry(hn1.clone()) {
        e.or_insert_with(|| val.clone());
    }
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
pub fn ex_matchit_all<V: Clone>(p: &str, v1: V, v2: V, v3: V) -> usize {
    let mut r = matchit::Router::new();
    let _ = r.insert("/", v1.clone());
    let _ = r.insert("/info", v1);
    let _ = r.insert("/exchange/:id", v2.clone());
    let _ = r.insert("/evm/:chain/*rest", v3);
    let _ = r.insert("/ws/:topic/:sub", v2);
    r.at(p).map(|m| m.params.len() + 1).unwrap_or(0)
}

#[inline(never)]
pub async fn ex_rpc_module<C: Send + Sync + 'static>(ctx: C, raw: &str) -> usize {
    let mut m = jsonrpsee_core::server::RpcModule::new(ctx);
    let _ = m.register_method("m_u64", |params, _, _| {
        let x: u64 = params.one()?;
        Ok::<_, jsonrpsee_types::ErrorObjectOwned>(x + 1)
    });
    let _ = m.register_method("m_str", |params, _, _| {
        let s: String = params.one()?;
        Ok::<_, jsonrpsee_types::ErrorObjectOwned>(s)
    });
    let _ = m.register_method("m_val", |params, _, _| {
        let v: serde_json::Value = params.parse()?;
        Ok::<_, jsonrpsee_types::ErrorObjectOwned>(v)
    });
    let _ = m.register_method("m_opt", |params, _, _| {
        let v: Option<serde_json::Value> = params.one().ok();
        Ok::<_, jsonrpsee_types::ErrorObjectOwned>(v)
    });
    let _ = m.register_method("m_vec", |params, _, _| {
        let v: Vec<String> = params.parse()?;
        Ok::<_, jsonrpsee_types::ErrorObjectOwned>(v)
    });
    let _ = m.register_method("m_ctx2", |params, _, _| {
        let (a, b): (u64, String) = params.parse()?;
        Ok::<_, jsonrpsee_types::ErrorObjectOwned>(CtxStr(b, a))
    });
    let _ = m.register_async_method("a_val", |params, _, _| async move {
        let v: serde_json::Value = params.parse()?;
        Ok::<_, jsonrpsee_types::ErrorObjectOwned>(v)
    });
    let _ = m.register_async_method("a_u64", |params, _, _| async move {
        let v: u64 = params.one()?;
        Ok::<_, jsonrpsee_types::ErrorObjectOwned>(v)
    });
    let _ = m.register_async_method("a_str", |params, _, _| async move {
        let v: String = params.one()?;
        Ok::<_, jsonrpsee_types::ErrorObjectOwned>(v)
    });
    let _ = m.register_async_method("a_vec", |params, _, _| async move {
        let v: Vec<serde_json::Value> = params.parse()?;
        Ok::<_, jsonrpsee_types::ErrorObjectOwned>(v)
    });
    let _ = m.register_blocking_method("b_val", |params, _, _| {
        let v: serde_json::Value = params.parse()?;
        Ok::<_, jsonrpsee_types::ErrorObjectOwned>(v)
    });
    let _ = m.register_alias("alias_u64", "m_u64");
    let mut m2 = jsonrpsee_core::server::RpcModule::new(());
    let _ = m2.register_method("other", |_, _, _| Ok::<_, jsonrpsee_types::ErrorObjectOwned>(42u64));
    let _ = m.merge(m2);
    let mut n = m.method_names().count();
    if let Ok((resp, _)) = m.raw_json_request(raw, 1).await {
        n += resp.get().len();
    }
    let _ = m.call::<_, u64>("m_u64", [1u64]).await;
    n
}

#[inline(never)]
pub async fn ex_axum_routers(addr: SocketAddr) -> Result<(), hyper::Error> {
    let st = Arc::new(CtxStr(String::from("st"), 1));
    let r1 = axum::Router::new()
        .route(
            "/a",
            axum::routing::get(|State(s): State<Arc<CtxStr>>, Query(q): Query<HashMap<String, String>>| async move {
                (StatusCode::OK, axum::Json((s.1, q.len())))
            }),
        )
        .route(
            "/b/:id",
            axum::routing::post(|Path(id): Path<String>, hdrs: HeaderMap, axum::Json(v): axum::Json<serde_json::Value>| async move {
                (StatusCode::CREATED, hdrs, axum::Json((id, v)))
            }),
        )
        .route(
            "/c",
            axum::routing::post(|uri: OriginalUri, mp: MatchedPath, Form(f): Form<HashMap<String, String>>| async move {
                format!("{} {} {}", f.len(), uri.0, mp.as_str())
            }),
        )
        .route(
            "/d",
            axum::routing::post(|method: Method, body: Bytes| async move {
                (StatusCode::OK, format!("{} {}", method, body.len()))
            }),
        )
        .route(
            "/e",
            axum::routing::get(|Extension(c): Extension<Ctx1>, body: String| async move {
                (StatusCode::OK, format!("{} {}", body.len(), c.0)).into_response()
            }),
        )
        .fallback(|| async { (StatusCode::NOT_FOUND, "nf") })
        .layer(Extension(Ctx1(7)))
        .with_state(st);
    let r2: axum::Router = axum::Router::new()
        .nest("/v1", r1)
        .route("/health", axum::routing::get(|| async { "ok" }))
        .layer(tower::ServiceBuilder::new().layer(tower::limit::ConcurrencyLimitLayer::new(64)));
    axum::Server::bind(&addr).serve(r2.into_make_service()).await
}

#[inline(never)]
pub async fn ex_hyper_all(addr: SocketAddr, uri: Uri, stream: tokio::net::TcpStream) -> usize {
    let mut acc = 0usize;
    if bb(false) {
        let make_svc = make_service_fn(|_conn: &hyper::server::conn::AddrStream| async {
            Ok::<_, Infallible>(service_fn(|req: Request<Body>| async move {
                let b = hyper::body::to_bytes(req.into_body()).await?;
                Ok::<_, hyper::Error>(Response::new(Body::from(b)))
            }))
        });
        let _ = Server::bind(&addr)
            .http1_keepalive(true)
            .http2_adaptive_window(true)
            .serve(make_svc)
            .await;
    }
    if bb(false) {
        let make_box = make_service_fn(|_conn: &hyper::server::conn::AddrStream| async {
            Ok::<_, Infallible>(service_fn(|req: Request<Body>| async move {
                let b = hyper::body::to_bytes(req.into_body()).await?;
                Ok::<_, hyper::Error>(Response::new(axum::body::boxed(Body::from(b))))
            }))
        });
        let _ = Server::bind(&addr).serve(make_box).await;
    }
    if bb(false) {
        let svc_box = service_fn(|_req: Request<Body>| async move {
            Ok::<_, Infallible>(Response::new(BoxBody::default()))
        });
        let _ = hyper::server::conn::Http::new()
            .http1_only(true)
            .serve_connection(stream, svc_box)
            .with_upgrades()
            .await;
    } else if bb(false) {
        let svc_full = service_fn(|_req: Request<Body>| async move {
            Ok::<_, Infallible>(Response::new(http_body::Full::new(Bytes::from_static(b"ok"))))
        });
        let _ = hyper::server::conn::Http::new()
            .http2_only(true)
            .serve_connection(stream, svc_full)
            .await;
    }
    let http_c: Client<hyper::client::HttpConnector, Body> = Client::builder()
        .pool_idle_timeout(Duration::from_secs(30))
        .http2_adaptive_window(true)
        .build_http();
    let https_c: Client<hyper_tls::HttpsConnector<hyper::client::HttpConnector>, Body> =
        Client::builder().pool_idle_timeout(Duration::from_secs(30)).build(hyper_tls::HttpsConnector::new());
    let full_c: Client<hyper_tls::HttpsConnector<hyper::client::HttpConnector>, http_body::Full<Bytes>> =
        Client::builder().build(hyper_tls::HttpsConnector::new());
    if bb(false) {
        acc += usize::from(http_c.get(uri.clone()).await.is_ok());
        acc += usize::from(https_c.get(uri.clone()).await.is_ok());
        let req = Request::post(uri).body(http_body::Full::new(Bytes::from_static(b"x"))).unwrap();
        acc += usize::from(full_c.request(req).await.is_ok());
    }
    acc
}

#[inline(never)]
pub async fn ex_h2_tls_openssl(host: &str) -> usize {
    let mut acc = 0usize;
    let tls = native_tls::TlsConnector::builder().build().unwrap();
    let cx = tokio_native_tls::TlsConnector::from(tls);
    if bb(false) {
        if let Ok(tcp) = tokio::net::TcpStream::connect("127.0.0.1:1").await {
            if let Ok(s) = cx.connect(host, tcp).await {
                if let Ok((mut sr, conn)) = h2::client::Builder::new().handshake::<_, Bytes>(s).await {
                    tokio::spawn(async move {
                        let _ = conn.await;
                    });
                    let req = Request::get("https://example.com/").body(()).unwrap();
                    if let Ok((rf, _)) = sr.send_request(req, true) {
                        if let Ok(r) = rf.await {
                            acc += r.status().as_u16() as usize;
                        }
                    }
                }
            }
        }
    }
    let ssl = openssl::ssl::SslConnector::builder(openssl::ssl::SslMethod::tls()).unwrap().build();
    let acc_ssl = openssl::ssl::SslAcceptor::mozilla_intermediate(openssl::ssl::SslMethod::tls()).unwrap().build();
    let mut hasher = openssl::hash::Hasher::new(openssl::hash::MessageDigest::sha256()).unwrap();
    let _ = std::io::Write::write_all(&mut hasher, host.as_bytes());
    let dig = hasher.finish().unwrap();
    acc += usize::from(ssl.configure().is_ok()) + usize::from(acc_ssl.context().certificate().is_some()) + dig.len();
    let (gw, mut tr) = want::new();
    let _ = tr.want();
    gw.give();
    let mut futs = futures_util::stream::FuturesUnordered::new();
    for i in 0..4usize {
        futs.push(async move { bb(i) + 1 }.boxed());
    }
    while let Some(v) = futs.next().await {
        acc += v;
    }
    acc
}

#[inline(never)]
pub fn ex_bytes_httparse(input: &[u8]) -> usize {
    let mut bm = BytesMut::with_capacity(bb(128));
    bm.put_slice(input);
    bm.put_u64(bb(42));
    bm.reserve(bb(512));
    let b1 = bm.split_to(bm.len().min(8)).freeze();
    let b2 = bm.freeze();
    let mut ch = b1.clone().chain(b2);
    let mut out = vec![0u8; ch.remaining()];
    ch.copy_to_slice(&mut out);
    let mut hdrs = [httparse::EMPTY_HEADER; 32];
    let mut req = httparse::Request::new(&mut hdrs);
    let r1 = req.parse(input).ok().map(|s| s.is_complete() as usize).unwrap_or(0);
    out.len() + r1
}
