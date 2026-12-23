#![forbid(unsafe_code)]
use hyper::{Body, Client, Request, Response, Server};
use hyper::service::{make_service_fn, service_fn};
pub async fn client_get(uri: hyper::Uri) -> usize {
    let c: Client<hyper::client::HttpConnector, Body> = Client::builder().http2_only(true).build_http();
    match c.get(uri).await { Ok(r) => hyper::body::to_bytes(r.into_body()).await.map(|b| b.len()).unwrap_or(0), Err(_) => 0 }
}
pub async fn serve(addr: std::net::SocketAddr) {
    let mk = make_service_fn(|_| async { Ok::<_, std::convert::Infallible>(service_fn(|_r: Request<Body>| async { Ok::<_, std::convert::Infallible>(Response::new(Body::from("ok"))) })) });
    let _ = Server::bind(&addr).http2_only(true).serve(mk).await;
}
pub fn grow64(v: &mut Vec<u64>, n: usize) { v.reserve(n) }
pub fn grow24(v: &mut Vec<[u8; 24]>, n: usize) { v.reserve(n) }
pub async fn client_get_tls(uri: hyper::Uri) -> usize {
    let c: Client<hyper_tls::HttpsConnector<hyper::client::HttpConnector>, Body> = Client::builder().build(hyper_tls::HttpsConnector::new());
    match c.get(uri).await { Ok(r) => hyper::body::to_bytes(r.into_body()).await.map(|b| b.len()).unwrap_or(0), Err(_) => 0 }
}
pub async fn client_req_tls(uri: hyper::Uri, body: Vec<u8>) -> usize {
    let c: Client<hyper_tls::HttpsConnector<hyper::client::HttpConnector>, Body> = Client::builder().build(hyper_tls::HttpsConnector::new());
    let req = Request::post(uri).body(Body::from(body)).unwrap();
    match c.request(req).await { Ok(r) => hyper::body::to_bytes(r.into_body()).await.map(|b| b.len()).unwrap_or(0), Err(_) => 0 }
}
pub async fn client_get_anyhow(uri: hyper::Uri) -> anyhow::Result<usize> {
    let c: Client<hyper_tls::HttpsConnector<hyper::client::HttpConnector>, Body> = Client::builder().build(hyper_tls::HttpsConnector::new());
    let r = c.get(uri).await?;
    Ok(hyper::body::to_bytes(r.into_body()).await?.len())
}
pub fn anyhow_from_hyper(e: hyper::Error) -> anyhow::Error { anyhow::Error::from(e) }
