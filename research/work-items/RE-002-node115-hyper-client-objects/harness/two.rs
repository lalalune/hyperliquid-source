use hyper::service::Service;
type Connector = hyper_tls::HttpsConnector<hyper::client::HttpConnector>;
pub fn start(c: &mut Connector, uri: hyper::Uri) -> <Connector as Service<hyper::Uri>>::Future {
    c.call(uri)
}
fn main() {
    std::hint::black_box(mk as fn() -> _); std::hint::black_box(req as fn(_,_) -> _); std::hint::black_box(mk2 as fn() -> _); std::hint::black_box(req2 as fn(_,_) -> _); std::hint::black_box(allb as fn(_) -> _);
    std::hint::black_box(make as fn(_) -> _);
    std::hint::black_box(hl_poll_liballoc::timed_out as fn(_) -> _);
    std::hint::black_box(dial as fn(_,_) -> _);
    std::hint::black_box(start as fn(_, _) -> _);
}
fn dial(socket: tokio::net::TcpSocket, addr: std::net::SocketAddr) ->
    std::pin::Pin<Box<dyn std::future::Future<Output=std::io::Result<tokio::net::TcpStream>> + Send>> {
    Box::pin(socket.connect(addr))
}
fn make(m: std::collections::BTreeMap<String, std::net::SocketAddr>) -> hyper::client::HttpConnector {
    let mut connector = hyper::client::HttpConnector::new();
    connector.set_url_to_socket_addr(m);
    connector
}
type HC = hyper::Client<hyper_tls::HttpsConnector<hyper::client::HttpConnector>, hyper::Body>;
type PC = hyper::Client<hyper::client::HttpConnector, hyper::Body>;
pub fn mk() -> HC { hyper::Client::builder().build(hyper_tls::HttpsConnector::new()) }
pub fn req(c: &HC, r: hyper::Request<hyper::Body>) -> hyper::client::ResponseFuture { c.request(r) }
pub fn mk2() -> PC { hyper::Client::new() }
pub fn req2(c: &PC, r: hyper::Request<hyper::Body>) -> hyper::client::ResponseFuture { c.request(r) }
pub async fn all(b: hyper::Body) -> Result<hyper::body::Bytes, hyper::Error> { hyper::body::to_bytes(b).await }
pub fn allb(b: hyper::Body) -> std::pin::Pin<Box<dyn std::future::Future<Output=Result<hyper::body::Bytes, hyper::Error>>+Send>> { Box::pin(all(b)) }
