use hyper::service::Service;
type Connector = hyper_tls::HttpsConnector<hyper::client::HttpConnector>;
pub fn start(c: &mut Connector, uri: hyper::Uri) -> <Connector as Service<hyper::Uri>>::Future {
    c.call(uri)
}
fn main() {
    std::hint::black_box(hl_poll_liballoc::timed_out as fn(_) -> _);
    std::hint::black_box(dial as fn(_,_) -> _);
    std::hint::black_box(start as fn(_, _) -> _);
}
fn dial(socket: tokio::net::TcpSocket, addr: std::net::SocketAddr) ->
    std::pin::Pin<Box<dyn std::future::Future<Output=std::io::Result<tokio::net::TcpStream>> + Send>> {
    Box::pin(socket.connect(addr))
}
