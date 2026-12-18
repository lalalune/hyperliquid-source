use hyper::server::conn::{AddrStream, Http};
use hyper::service::service_fn;
use hyper::{Body, Request, Response};
use std::convert::Infallible;
use std::hint::black_box;

async fn empty(_: Request<Body>) -> Result<Response<Body>, Infallible> {
    Ok(Response::new(Body::empty()))
}
#[inline(never)]
pub fn serve(stream: AddrStream) -> impl std::future::Future<Output = hyper::Result<()>> {
    Http::new()
        .serve_connection(stream, service_fn(empty))
        .with_upgrades()
}
#[no_mangle]
pub fn drive(
    stream: AddrStream,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = hyper::Result<()>>>> {
    Box::pin(serve(stream))
}
fn main() {
    use tokio::{
        io::{AsyncRead, AsyncWrite},
        net::TcpStream,
    };
    black_box(TcpStream::poll_read as fn(_, _, _) -> _);
    black_box(TcpStream::poll_write as fn(_, _, _) -> _);
    black_box(TcpStream::poll_shutdown as fn(_, _) -> _);
    black_box(TcpStream::poll_write_vectored as fn(_, _, _) -> _);
    black_box(drive as fn(AddrStream) -> _);
    black_box(tokio::runtime::Runtime::new as fn() -> _);
}

#[global_allocator]
static HEAP: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
