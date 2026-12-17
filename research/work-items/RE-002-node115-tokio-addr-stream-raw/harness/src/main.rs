//! Static vtable probe. No listener, socket, address or runtime is created.
use hyper::server::conn::AddrStream;
use std::hint::black_box;
use tokio::io::{AsyncRead, AsyncWrite};

trait Duplex: AsyncRead + AsyncWrite {}
impl Duplex for AddrStream {}

#[inline(never)]
fn view(stream: &AddrStream) -> &dyn Duplex {
    stream
}

fn main() {
    black_box(view as fn(&AddrStream) -> &dyn Duplex);
}
