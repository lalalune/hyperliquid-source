//! Compile-only AsyncWrite and combined dispatch witnesses.
#![forbid(unsafe_code)]
use hyper_tls::MaybeHttpsStream;
use std::hint::black_box;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;

trait Io: AsyncRead + AsyncWrite {}
impl<T: AsyncRead + AsyncWrite> Io for T {}

fn keep<T: Io>(stream: &T) {
    black_box(stream as &dyn Io);
    black_box(stream as &dyn AsyncWrite);
}

fn main() {
    black_box(keep::<TcpStream> as *const ());
    black_box(keep::<MaybeHttpsStream<TcpStream>> as *const ());
}
