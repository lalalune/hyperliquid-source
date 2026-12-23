use std::hint::black_box;
use tokio::io::AsyncRead;
use tokio_native_tls::TlsStream;
type Stream = TlsStream<tokio::net::TcpStream>;
#[inline(never)]
pub fn retain() {
    black_box(std::io::Error::new::<openssl::ssl::Error> as *const ());
    black_box(std::io::Error::new::<openssl::error::ErrorStack> as *const ());
    black_box(Stream::poll_read as *const ());
}
