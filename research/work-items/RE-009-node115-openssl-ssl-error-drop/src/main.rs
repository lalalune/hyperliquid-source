//! Harness for the drop glue of openssl::ssl::Error at node 115 0x230aea0 (storage-p01, issue 3910). MIT.
//! The drops of ssl::Error, io::Error and ErrorStack stay separate functions when each has another user, and
//! the io::Error drop receives a pointer when its address is also taken (here through a dyn Debug vtable).
use tikv_jemallocator::Jemalloc;

#[global_allocator]
static GLOBAL: Jemalloc = Jemalloc;

#[inline(never)]
pub fn drop_ssl_error(e: openssl::ssl::Error) {
    drop(e)
}

#[inline(never)]
pub fn drop_ssl_errors(e: Vec<openssl::ssl::Error>) {
    drop(e)
}

#[inline(never)]
pub fn drop_io_error(e: std::io::Error) {
    drop(e)
}

#[inline(never)]
pub fn drop_error_stack(e: openssl::error::ErrorStack) {
    drop(e)
}

fn main() {
    let n = std::env::args().count();
    let boxed: Box<dyn std::fmt::Debug> = Box::new(std::io::Error::other(n.to_string()));
    let _ = core::hint::black_box(boxed);
    let users: (fn(openssl::ssl::Error), fn(Vec<openssl::ssl::Error>), fn(std::io::Error), fn(openssl::error::ErrorStack)) =
        (drop_ssl_error, drop_ssl_errors, drop_io_error, drop_error_stack);
    let _ = core::hint::black_box(users);
    let _ = core::hint::black_box(openssl::ssl::SslConnector::builder(openssl::ssl::SslMethod::tls()));
}
