#[global_allocator]
static HEAP: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
use std::hint::black_box;
use std::io::{Error, ErrorKind};
type SslError = openssl::ssl::Error;
fn main() {
    black_box(Error::new::<SslError> as fn(ErrorKind, SslError) -> Error);
    black_box(Error::new::<openssl::error::ErrorStack> as fn(ErrorKind, openssl::error::ErrorStack) -> Error);
}
