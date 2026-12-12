use openssl::ssl::{Ssl, SslStream};
use openssl::x509::X509VerifyResult;
use std::hint::black_box;
use std::fs::File;

#[global_allocator]
static HEAP: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    black_box(<X509VerifyResult as std::fmt::Debug>::fmt as fn(_, _) -> _);
    black_box(<X509VerifyResult as std::fmt::Display>::fmt as fn(_, _) -> _);
    black_box(SslStream::new as fn(Ssl, File) -> _);
}
