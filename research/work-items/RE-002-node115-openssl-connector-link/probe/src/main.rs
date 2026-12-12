use openssl::ssl::{Ssl, SslConnector, SslMethod};
use openssl::x509::X509VerifyResult;
use std::error::Error;
use std::hint::black_box;

#[global_allocator]
static HEAP: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    let mut e: openssl::ssl::Error = black_box(openssl::error::ErrorStack::get()).into();
    let d = black_box(&mut e as &mut dyn Error);
    println!("{:?} {} {:?}", d, d, d.source());
    black_box(<openssl::ssl::Error as Error>::source);
    black_box(<openssl::ssl::Error as std::fmt::Debug>::fmt);
    black_box(<native_tls::Error as std::fmt::Debug>::fmt);
    black_box(<native_tls::Error as Error>::source);
    black_box(<X509VerifyResult as std::fmt::Debug>::fmt);
    black_box(<X509VerifyResult as std::fmt::Display>::fmt);
    black_box(Ssl::new as fn(_) -> _);
    let connector = SslConnector::builder(SslMethod::tls()).unwrap().build();
    let _ = black_box(connector.configure().unwrap().into_ssl("localhost"));
}
