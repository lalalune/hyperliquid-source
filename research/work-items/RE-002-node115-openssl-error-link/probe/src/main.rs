#[global_allocator]
static HEAP: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
use std::error::Error;
fn main() {
    let mut e: openssl::ssl::Error = std::hint::black_box(openssl::error::ErrorStack::get()).into();
    let d = std::hint::black_box(&mut e as &mut dyn Error);
    println!("{:?} {} {:?}", d, d, d.source());
    std::hint::black_box(<openssl::ssl::Error as Error>::source);
    std::hint::black_box(<openssl::ssl::Error as std::fmt::Debug>::fmt);
    std::hint::black_box(<native_tls::Error as std::fmt::Debug>::fmt);
    std::hint::black_box(<native_tls::Error as Error>::source);
}
