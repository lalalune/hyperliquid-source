#[global_allocator]
static A: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    if std::env::args().len() < 2 {
        return;
    }
    let c = native_tls::TlsConnector::new();
    std::hint::black_box(c.is_ok());
    let a = native_tls::TlsConnector::builder().danger_accept_invalid_certs(true).build();
    std::hint::black_box(a.is_ok());
}
