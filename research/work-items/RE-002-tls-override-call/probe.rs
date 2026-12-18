use hyper::service::Service;
type Connector = hyper_tls::HttpsConnector<hyper::client::HttpConnector>;
pub fn start(c: &mut Connector, uri: hyper::Uri) -> <Connector as Service<hyper::Uri>>::Future {
    c.call(uri)
}
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn main() {
    std::hint::black_box(start as fn(_, _) -> _);
}
