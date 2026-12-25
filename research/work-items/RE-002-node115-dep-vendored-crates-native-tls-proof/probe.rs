#[global_allocator]
static A: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn main() {
    std::hint::black_box(
        native_tls::TlsConnectorBuilder::build as fn(&native_tls::TlsConnectorBuilder) -> _,
    );
}
