#[global_allocator]
static GLOBAL: jem_abi::Jemalloc = jem_abi::Jemalloc;
fn main() {
    if std::env::args().count() > 7 { probe_lib::run_all(); }
}
