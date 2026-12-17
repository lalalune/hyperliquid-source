// Link-only probe. Never run during verification.
#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    let _ = std::hint::black_box(iana_time_zone::get_timezone());
}
